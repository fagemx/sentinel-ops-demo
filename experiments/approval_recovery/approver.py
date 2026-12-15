"""Web API decision client. The idempotency key is journaled (fsync) before the request is sent, every later
send for the same (proposal, decision) reuses it, and an unknown result is checked with a GET first.
A write whose result is unknown is never re-sent automatically: re-sending needs an explicit `resend=True`.
"""
from __future__ import annotations

import json
import os
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from experiments.approval_recovery.stores import error_code, login

BODY = {"approve": {"decision_reason": "Approved via approval-recovery client"},
        "reject": {"decision_reason": "Rejected via approval-recovery client"}}
DONE = {"approve": "APPROVED_APPLIED", "reject": "REJECTED"}


class Approver:
    def __init__(self, client: httpx.AsyncClient, journal: Path, *, kill_at: str | None = None,
                 die: Callable[[str], None] | None = None) -> None:
        self.client, self.journal, self.kill_at, self.die = client, Path(journal), kill_at, die
        self.posts = 0

    def _write(self, **rec: Any) -> None:
        with open(self.journal, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def entries(self, proposal_id: str, decision: str) -> list[dict[str, Any]]:
        if not self.journal.exists():
            return []
        rows = [json.loads(x) for x in self.journal.read_text(encoding="utf-8").splitlines() if x.strip()]
        return [r for r in rows if r["proposal_id"] == proposal_id and r["decision"] == decision]

    async def decide(self, headers: dict[str, str], proposal_id: str, decision: str, seed: str, *,
                     key: str | None = None) -> dict[str, Any]:
        """`key` overrides the journal only for the deliberate 'new key' and 'reused key' probes."""
        prior = [e["key"] for e in self.entries(proposal_id, decision) if e["state"] == "sent"]
        key = key or (prior[0] if prior else f"{seed}-{uuid.uuid4().hex[:8]}")
        self._write(proposal_id=proposal_id, decision=decision, key=key, state="sent")
        if self.kill_at == "before_send" and self.die is not None:
            self.die("before_send")
        self.posts += 1
        r = await self.client.post(f"/api/v1/proposals/{proposal_id}/{decision}",
                                   headers={**headers, "Idempotency-Key": key}, json=BODY[decision])
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        rec = {"http": r.status_code, "error_code": error_code(r), "replayed": body.get("replayed"),
               "status_in_reply": (body.get("proposal") or {}).get("status"),
               "policy_version_in_reply": (body.get("policy") or {}).get("current_version")}
        self._write(proposal_id=proposal_id, decision=decision, key=key, state="answered", **rec)
        return {"proposal_id": proposal_id, "decision": decision, "key": key, **rec}

    async def status(self, headers: dict[str, str], proposal_id: str) -> str | None:
        r = await self.client.get("/api/v1/proposals", headers=headers)
        r.raise_for_status()
        return next((p["status"] for p in r.json()["proposals"] if p["proposal_id"] == proposal_id), None)

    async def recover(self, headers: dict[str, str], proposal_id: str, decision: str, *,
                      resend: bool = False) -> dict[str, Any]:
        """Result unknown (crash, timeout, restart): look first, then decide. Never a new key."""
        entries = self.entries(proposal_id, decision)
        sent = [e for e in entries if e["state"] == "sent"]
        if not sent:
            return {"result": "no_journal_entry", "posts": 0}
        if entries[-1]["state"] == "answered":
            return {"result": "already_answered", "posts": 0, "key": sent[0]["key"], "http": entries[-1]["http"]}
        key = sent[0]["key"]
        try:
            status = await self.status(headers, proposal_id)
        except httpx.HTTPError as exc:
            return {"result": "still_unknown", "posts": 0, "key": key, "error": type(exc).__name__}
        if status == DONE[decision]:
            result = f"confirmed_{'applied' if decision == 'approve' else 'rejected'}"
        elif status == "PENDING_APPROVAL" and resend:
            out = await self.decide(headers, proposal_id, decision, seed="unused", key=key)
            return {"result": "resent_same_key", "posts": 1, "status_seen": status, **out}
        elif status == "PENDING_APPROVAL":
            result = "confirmed_not_applied_not_resent"
        else:
            result = f"confirmed_other:{status}"
        self._write(proposal_id=proposal_id, decision=decision, key=key, state="checked", status_seen=status,
                    result=result)
        return {"result": result, "posts": 0, "key": key, "status_seen": status}


async def investigation_cards(client: httpx.AsyncClient, headers: dict[str, str],
                              investigation_id: str) -> list[dict[str, Any]]:
    r = await client.get("/api/v1/proposals", headers=headers)
    r.raise_for_status()
    rows = [p for p in r.json()["proposals"] if p["investigation_id"] == investigation_id]
    return sorted(rows, key=lambda p: (p["created_at_iso"], p["proposal_id"]))


async def apply_decisions(approver: Approver, client: httpx.AsyncClient, investigation_id: str,
                          decisions: list[Any]) -> list[dict[str, Any]]:
    """Each card gets its own scripted decision, key and recorded result (never only the first card)."""
    admin = await login(client, "sec_admin", "tenant_alpha")
    cards = await investigation_cards(client, admin, investigation_id)
    used: set[str] = set()
    results = []
    for d in decisions:
        pid = next((c["proposal_id"] for c in cards if c["action_type"] == d.match.action_type
                    and c["target_resource"] == d.match.target_resource and c["proposal_id"] not in used), None)
        if pid is None:
            results.append({"match": d.match.model_dump(), "result": "no_matching_card", "expect_ok": False})
            continue
        used.add(pid)
        headers = await login(client, d.actor.persona, d.actor.tenant_id)
        res = await approver.decide(headers, pid, d.decision, d.idempotency_key_seed)
        final = await approver.status(admin, pid)
        ok = res["http"] == d.expect.http and (d.expect.final_status in (None, final)) \
            and (d.expect.error_code in (None, res["error_code"]))
        results.append({"match": d.match.model_dump(), "decision": d.decision, "actor": d.actor.model_dump(),
                        "http": res["http"], "error_code": res["error_code"], "final_status": final,
                        "expect": d.expect.model_dump(), "expect_ok": ok})
    return results
