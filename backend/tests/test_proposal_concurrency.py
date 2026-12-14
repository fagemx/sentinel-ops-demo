"""End-to-end HTTP SSE investigation, L1->sec_admin handoff, 10-way concurrent approvals, and rollback fencing."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings


def _parse_sse_events(body: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for block in body.strip().split("\n\n"):
        if not block.strip():
            continue
        ev_name = ""
        ev_data = ""
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                ev_data = line.split(":", 1)[1].strip()
        if ev_name and ev_data:
            events.append((ev_name, json.loads(ev_data)))
    return events


@pytest.mark.asyncio
async def test_l1_creates_proposal_and_sec_admin_approves_10_parallel_after_reload() -> None:
    """RT-05 & RT-11: L1 investigates via SSE -> F5 reload -> sec_admin 10x concurrent approve applies strictly once."""
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            l1_tok = (
                await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            ).json()["access_token"]
            sec_tok = (
                await client.post("/api/v1/auth/persona", json={"persona": "sec_admin"})
            ).json()["access_token"]
            l1_hdr = {"Authorization": f"Bearer {l1_tok}"}
            sec_hdr = {"Authorization": f"Bearer {sec_tok}"}

            # 1. Console loads correlated incidents & overview telemetry
            inc_resp = await client.get("/api/v1/incidents", headers=l1_hdr)
            assert inc_resp.status_code == 200
            assert len(inc_resp.json()["incidents"]) == 3

            ov_resp = await client.get(
                "/api/v1/telemetry/overview", params={"host_id": "bastion-gw-01"}, headers=l1_hdr
            )
            assert ov_resp.status_code == 200
            assert ov_resp.json()["total_logs"] >= 110

            # 2. L1 runs SSE investigation on INC-SSH-001
            sse_resp = await client.post(
                "/api/v1/copilot/investigate",
                json={
                    "question": "請分析 bastion-gw-01 異常外傳是否為 SSH 暴力破解或夜間備份？",
                    "incident_id": "INC-SSH-001",
                },
                headers=l1_hdr,
            )
            assert sse_resp.status_code == 200
            assert "text/event-stream" in sse_resp.headers["content-type"]

            events = _parse_sse_events(sse_resp.text)
            ev_names = [name for name, _ in events]
            assert ev_names[0] == "context_pinned"
            assert "tool_started" in ev_names
            assert "tool_completed" in ev_names
            assert "proposal_created" in ev_names
            assert ev_names[-2:] == ["gate_checked", "final_diagnosis"]

            proposal_ev = next(payload for name, payload in events if name == "proposal_created")
            proposal_id = proposal_ev["proposal_id"]
            assert proposal_ev["status"] == "PENDING_APPROVAL"

            # 3. Simulate F5 reload: investigations & proposals persist and are visible to sec_admin
            inv_list = await client.get(
                "/api/v1/copilot/investigations", params={"incident_id": "INC-SSH-001"}, headers=sec_hdr
            )
            assert inv_list.status_code == 200
            assert len(inv_list.json()["investigations"]) == 1

            prop_list = await client.get(
                "/api/v1/proposals", params={"incident_id": "INC-SSH-001"}, headers=sec_hdr
            )
            assert prop_list.status_code == 200
            assert any(p["proposal_id"] == proposal_id for p in prop_list.json()["proposals"])

            # 4. L1 attempting to approve receives 403 INSUFFICIENT_ROLE
            l1_approve = await client.post(
                f"/api/v1/proposals/{proposal_id}/approve",
                json={"decision_reason": "Trying to escalate"},
                headers={**l1_hdr, "Idempotency-Key": "idem-l1-fail"},
            )
            assert l1_approve.status_code == 403
            assert l1_approve.json()["error"]["code"] == "INSUFFICIENT_ROLE"

            # 5. sec_admin fires 10 concurrent approvals with the SAME Idempotency-Key!
            responses = await asyncio.gather(
                *[
                    client.post(
                        f"/api/v1/proposals/{proposal_id}/approve",
                        json={"decision_reason": "Verified SSH exfil"},
                        headers={**sec_hdr, "Idempotency-Key": "idem-http-10x"},
                    )
                    for _ in range(10)
                ]
            )
            assert all(r.status_code == 200 for r in responses)
            fresh = [r for r in responses if r.json()["replayed"] is False]
            replayed = [r for r in responses if r.json()["replayed"] is True]
            assert len(fresh) == 1
            assert len(replayed) == 9
            assert all(r.json()["policy"]["current_version"] == 2 for r in responses)

            # 6. Verify audit ledger integrity via HTTP endpoint
            verify = await client.get("/api/v1/audit/verify", headers=sec_hdr)
            assert verify.status_code == 200
            assert verify.json()["chain_valid"] is True

            ledger = await client.get("/api/v1/audit/ledger", headers=sec_hdr)
            applied_rows = [
                e for e in ledger.json()["entries"] if e["event_type"] == "PROPOSAL_APPROVED_APPLIED"
            ]
            assert len(applied_rows) == 1


@pytest.mark.asyncio
async def test_concurrent_different_idempotency_keys_and_http_rollback_fencing(tmp_path: Path) -> None:
    """10 concurrent approves with different keys -> strictly 1 wins (200), 9 get 409; RT-06 rollback fencing & reject signal."""
    papercuts = tmp_path / "papercuts.jsonl"
    app = create_app(
        Settings(app_env="test", storage_profile="embedded", llm_mode="replay"),
        papercuts_path=papercuts,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            sec_tok = (
                await client.post("/api/v1/auth/persona", json={"persona": "sec_admin"})
            ).json()["access_token"]
            sec_hdr = {"Authorization": f"Bearer {sec_tok}"}

            # Trigger Scenario 1 SSE to create Proposal #1 on bastion-gw-01
            sse = await client.post(
                "/api/v1/copilot/investigate",
                json={"question": "查 bastion-gw-01 SSH", "incident_id": "INC-SSH-001"},
                headers=sec_hdr,
            )
            p1_id = next(p["proposal_id"] for n, p in _parse_sse_events(sse.text) if n == "proposal_created")

            # 10 concurrent approves with 10 DIFFERENT Idempotency-Keys -> strictly 1 succeeds!
            race = await asyncio.gather(
                *[
                    client.post(
                        f"/api/v1/proposals/{p1_id}/approve",
                        json={"decision_reason": "race"},
                        headers={**sec_hdr, "Idempotency-Key": f"idem-race-{i}"},
                    )
                    for i in range(10)
                ]
            )
            statuses = sorted(r.status_code for r in race)
            assert statuses.count(200) == 1
            assert statuses.count(409) == 9

            # Create Proposal #2 directly on bastion-gw-01 (v2 -> v3) to test RT-06 rollback fencing
            from sentinel_ops.domain.models import ActionType, AuthContext, Role

            sec_auth = AuthContext(
                user_id="sec-lead-alpha",
                tenant_id="tenant_alpha",
                roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
            )
            p2 = await app.state.container.state_store.create_proposal(
                sec_auth,
                action_type=ActionType.ENABLE_DYNAMIC_THRESHOLD,
                target_resource="bastion-gw-01",
                proposed_params={"sigma_k": 3.0, "min_persist_windows": 3},
                supporting_citation_ids=["FLOW-1001"],
                risk_note="Enable dynamic threshold after block",
            )
            r_p2 = await client.post(
                f"/api/v1/proposals/{p2.proposal_id}/approve",
                json={"decision_reason": "Apply v3"},
                headers={**sec_hdr, "Idempotency-Key": "idem-p2-v3"},
            )
            assert r_p2.status_code == 200
            assert r_p2.json()["policy"]["current_version"] == 3

            # Rolling back older p1 (v2) MUST fail with 409 ROLLBACK_SUPERSEDED_BY_NEWER_CHANGE!
            r_rb_old = await client.post(
                f"/api/v1/proposals/{p1_id}/rollback",
                json={"decision_reason": "Attempt unsafe old rollback"},
                headers={**sec_hdr, "Idempotency-Key": "idem-rb-old"},
            )
            assert r_rb_old.status_code == 409
            assert r_rb_old.json()["error"]["code"] == "ROLLBACK_SUPERSEDED_BY_NEWER_CHANGE"

            # Rolling back latest p2 (v3 == current v3) succeeds to v4!
            r_rb_latest = await client.post(
                f"/api/v1/proposals/{p2.proposal_id}/rollback",
                json={"decision_reason": "Safe rollback of latest"},
                headers={**sec_hdr, "Idempotency-Key": "idem-rb-latest"},
            )
            assert r_rb_latest.status_code == 200
            assert r_rb_latest.json()["proposal"]["status"] == "ROLLED_BACK"
            assert r_rb_latest.json()["policy"]["current_version"] == 4

            # Reject flow records audit + signals/papercuts.jsonl
            p3 = await app.state.container.state_store.create_proposal(
                sec_auth,
                action_type=ActionType.CREATE_INCIDENT_TICKET,
                target_resource="core-sw-02",
                proposed_params={"severity": "WARN", "assignee_group": "net_infra_l2"},
                supporting_citation_ids=["LOG-2111"],
                risk_note="Test rejection",
            )
            r_rej = await client.post(
                f"/api/v1/proposals/{p3.proposal_id}/reject",
                json={"decision_reason": "Already handled manually"},
                headers={**sec_hdr, "Idempotency-Key": "idem-reject-p3"},
            )
            assert r_rej.status_code == 200
            assert r_rej.json()["proposal"]["status"] == "REJECTED"
            assert papercuts.exists()
            assert p3.proposal_id in papercuts.read_text(encoding="utf-8")

            verify = await client.get("/api/v1/audit/verify", headers=sec_hdr)
            assert verify.status_code == 200
            assert verify.json()["chain_valid"] is True
