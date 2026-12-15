"""Two file databases, committed separately: business (`biz.sqlite`, product tables) and graph (`ckpt.sqlite`,
LangGraph checkpoints plus our `ar_intents` / `ar_leases`). No langgraph import here, so the pure-logic
tests in backend/tests can use this module from the base venv.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import sqlite3
import sys
import time
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from experiments.approval_recovery.schema import BizSnapshot, InputError
from sentinel_ops.adapters.seed_data import seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.audit_verifier import verify_audit_entries

LEASE_TTL_S = 60.0
SEED_ENV = "SEED_ON_STARTUP"


# ---------------------------------------------------------------- business DB


async def setup_business_db(path: Path) -> None:
    """Seed the business file exactly once. Every later process opens it with seeding off."""
    if Path(path).exists():
        raise InputError(f"{path} already exists; the business DB is seeded only once")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    state = SQLiteStateAndKnowledgeStore(str(path))
    duck = DuckDBTelemetryStore(":memory:")
    try:
        await seed_environment(duck, state, state)
    finally:
        duck.close()
        state.close()


def refuse_seed_on_restart() -> None:
    """The business file is seeded once by `setup`; every later process runs with the product seed off."""
    raw = os.environ.get(SEED_ENV)
    if raw is not None and raw.strip().lower() not in ("0", "false", "no", "off", ""):
        raise InputError(f"{SEED_ENV}={raw!r}: restarts must not re-seed (the business DB is seeded once by setup)")


async def memory_telemetry() -> DuckDBTelemetryStore:
    """Telemetry lives in memory per process. Seeding it uses a throw-away state store, never the business file."""
    duck = DuckDBTelemetryStore(":memory:")
    scratch = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(duck, scratch, scratch)
    finally:
        scratch.close()
    return duck


@asynccontextmanager
async def open_app(biz: Path) -> AsyncIterator[httpx.AsyncClient]:
    """The unchanged product app on the business file, seeding forced off, reached in-process over ASGI."""
    from sentinel_ops.api.app import create_app
    from sentinel_ops.domain.config import Settings

    refuse_seed_on_restart()
    if not Path(biz).exists():
        raise InputError(f"{biz} missing; run setup first")
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay", sqlite_path=str(biz)),
                     seed_on_startup=False)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client


async def login(client: httpx.AsyncClient, persona: str, tenant_id: str) -> dict[str, str]:
    r = await client.post("/api/v1/auth/persona", json={"persona": persona, "tenant_id": tenant_id})
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def error_code(resp: httpx.Response) -> str | None:
    try:
        return ((resp.json() or {}).get("error") or {}).get("code")
    except ValueError:
        return None


def _ro(path: Path) -> sqlite3.Connection:
    c = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    return c


def expired_kind(decision_reason: str | None) -> str:
    return "version_conflict" if (decision_reason or "").startswith("Version conflict") else "timeout"


def business_snapshot(biz: Path) -> BizSnapshot:
    """Read-only. Random ids and timestamps are dropped so two isolated runs compare field by field."""
    c = _ro(biz)
    try:
        props = []
        for r in c.execute("SELECT * FROM action_proposals"):
            props.append({
                "tenant_id": r["tenant_id"], "action_type": r["action_type"], "target_resource": r["target_resource"],
                "params": json.loads(r["proposed_params_json"]), "status": r["status"],
                "base_config_version": r["base_config_version"], "applied_config_version": r["applied_config_version"],
                "expired_kind": expired_kind(r["decision_reason"]) if r["status"] == "EXPIRED" else None,
            })
        props.sort(key=lambda p: json.dumps(p, sort_keys=True))
        policies = {
            f"{r['tenant_id']}/{r['target_resource']}": {
                "version": r["current_version"],
                "config_sha256": hashlib.sha256(r["config_json"].encode("utf-8")).hexdigest()[:16],
            }
            for r in c.execute("SELECT tenant_id, target_resource, current_version, config_json FROM device_policies")
        }
        audit_counts = dict(c.execute("SELECT event_type, COUNT(*) FROM audit_ledger GROUP BY event_type").fetchall())
        chain = {}
        for (tenant,) in c.execute("SELECT DISTINCT tenant_id FROM audit_ledger").fetchall():
            rows = c.execute("SELECT * FROM audit_ledger WHERE tenant_id = ? ORDER BY seq_no", (tenant,)).fetchall()
            entries = [SQLiteStateAndKnowledgeStore._row_to_audit(r) for r in rows]
            chain[tenant] = verify_audit_entries(tenant, entries).chain_valid
        return BizSnapshot(
            proposals=props, policies=policies, audit_counts=audit_counts, audit_chain_valid=chain,
            outbox_rows=c.execute("SELECT COUNT(*) FROM outbox_events").fetchone()[0],
            idempotency_completed=c.execute("SELECT COUNT(*) FROM idempotency_keys WHERE status='COMPLETED'").fetchone()[0],
            investigations=dict(c.execute("SELECT status, COUNT(*) FROM investigations GROUP BY status").fetchall()),
        )
    finally:
        c.close()


def proposal_rows(biz: Path, investigation_id: str | None = None) -> list[dict[str, Any]]:
    """Raw rows (with ids) for test assertions; read-only."""
    c = _ro(biz)
    try:
        sql = "SELECT proposal_id, investigation_id, action_type, target_resource, status, applied_config_version, " \
              "created_at_iso FROM action_proposals"
        rows = c.execute(sql + (" WHERE investigation_id = ?" if investigation_id else "") + " ORDER BY created_at_iso",
                         (investigation_id,) if investigation_id else ()).fetchall()
        return [dict(r) for r in rows]
    finally:
        c.close()


def policy_config(biz: Path, target: str, tenant_id: str = "tenant_alpha") -> dict[str, Any]:
    """One device's current config_json; read-only."""
    c = _ro(biz)
    try:
        row = c.execute("SELECT config_json FROM device_policies WHERE tenant_id = ? AND target_resource = ?",
                        (tenant_id, target)).fetchone()
        return json.loads(row[0])
    finally:
        c.close()


def is_zero_change(before: BizSnapshot, after: BizSnapshot) -> bool:
    """Policy digests unchanged and no proposal newly applied or rolled back (EXPIRED/REJECTED writes are allowed)."""
    def applied(s: BizSnapshot) -> int:
        return sum(1 for p in s.proposals if p["status"] in ("APPROVED_APPLIED", "ROLLED_BACK"))
    return before.policies == after.policies and applied(before) == applied(after)


def snapshot_diff(before: BizSnapshot, after: BizSnapshot) -> dict[str, Any]:
    b, a = before.model_dump(), after.model_dump()
    out: dict[str, Any] = {}
    for key in b:
        if b[key] != a[key]:
            if isinstance(b[key], dict):
                keys = set(b[key]) | set(a[key])
                out[key] = {k: [b[key].get(k), a[key].get(k)] for k in sorted(keys) if b[key].get(k) != a[key].get(k)}
            elif isinstance(b[key], list):
                before_c = Counter(json.dumps(x, sort_keys=True) for x in b[key])
                after_c = Counter(json.dumps(x, sort_keys=True) for x in a[key])
                out[key] = {"removed": [json.loads(x) for x in (before_c - after_c).elements()],
                            "added": [json.loads(x) for x in (after_c - before_c).elements()]}
            else:
                out[key] = [b[key], a[key]]
    return out


# ---------------------------------------------------------------- outcome classification (pure)


def classify_outcome(proposal: dict[str, Any] | None, policy_versions: dict[str, int], now: datetime) -> str:
    """One proposal's state as the workflow records it. Read-only decision table; never triggers a write."""
    if proposal is None:
        return "NOT_FOUND"
    status = proposal["status"]
    if status == "APPROVED_APPLIED":
        current = policy_versions.get(proposal["target_resource"])
        applied = proposal.get("applied_config_version")
        if current is None or applied is None or applied > current:
            return "INCONSISTENT_POLICY_STATE"  # e.g. the policy row was changed outside the approval path
        return "APPROVED_APPLIED"
    if status == "EXPIRED":
        return "EXPIRED_VERSION_CONFLICT" if expired_kind(proposal.get("decision_reason")) == "version_conflict" \
            else "EXPIRED_TIMEOUT"
    if status == "PENDING_APPROVAL":
        expires = datetime.fromisoformat(proposal["expires_at_iso"].replace("Z", "+00:00"))
        return "PENDING_PAST_EXPIRY" if now > expires else "PENDING_APPROVAL"
    return status  # REJECTED, SUPERSEDED, ROLLED_BACK


def workflow_phase(outcomes: dict[str, str], notes: list[str]) -> str:
    if any(o == "PENDING_APPROVAL" for o in outcomes.values()):
        return "awaiting_review"
    if any(o in ("INCONSISTENT_POLICY_STATE", "NOT_FOUND") for o in outcomes.values()) \
            or "adopted_incomplete_investigation" in notes:
        return "needs_human"
    return "completed"


# ---------------------------------------------------------------- graph-side tables: intents and leases

GRAPH_DDL = """
CREATE TABLE IF NOT EXISTS ar_intents (
  thread_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, task_ref TEXT NOT NULL, incident_id TEXT,
  investigation_id TEXT, reruns INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ar_leases (
  thread_id TEXT PRIMARY KEY, owner_nonce TEXT NOT NULL, owner_pid INTEGER NOT NULL,
  acquired_at REAL NOT NULL, expires_at REAL NOT NULL);
"""


def graph_conn(ckpt: Path) -> sqlite3.Connection:
    c = sqlite3.connect(str(ckpt), isolation_level=None, timeout=5.0)
    c.execute("PRAGMA busy_timeout=5000")
    c.executescript(GRAPH_DDL)
    return c


def write_intent(ckpt: Path, thread_id: str, tenant_id: str, task_ref: str, incident_id: str | None,
                 investigation_id: str | None, *, rerun: bool = False) -> None:
    """Committed before the first business write of the investigation (at `context_pinned`)."""
    c = graph_conn(ckpt)
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute(
            "INSERT INTO ar_intents(thread_id, tenant_id, task_ref, incident_id, investigation_id, reruns, updated_at) "
            "VALUES (?,?,?,?,?,0,?) ON CONFLICT(thread_id) DO UPDATE SET investigation_id=excluded.investigation_id, "
            "reruns=ar_intents.reruns + ?, updated_at=excluded.updated_at",
            (thread_id, tenant_id, task_ref, incident_id, investigation_id, time.time(), int(rerun)))
        c.execute("COMMIT")
    finally:
        c.close()


def read_row(ckpt: Path, table: str, thread_id: str) -> dict[str, Any] | None:
    if not Path(ckpt).exists():
        return None
    c = _ro(ckpt)
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (table,)).fetchone():
            return None
        row = c.execute(f"SELECT * FROM {table} WHERE thread_id = ?", (thread_id,)).fetchone()  # table is a constant
        return dict(row) if row else None
    finally:
        c.close()


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":  # os.kill(pid, 0) would terminate the process on Windows
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def acquire_lease(ckpt: Path, thread_id: str, nonce: str, pid: int, *, now: float | None = None,
                  ttl: float = LEASE_TTL_S, alive=pid_alive) -> tuple[bool, str]:
    """BEGIN IMMEDIATE: take the lease if free, expired, or its owner process is gone. Returns (ok, reason)."""
    now = time.time() if now is None else now
    c = graph_conn(ckpt)
    try:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT owner_nonce, owner_pid, expires_at FROM ar_leases WHERE thread_id = ?",
                        (thread_id,)).fetchone()
        if row is None:
            reason = "free"
        elif row[2] <= now:
            reason = "expired"
        elif not alive(row[1]):
            reason = "owner_dead"
        else:
            c.execute("ROLLBACK")
            return False, f"held_by_pid_{row[1]}"
        c.execute("INSERT OR REPLACE INTO ar_leases VALUES (?,?,?,?,?)", (thread_id, nonce, pid, now, now + ttl))
        c.execute("COMMIT")
        return True, reason
    finally:
        c.close()


def release_lease(ckpt: Path, thread_id: str, nonce: str) -> None:
    c = graph_conn(ckpt)
    try:
        c.execute("DELETE FROM ar_leases WHERE thread_id = ? AND owner_nonce = ?", (thread_id, nonce))
    finally:
        c.close()


def checkpoint_count(ckpt: Path, thread_id: str) -> int:
    if not Path(ckpt).exists():
        return 0
    c = _ro(ckpt)
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='checkpoints'").fetchone():
            return 0
        return c.execute("SELECT COUNT(*) FROM checkpoints WHERE thread_id = ?", (thread_id,)).fetchone()[0]
    finally:
        c.close()


def checkpoint_leaks(ckpt: Path, needles: tuple[bytes, ...]) -> list[str]:
    """Which forbidden byte strings (roles, tokens, question text) appear in any stored checkpoint or write."""
    if not Path(ckpt).exists():
        return []
    c = _ro(ckpt)
    try:
        blobs = [bytes(r[0] or b"") + bytes(r[1] or b"") for r in c.execute("SELECT checkpoint, metadata FROM checkpoints")]
        blobs += [bytes(r[0] or b"") for r in c.execute("SELECT value FROM writes")]
    finally:
        c.close()
    return sorted({n.decode("utf-8", "replace") for n in needles for b in blobs if n in b})


def utc_now() -> datetime:
    return datetime.now(UTC)
