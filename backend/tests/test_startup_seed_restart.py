"""The startup seed must never overwrite a kept database (A2 verify F1; reseed-fix verify F1-F5).

Rules under test: incidents and device policies are only inserted where missing, an existing row is never
changed (whatever the audit ledger holds); the genesis entry is written once, only into an empty ledger, with the
check and the append in one transaction; seed runbook chunks are re-embedded only when their stored vector no
longer fits the embedder; every skip or fill leaves one log line saying why.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.tests.restart_settings import RestartSettings
from sentinel_ops.adapters.seed_data import (
    TENANT_ALPHA,
    TENANT_BETA,
    build_seed_runbook_chunks,
    seed_environment,
)
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.models import (
    ActionType,
    AuthContext,
    DevicePolicy,
    Incident,
    IncidentStatus,
    Role,
    Severity,
)

ROOT = Path(__file__).resolve().parents[2]
SEED_LOG = "sentinel_ops.adapters.seed_data"
ALPHA = AuthContext(user_id="sys", tenant_id=TENANT_ALPHA, roles=frozenset({Role.SEC_ADMIN}), session_epoch=1)
BETA = ALPHA.model_copy(update={"tenant_id": TENANT_BETA})


def _dump(db: Path) -> dict[str, list[tuple]]:
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        return {t: c.execute(f'SELECT * FROM "{t}" ORDER BY 1').fetchall() for t in tables}
    finally:
        c.close()


def _query(db: Path, sql: str) -> list[tuple]:
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return c.execute(sql).fetchall()
    finally:
        c.close()


def _bastion(db: Path) -> tuple[int, list[str]]:
    (version, config), = _query(db, "SELECT current_version, config_json FROM device_policies "
                                    "WHERE tenant_id = 'tenant_alpha' AND target_resource = 'bastion-gw-01'")
    return version, [b["ip"] for b in json.loads(config)["blocked_ips"]]


def _genesis(db: Path) -> dict[str, int]:
    return dict(_query(db, "SELECT tenant_id, COUNT(*) FROM audit_ledger "
                           "WHERE event_type = 'SYSTEM_SEED_INITIALIZED' GROUP BY tenant_id"))


def _lines(caplog: pytest.LogCaptureFixture, level: int, *needles: str) -> list[str]:
    return [r.getMessage() for r in caplog.records
            if r.name == SEED_LOG and r.levelno == level and all(n in r.getMessage() for n in needles)]


def _approve_block_through_web(settings: Settings) -> None:
    """Empty file: the seed runs; then INC-SSH-001 is investigated and its block approved as sec_admin (v2)."""
    with TestClient(create_app(settings)) as client:
        token = client.post("/api/v1/auth/persona", json={"persona": "sec_admin"}).json()["access_token"]
        h = {"Authorization": f"Bearer {token}"}
        sse = client.post("/api/v1/copilot/investigate", headers=h,
                          json={"question": "查 bastion-gw-01 SSH", "incident_id": "INC-SSH-001"})
        pid = next(json.loads(line[5:])["proposal_id"] for line in sse.text.splitlines()
                   if line.startswith("data:") and '"proposal_id"' in line and '"action_type"' in line)
        r = client.post(f"/api/v1/proposals/{pid}/approve", headers={**h, "Idempotency-Key": "restart-0001"}, json={})
        assert r.status_code == 200 and r.json()["policy"]["current_version"] == 2


def _settings(db: Path) -> Settings:
    return RestartSettings(storage_profile="embedded", sqlite_path=str(db))


def test_restart_does_not_inherit_live_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("DUCKDB_PATH=other.duckdb\nCORRELATOR_ENABLED=true\n", encoding="utf-8")
    monkeypatch.setenv("ACTUATION_WEBHOOK_URL", "https://example.invalid")
    monkeypatch.setenv("EMBEDDING_PROVIDER", "http_bge_m3")
    monkeypatch.setenv("PROPOSAL_ADMISSION_RULES", "intent")
    settings = _settings(tmp_path / "state.sqlite")
    assert settings.duckdb_path == ":memory:" and not settings.correlator_enabled
    assert not settings.actuation_webhook_url and not settings.allow_cloud_egress
    assert settings.embedding_provider == "local_hash_multilingual"
    assert settings.proposal_admission_rules == ""


def test_restart_with_default_seed_keeps_approved_policy_and_writes_nothing(tmp_path: Path) -> None:
    db = tmp_path / "state.sqlite"
    _approve_block_through_web(_settings(db))
    before = _dump(db)
    assert _bastion(db) == (2, ["185.220.101.42"])

    with TestClient(create_app(_settings(db))):  # same file, default seed_on_startup=True
        pass

    after = _dump(db)
    assert _bastion(db) == (2, ["185.220.101.42"]), "post-restart policy"
    assert {t: rows for t, rows in after.items() if rows != before[t]} == {}


def test_restart_after_the_ledger_was_wiped_keeps_the_applied_policy_and_warns(
        tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Verify F2: an empty ledger is not an empty tenant; the kept v2 row stays and the start says so."""
    db = tmp_path / "state.sqlite"
    _approve_block_through_web(_settings(db))
    c = sqlite3.connect(db)
    c.execute("DELETE FROM audit_ledger")
    c.commit()
    c.close()
    assert _bastion(db) == (2, ["185.220.101.42"])

    caplog.set_level(logging.INFO, logger=SEED_LOG)
    with TestClient(create_app(_settings(db))):
        pass

    assert _bastion(db) == (2, ["185.220.101.42"]), "post-restart policy"
    assert _genesis(db) == {TENANT_ALPHA: 1, TENANT_BETA: 1}
    assert _lines(caplog, logging.WARNING, TENANT_ALPHA, "audit ledger was empty", "kept")


async def test_seed_never_overwrites_rows_written_without_audit(caplog: pytest.LogCaptureFixture) -> None:
    """Verify F3: rows from ingest, the correlator or an import (no audit entry) are kept as they are."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    caplog.set_level(logging.INFO, logger=SEED_LOG)
    try:
        await state.upsert_device_policy(DevicePolicy(
            policy_id="POL-bastion-gw-01", tenant_id=TENANT_ALPHA, target_resource="bastion-gw-01",
            current_version=7, config_json={"blocked_ips": [{"ip": "198.51.100.9"}], "open_tickets": []},
            updated_at_iso="2026-12-01T00:00:00.000000Z"))
        await state.upsert_incident(Incident(
            incident_id="INC-SSH-001", tenant_id=TENANT_ALPHA, title="imported", summary="imported",
            severity=Severity.ERROR, status=IncidentStatus.RESOLVED, primary_host_id="bastion-gw-01",
            affected_hosts=["bastion-gw-01"], alert_count=1, anomaly_z_score=1.0, category="imported",
            created_at_iso="2026-12-01T00:00:00.000000Z", updated_at_iso="2026-12-01T00:00:00.000000Z"))

        summary = await seed_environment(telemetry, state, state)

        pol = await state.get_device_policy(ALPHA, "bastion-gw-01")
        inc = await state.get_incident(ALPHA, "INC-SSH-001")
        assert pol is not None and (pol.current_version, pol.config_json["blocked_ips"]) == (7, [{"ip": "198.51.100.9"}])
        assert inc is not None and (inc.title, inc.status) == ("imported", IncidentStatus.RESOLVED)
        assert (summary.incidents_seeded, summary.policies_seeded) == (3, 3)  # the other seed rows are still added
        assert _lines(caplog, logging.WARNING, TENANT_ALPHA, "audit ledger was empty", "kept")
    finally:
        telemetry.close()
        state.close()


async def test_seed_fills_missing_rows_of_a_tenant_with_history_warns_and_writes_no_genesis(
        caplog: pytest.LogCaptureFixture) -> None:
    """Verify F4 and review R2-2: a ledger row exists (e.g. a login while the seed was off) but no seed rows. Missing
    demo rows are inserted with no audit record and no genesis entry (the ledger is not empty), so the start logs it
    as a WARNING naming the tenant and the counts, never only as INFO."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    caplog.set_level(logging.INFO, logger=SEED_LOG)
    try:
        await state.append_audit(BETA, trace_id="t-1", event_type="EXISTING_HISTORY", target_id=TENANT_BETA)
        summary = await seed_environment(telemetry, state, state)
        assert (summary.incidents_seeded, summary.policies_seeded) == (4, 4)
        beta_policy = await state.get_device_policy(BETA, "beta-core-01")
        assert beta_policy is not None and beta_policy.current_version == 1
        assert [e.event_type for e in await state.list_audit_entries(BETA)] == ["EXISTING_HISTORY"]
        assert [e.event_type for e in await state.list_audit_entries(ALPHA)] == ["SYSTEM_SEED_INITIALIZED"]
        assert _lines(caplog, logging.WARNING, TENANT_BETA, "added 2 demo incident/policy rows",
                      "wrote 1 runbook chunk(s)", "without any audit record")
        assert not _lines(caplog, logging.INFO, TENANT_BETA)
    finally:
        telemetry.close()
        state.close()


async def test_seed_on_a_seeded_store_writes_nothing_and_says_why(caplog: pytest.LogCaptureFixture) -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        caplog.set_level(logging.INFO, logger=SEED_LOG)
        again = await seed_environment(telemetry, state, state)
        assert (again.incidents_seeded, again.policies_seeded, again.runbook_chunks_seeded) == (0, 0, 0)
        for tenant in (TENANT_ALPHA, TENANT_BETA):
            assert _lines(caplog, logging.INFO, tenant, "already seeded", "wrote nothing")
    finally:
        telemetry.close()
        state.close()



async def test_seed_stopped_between_the_genesis_entries_completes_without_rewriting() -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    real = state.append_audit_if_ledger_empty

    async def beta_stops(auth: AuthContext, **kw: Any) -> Any:
        if auth.tenant_id == TENANT_BETA:
            raise RuntimeError("process stopped before the beta genesis entry")
        return await real(auth, **kw)

    try:
        state.append_audit_if_ledger_empty = beta_stops  # type: ignore[method-assign]
        with pytest.raises(RuntimeError):
            await seed_environment(telemetry, state, state)
        state.append_audit_if_ledger_empty = real  # type: ignore[method-assign]
        again = await seed_environment(telemetry, state, state)
        assert (again.incidents_seeded, again.policies_seeded, again.runbook_chunks_seeded) == (0, 0, 0)
        for auth in (ALPHA, BETA):
            assert [e.event_type for e in await state.list_audit_entries(auth)] == ["SYSTEM_SEED_INITIALIZED"]
    finally:
        telemetry.close()
        state.close()


async def test_interleaved_seed_cannot_write_back_over_an_approval(tmp_path: Path) -> None:
    """Verify F1, forced order: B's seed pauses before its first write; A seeds and a block is approved (v2);
    then B finishes. B inserts nothing over existing rows and finds the ledger not empty."""
    db = tmp_path / "state.sqlite"
    a, b = SQLiteStateAndKnowledgeStore(str(db)), SQLiteStateAndKnowledgeStore(str(db))
    duck_a, duck_b = DuckDBTelemetryStore(":memory:"), DuckDBTelemetryStore(":memory:")
    paused, resume = asyncio.Event(), asyncio.Event()
    real = b.insert_incident_if_absent

    async def gated(incident: Incident) -> bool:
        if not paused.is_set():
            paused.set()
            await resume.wait()
        return await real(incident)

    async def seed_and_approve_on_a() -> None:
        await paused.wait()
        await seed_environment(duck_a, a, a)
        p = await a.create_proposal(ALPHA, action_type=ActionType.BLOCK_EXTERNAL_IP, target_resource="bastion-gw-01",
                                    proposed_params={"ip": "185.220.101.42", "ttl_hours": 24},
                                    supporting_citation_ids=["LOG-INTERLEAVE-1"], risk_note="interleave",
                                    ttl_minutes=30)
        await a.approve_proposal(ALPHA, proposal_id=p.proposal_id, idempotency_key="interleave-0001",
                                 request_hash="h-interleave", trace_id="tr-interleave")
        resume.set()

    b.insert_incident_if_absent = gated  # type: ignore[method-assign]
    try:
        await asyncio.gather(seed_environment(duck_b, b, b), seed_and_approve_on_a())
    finally:
        for closable in (a, b, duck_a, duck_b):
            closable.close()
    assert _bastion(db) == (2, ["185.220.101.42"])
    assert _genesis(db) == {TENANT_ALPHA: 1, TENANT_BETA: 1}


_RACER = r"""
import asyncio, sys
from backend.tests.restart_settings import RestartSettings
from sentinel_ops.api.app import create_app
app = create_app(RestartSettings(storage_profile="embedded", sqlite_path=sys.argv[1]))
print("ready", flush=True)
sys.stdin.readline()
async def start_and_stop():
    async with app.router.lifespan_context(app):
        pass
asyncio.run(start_and_stop())
"""


def test_two_processes_starting_on_one_empty_file_write_one_genesis_per_tenant(tmp_path: Path) -> None:
    """Verify F1, with real OS processes as the verifier ran it: two product starts per file, released together.
    The commit before this fix wrote two genesis entries per tenant in 10 of 12 such rounds. Each file is put in WAL
    mode first, so the separate, older `PRAGMA journal_mode=WAL` race on a brand-new file cannot fail a child."""
    env = {**os.environ, "PYTHONPATH": f"{ROOT / 'backend'}{os.pathsep}{ROOT}"}
    files, procs = [], []
    for i in range(3):
        db = tmp_path / f"race-{i}.sqlite"
        c = sqlite3.connect(db)
        c.execute("PRAGMA journal_mode=WAL")
        c.close()
        files.append(db)
        procs += [subprocess.Popen([sys.executable, "-c", _RACER, str(db)], env=env, text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                  for _ in range(2)]
    try:
        for p in procs:  # every app is built (schema created) before any of them starts
            assert p.stdout is not None and p.stdout.readline().strip() == "ready", p.communicate()[1][-2000:]
        for p in procs:
            assert p.stdin is not None
            p.stdin.write("go\n")
            p.stdin.flush()
        errors = [(p.returncode, err[-2000:]) for p in procs for _, err in [p.communicate(timeout=120)]
                  if p.returncode != 0]
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
    assert errors == []
    for db in files:
        assert _genesis(db) == {TENANT_ALPHA: 1, TENANT_BETA: 1}, db.name
        assert _query(db, "SELECT COUNT(*), MAX(current_version) FROM device_policies") == [(4, 1)]
        store = SQLiteStateAndKnowledgeStore(str(db))
        try:
            for auth in (ALPHA, BETA):
                assert asyncio.run(store.verify_audit_chain(auth)).chain_valid
        finally:
            store.close()


class _Embedder1024:
    """Stands in for switching EMBEDDING_PROVIDER to a 1024-d model on a kept database (default is 256-d)."""

    dimensions = 1024

    def embed_text(self, text: str) -> list[float]:
        return [1.0 / 32] * 1024

    def embed_batch(self, texts: Any) -> list[list[float]]:
        return [self.embed_text(t) for t in texts]


async def test_embedder_switch_reembeds_seed_chunks_and_leaves_other_chunks(tmp_path: Path) -> None:
    """Verify F5: seed-derived chunks are re-embedded when the stored vector has other dimensions, so search works
    again; a chunk that is not from the seed, or a seed id whose content was replaced, is left as it is."""
    db = tmp_path / "state.sqlite"
    duck = DuckDBTelemetryStore(":memory:")
    first = SQLiteStateAndKnowledgeStore(str(db))
    beta_seed = next(c for c in build_seed_runbook_chunks() if c.tenant_id == TENANT_BETA)
    try:
        await seed_environment(duck, first, first)
        await first.upsert_chunks([
            beta_seed.model_copy(update={"content": "replaced by an operator import"}),
            beta_seed.model_copy(update={"chunk_id": "UPLOADED-1", "content": "an uploaded runbook"}),
        ])
    finally:
        first.close()

    second = SQLiteStateAndKnowledgeStore(str(db), embedder=_Embedder1024())
    try:
        summary = await seed_environment(duck, second, second)
        hits = await second.search_runbooks(ALPHA, query="SSH brute force block", top_k=3)
    finally:
        second.close()
        duck.close()

    dims = dict(_query(db, "SELECT tenant_id || '/' || chunk_id, json_array_length(embedding_json) "
                           "FROM runbook_chunks"))
    assert summary.runbook_chunks_seeded == 12
    assert dims.pop(f"{TENANT_BETA}/{beta_seed.chunk_id}") == 256 and dims.pop(f"{TENANT_BETA}/UPLOADED-1") == 256
    assert set(dims.values()) == {1024}
    assert isinstance(hits, list)


class _FakeConn:
    """Records PostgreSQL calls (no server here; Docker is not available). Only checks statement shape and order."""

    def __init__(self, ledger_has_rows: bool, status: str = "INSERT 0 1") -> None:
        self.calls: list[str] = []
        self._ledger_has_rows, self._status = ledger_has_rows, status

    async def execute(self, sql: str, *args: Any) -> str:
        self.calls.append(" ".join(sql.split()))
        return self._status

    async def fetchval(self, sql: str, *args: Any) -> Any:
        self.calls.append(" ".join(sql.split()))
        return 1 if self._ledger_has_rows else None

    async def fetchrow(self, sql: str, *args: Any) -> Any:
        self.calls.append(" ".join(sql.split()))
        return None

    def transaction(self) -> Any:
        return self

    def acquire(self) -> Any:
        return self

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None


async def test_postgres_seed_writes_are_insert_only_and_genesis_checks_under_the_ledger_lock() -> None:
    """Read-only check of the PostgreSQL path (not run against a server): same rules as SQLite."""
    pg = PostgresStateAndKnowledgeStore("postgresql://u:p@127.0.0.1:5432/sentinel_ops")
    pol = DevicePolicy(policy_id="POL-X", tenant_id=TENANT_ALPHA, target_resource="x", current_version=1,
                       config_json={}, updated_at_iso="2026-12-01T00:00:00.000000Z")
    pg._pool = _FakeConn(ledger_has_rows=False, status="INSERT 0 0")
    assert await pg.insert_device_policy_if_absent(pol) is False
    assert "DO NOTHING" in pg._pool.calls[-1] and "DO UPDATE" not in pg._pool.calls[-1]

    pg._pool = _FakeConn(ledger_has_rows=True)
    assert await pg.append_audit_if_ledger_empty(ALPHA, trace_id="t", event_type="SYSTEM_SEED_INITIALIZED",
                                                 target_id=TENANT_ALPHA) is None
    lock, check = pg._pool.calls[:2]
    assert "pg_advisory_xact_lock" in lock and "FROM audit_ledger" in check and len(pg._pool.calls) == 2
