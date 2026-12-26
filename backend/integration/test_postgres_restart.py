"""Restart real PostgreSQL and the application independently, with replayed model output."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import asyncpg
import pytest
from fastapi.testclient import TestClient

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, TENANT_BETA
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings

HOST = "bastion-gw-01"
KEY = "restart-0001"
EXPECTED = (2, ["185.220.101.42"])


class LocalTelemetry(DuckDBTelemetryStore):
    """Adapt embedded telemetry to the container's async ClickHouse lifecycle."""

    async def bootstrap_schema(self) -> None:
        # DuckDB creates the schema in its constructor.
        pass

    async def close(self) -> None:
        super().close()


def run_app(dsn: str, proposal: str | None) -> dict[str, Any]:
    settings = Settings(
        _env_file=None, app_env="test", storage_profile="microservice", postgres_dsn=dsn,
        llm_mode="replay", allow_cloud_egress=False, embedding_provider="local_hash_multilingual",
        reranker_provider="none", correlator_enabled=False, actuation_webhook_url="",
    )
    with patch("sentinel_ops.api.container.ClickHouseTelemetryStore", return_value=LocalTelemetry(":memory:")):
        app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/health/ready").raise_for_status().json()["storage_profile"] == "microservice"
        auth = client.post("/api/v1/auth/persona", json={"persona": "sec_admin"}).raise_for_status()
        client.headers["Authorization"] = "Bearer " + auth.json()["access_token"]

        if proposal is not None:
            # Read before retrying: replay must not be what restores the setting.
            policies = client.get("/api/v1/policies").raise_for_status().json()["policies"]
            at_startup = next(p for p in policies if p["target_resource"] == HOST)
        else:
            at_startup = None
            sse = client.post("/api/v1/copilot/investigate", json={
                "question": "查 bastion-gw-01 SSH", "incident_id": "INC-SSH-001",
            }).raise_for_status()
            proposal = next(json.loads(line[5:])["proposal_id"] for line in sse.text.splitlines()
                            if line.startswith("data:") and '"proposal_id"' in line and '"action_type"' in line)
        result = client.post(f"/api/v1/proposals/{proposal}/approve", json={},
                             headers={"Idempotency-Key": KEY}).raise_for_status().json()
        policies = client.get("/api/v1/policies").raise_for_status().json()["policies"]
        current = next(p for p in policies if p["target_resource"] == HOST)
        audit = client.get("/api/v1/audit/verify").raise_for_status().json()
        return {"decision": result, "startup": at_startup, "current": current, "valid": audit["chain_valid"]}


def fresh_process(dsn: str, proposal: str | None = None) -> tuple[dict[str, Any], str]:
    # A new interpreter each time. Do not reuse the first app's container or connection pool.
    root = Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, __file__], cwd=root, timeout=60, capture_output=True, encoding="utf-8",
        input=json.dumps([dsn, proposal]),
        env={**os.environ, "PYTHONPATH": str(root / "backend"), "PYTHONUTF8": "1"},
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout), proc.stderr


async def snapshot(dsn: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read the persisted rows independently of the API and its idempotency cache."""
    db = await asyncpg.connect(dsn)
    try:
        identity = await db.fetchrow("""
            SELECT system_identifier, pg_postmaster_start_time() AS started,
                   (SELECT oid FROM pg_database WHERE datname=current_database()) AS db_oid
            FROM pg_control_system()
        """)
        data = await db.fetchval("""
            SELECT jsonb_build_object(
                'policies', (SELECT jsonb_agg(p ORDER BY tenant_id, policy_id) FROM device_policies p),
                'incidents', (SELECT jsonb_agg(i ORDER BY tenant_id, incident_id) FROM incidents i),
                'proposals', (SELECT jsonb_agg(p ORDER BY tenant_id, proposal_id) FROM action_proposals p),
                'events', (SELECT jsonb_agg(e ORDER BY tenant_id, outbox_id) FROM outbox_events e),
                'keys', (SELECT jsonb_agg(k ORDER BY tenant_id, idempotency_key) FROM idempotency_keys k),
                'audit', (SELECT jsonb_agg(a ORDER BY tenant_id, seq_no) FROM audit_ledger a)
            )
        """)
        return dict(identity), json.loads(data)
    finally:
        await db.close()


def policy(row: dict[str, Any]) -> tuple[int, list[str]]:
    return row["current_version"], [b["ip"] for b in row["config_json"]["blocked_ips"]]


def stored_policy(rows: dict[str, Any]) -> tuple[int, list[str]]:
    return policy(next(p for p in rows["policies"]
                       if p["tenant_id"] == TENANT_ALPHA and p["target_resource"] == HOST))


@pytest.mark.parametrize("missing_ledger", [False, True], ids=["intact", "missing-alpha-ledger"])
async def test_postgres_restart(postgres, missing_ledger: bool) -> None:
    first, _ = fresh_process(postgres.dsn)
    assert first["valid"] and first["decision"]["replayed"] is False
    assert policy(first["current"]) == EXPECTED
    server, approved = await snapshot(postgres.dsn)
    assert stored_policy(approved) == EXPECTED
    (proposal,) = approved["proposals"]
    pid = proposal["proposal_id"]
    assert (proposal["status"], proposal["applied_config_version"]) == ("APPROVED_APPLIED", 2)
    (event,) = approved["events"]
    assert (event["proposal_id"], event["operation"], event["status"], event["attempts"]) == (pid, "APPLY", "PENDING", 0)
    (key,) = approved["keys"]
    assert (key["idempotency_key"], key["status"]) == (KEY, "COMPLETED")
    (entry,) = [r for r in approved["audit"] if r["event_type"] == "PROPOSAL_APPROVED_APPLIED"]
    assert (entry["tenant_id"], entry["target_id"]) == (TENANT_ALPHA, pid)
    assert [entry["payload_diff_json"][v] for v in ("from_version", "to_version")] == [1, 2]

    if missing_ledger:
        # Fault injection only on the synthetic first tenant in this test's fresh cluster.
        db = await asyncpg.connect(postgres.dsn)
        try:
            await db.execute("DELETE FROM audit_ledger WHERE tenant_id=$1", TENANT_ALPHA)
        finally:
            await db.close()
    _, before = await snapshot(postgres.dsn)
    if missing_ledger:
        beta_history = [r for r in approved["audit"] if r["tenant_id"] == TENANT_BETA]
        assert [r["event_type"] for r in beta_history] == ["SYSTEM_SEED_INITIALIZED"]
        assert before == {**approved, "audit": beta_history}
    else:
        assert before == approved

    postgres.control("restart")
    restarted, persisted = await snapshot(postgres.dsn)
    assert restarted["started"] != server["started"]
    assert restarted["system_identifier"] == server["system_identifier"] and restarted["db_oid"] == server["db_oid"]
    assert persisted == before

    second, logs = fresh_process(postgres.dsn, pid)
    running, after = await snapshot(postgres.dsn)
    assert running == restarted
    # The cached reply can still say v2 while the actual policy has fallen back to v1.
    assert second["decision"] == {**first["decision"], "replayed": True}
    assert policy(second["startup"]) == stored_policy(after)
    assert stored_policy(after) == EXPECTED
    assert second["current"] == first["current"]
    assert second["valid"]
    warning = f"seed {TENANT_ALPHA}: audit ledger was empty"
    if missing_ledger:
        assert warning in logs and "kept them unchanged" in logs
        (genesis,) = [r for r in after["audit"] if r["tenant_id"] == TENANT_ALPHA]
        assert (genesis["seq_no"], genesis["event_type"]) == (1, "SYSTEM_SEED_INITIALIZED")
        after["audit"].remove(genesis)
    else:
        assert warning not in logs
    assert after == before


if __name__ == "__main__":
    print(json.dumps(run_app(*json.load(sys.stdin))))
