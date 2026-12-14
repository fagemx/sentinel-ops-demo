"""Mechanical architecture conformance and ClickHouse readonly credential split tests."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from sentinel_ops.adapters.knowledge_ragflow_stub import RagflowKnowledgeAdapter
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_clickhouse import ClickHouseTelemetryStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.models import AuthContext, MetricType, Role
from sentinel_ops.ports.knowledge import KnowledgeStore
from sentinel_ops.ports.state_audit import StateAndAuditStore
from sentinel_ops.ports.telemetry import TelemetryStore


def test_arch_linter_passes() -> None:
    root = Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "check_arch.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "OK:" in proc.stdout


def test_all_adapters_conform_to_hexagonal_port_protocols() -> None:
    duck = DuckDBTelemetryStore(":memory:")
    sqlite = SQLiteStateAndKnowledgeStore(":memory:")
    ch = ClickHouseTelemetryStore(
        http_url="http://127.0.0.1:8123",
        database="sentinel_telemetry",
        ingest_user="sentinel_ingest",
        ingest_password="ingest_pw",
        ro_user="sentinel_ro",
        ro_password="ro_pw",
    )
    pg = PostgresStateAndKnowledgeStore("postgresql+asyncpg://u:p@127.0.0.1:5432/db")
    rf = RagflowKnowledgeAdapter(base_url="http://127.0.0.1:9380", api_key="k", dataset_id="ds")
    try:
        assert isinstance(duck, TelemetryStore)
        assert isinstance(ch, TelemetryStore)
        assert isinstance(sqlite, StateAndAuditStore)
        assert isinstance(sqlite, KnowledgeStore)
        assert isinstance(pg, StateAndAuditStore)
        assert isinstance(pg, KnowledgeStore)
        assert isinstance(rf, KnowledgeStore)
    finally:
        duck.close()
        sqlite.close()


@pytest.mark.asyncio
async def test_clickhouse_adapter_uses_strict_ro_credentials_and_param_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RT-01 & RT-09: Verify AI read queries ALWAYS use sentinel_ro + HTTP param_* + positionCaseInsensitive."""
    captured: list[dict[str, object]] = []

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: object) -> httpx.Response:
        captured.append({"url": url, **kwargs})
        return httpx.Response(status_code=200, text="")

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    ch = ClickHouseTelemetryStore(
        http_url="http://127.0.0.1:8123",
        database="sentinel_telemetry",
        ingest_user="sentinel_ingest",
        ingest_password="ingest_secret",
        ro_user="sentinel_ro",
        ro_password="ro_secret",
    )
    auth = AuthContext(user_id="l1", tenant_id="tenant_alpha", roles=frozenset({Role.L1_OPS}))

    await ch.query_telemetry_metrics(
        auth, host_id="bastion-gw-01", metric_type=MetricType.OUTBOUND_SPIKE, lookback_minutes=60
    )
    await ch.search_structured_logs(auth, keyword="ERR_SSH_AUTH_4012%", lookback_minutes=60, limit=10)

    assert len(captured) >= 4
    for call in captured:
        assert call["auth"] == ("sentinel_ro", "ro_secret")
        params = call["params"]
        assert isinstance(params, dict)
        assert params["param_tenant_id"] == "tenant_alpha"

    # Verify literal substring function is used (RT-09) and keyword is parameterized
    log_calls = [c for c in captured if "param_keyword" in (c["params"] or {})]  # type: ignore[operator]
    assert len(log_calls) >= 1
    assert log_calls[0]["params"]["param_keyword"] == "ERR_SSH_AUTH_4012%"  # type: ignore[index]
    sql_body = log_calls[0]["content"].decode("utf-8")  # type: ignore[union-attr]
    assert "positionCaseInsensitive(" in sql_body
    assert "ERR_SSH_AUTH_4012%" not in sql_body
