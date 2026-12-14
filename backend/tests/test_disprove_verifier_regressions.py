"""Regression suite locking in the Skeptical Disprove Verifier must-fix findings on a05128a.

- P0-01: `l1_ops` must never read `sec_admin` investigations (confidential SOP-SEC diagnoses).
- P2-01: Malformed upstream LLM payloads degrade to `degraded_deterministic`, never INTERNAL_ERROR.
- P2-02: Runtime Gate rejects comma-list / unbracketed / lowercase / full-width fabricated IDs.
- P2-05: Full audit ledger is SEC_ADMIN-only; non-admins get a masked structural view.
- P2-07: Version-conflict EXPIRED transitions are audited in-tx with dual-engine parity.
"""
from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.errors import ProposalExpiredError, VersionConflictError
from sentinel_ops.domain.models import ActionType, AuthContext, ProposalStatus, Role
from sentinel_ops.ports.model_provider import ModelMessage, ModelRequest
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import (
    ModelGateway,
    ModelUnavailableError,
    OpenAICompatibleProvider,
)
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest
from sentinel_ops.services.runtime_gate import RuntimeVerificationGate

_CONFIDENTIAL_QUESTION = "CANARY_SEC_TOKEN_9941 Break-Glass 緊急防火牆圍堵程序 bastion-gw-01 資料外傳"


def _sec(user_id: str = "sec-lead-alpha") -> AuthContext:
    return AuthContext(
        user_id=user_id,
        tenant_id=TENANT_ALPHA,
        roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
    )


def _l1(user_id: str = "l1-duty-alpha") -> AuthContext:
    return AuthContext(user_id=user_id, tenant_id=TENANT_ALPHA, roles=frozenset({Role.L1_OPS}))


async def _persona(client: httpx.AsyncClient, persona: str) -> dict[str, str]:
    resp = await client.post("/api/v1/auth/persona", json={"persona": persona})
    assert resp.status_code == 200
    client.cookies.clear()  # Bearer channel only (no Cookie CSRF path in this test)
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


# ----------------------------------------------------------------------------
# P0-01: Cross-role investigation history isolation
# ----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p0_01_l1_cannot_read_sec_admin_investigations_via_api() -> None:
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", timeout=60) as client:
            admin = await _persona(client, "sec_admin")
            l1 = await _persona(client, "l1_ops")

            async with client.stream(
                "POST",
                "/api/v1/copilot/investigate",
                json={"question": _CONFIDENTIAL_QUESTION, "incident_id": "INC-SSH-001"},
                headers=admin,
            ) as stream:
                admin_sse = "".join([chunk async for chunk in stream.aiter_text()])
            assert "final_diagnosis" in admin_sse
            assert "SOP-SEC" in admin_sse  # precondition: sec_admin diagnosis cites confidential SOP

            # Retrieval-layer ACL already denies the raw chunk ...
            assert (await client.get("/api/v1/runbooks/SOP-SEC-01", headers=l1)).status_code == 404

            # ... and the history API MUST NOT become a side channel (with and without incident filter).
            for params in ({"incident_id": "INC-SSH-001"}, {}):
                resp = await client.get("/api/v1/copilot/investigations", params=params, headers=l1)
                assert resp.status_code == 200
                body = resp.text
                assert "SOP-SEC" not in body
                assert "CANARY_SEC_TOKEN_9941" not in body
                assert "sec-lead-" not in body
                assert resp.json()["investigations"] == []

            # sec_admin still recovers its own history for F5 reload (RT-11).
            admin_hist = await client.get(
                "/api/v1/copilot/investigations", params={"incident_id": "INC-SSH-001"}, headers=admin
            )
            assert admin_hist.status_code == 200
            assert len(admin_hist.json()["investigations"]) == 1


@pytest.mark.asyncio
async def test_p0_01_sqlite_l1_sees_only_own_records_and_admin_sees_all() -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=ModelGateway(), state_store=state)

        sec_out = await orch.investigate(
            _sec(), InvestigationRequest(question=_CONFIDENTIAL_QUESTION, incident_id="INC-SSH-001")
        )
        l1_out = await orch.investigate(
            _l1(), InvestigationRequest(question="bastion-gw-01 異常外傳排查", incident_id="INC-SSH-001")
        )
        other_l1_out = await orch.investigate(
            _l1("l1-night-shift"), InvestigationRequest(question="core-sw-02 介面掉包", incident_id="INC-SW-002")
        )

        l1_view = await state.list_investigations(_l1())
        assert [r.investigation_id for r in l1_view] == [l1_out.investigation_id]
        serialized = json.dumps([r.model_dump() for r in l1_view], ensure_ascii=False)
        assert "SOP-SEC" not in serialized
        assert "CANARY_SEC_TOKEN_9941" not in serialized

        admin_ids = {r.investigation_id for r in await state.list_investigations(_sec())}
        assert admin_ids == {
            sec_out.investigation_id,
            l1_out.investigation_id,
            other_l1_out.investigation_id,
        }
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_p0_01_postgres_list_investigations_binds_owner_filter_for_non_admin() -> None:
    captured: list[tuple[str, tuple[Any, ...]]] = []

    class _FakePool:
        async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
            captured.append((sql, args))
            return []

    pg = PostgresStateAndKnowledgeStore("postgresql://u:p@127.0.0.1:5432/sentinel_ops")
    pg._pool = _FakePool()

    await pg.list_investigations(_l1(), incident_id="INC-SSH-001", limit=30)
    await pg.list_investigations(_sec(), limit=30)

    l1_sql, l1_args = captured[0]
    assert "user_id = $3" in l1_sql and "tenant_id = $1" in l1_sql
    assert l1_args == (TENANT_ALPHA, "INC-SSH-001", "l1-duty-alpha", 30)
    _, admin_args = captured[1]
    assert admin_args == (TENANT_ALPHA, None, None, 30)


# ----------------------------------------------------------------------------
# P2-01: Malformed upstream payloads degrade honestly
# ----------------------------------------------------------------------------
_MALFORMED_BODIES: list[tuple[str, dict[str, Any]]] = [
    ("html_error_page", {"text": "<html><body>502 Bad Gateway (corporate proxy)</body></html>"}),
    ("json_array_body", {"json": [1, 2, 3]}),
    ("choice_not_object", {"json": {"choices": [1]}}),
    ("message_not_object", {"json": {"choices": [{"message": "oops"}]}}),
    ("tool_calls_not_list", {"json": {"choices": [{"message": {"tool_calls": "x"}}]}}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("label", "body"), _MALFORMED_BODIES, ids=[b[0] for b in _MALFORMED_BODIES])
async def test_p2_01_provider_maps_malformed_payload_to_model_unavailable(
    monkeypatch: pytest.MonkeyPatch, label: str, body: dict[str, Any]
) -> None:
    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(200, request=httpx.Request("POST", url), **body)

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    provider = OpenAICompatibleProvider(mode="local", base_url="http://llm.invalid/v1", model_id="m")
    with pytest.raises(ModelUnavailableError):
        await provider.generate(ModelRequest(messages=[ModelMessage(role="user", content="hi")], tools=[]))


@pytest.mark.asyncio
async def test_p2_01_non_dict_tool_arguments_become_empty_dict(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "choices": [
            {
                "message": {
                    "content": None,
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "search_runbook_docs", "arguments": "[1, 2]"}},
                        {"id": "c2", "function": {"name": "search_runbook_docs", "arguments": 42}},
                    ],
                }
            }
        ]
    }

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(200, request=httpx.Request("POST", url), json=payload)

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    provider = OpenAICompatibleProvider(mode="local", base_url="http://llm.invalid/v1", model_id="m")
    resp = await provider.generate(ModelRequest(messages=[ModelMessage(role="user", content="hi")], tools=[]))
    assert [tc.arguments for tc in resp.tool_calls] == [{}, {}]


@pytest.mark.asyncio
async def test_p2_01_html_200_from_local_llm_degrades_deterministically(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(200, request=httpx.Request("POST", url), text="<html>proxy error</html>")

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        gateway = ModelGateway(
            initial_mode="local",
            local_provider=OpenAICompatibleProvider(mode="local", base_url="http://llm.invalid/v1", model_id="m"),
        )
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=gateway, state_store=state)
        events: list[str] = []

        async def cap(ev: str, payload: dict[str, Any]) -> None:
            events.append(ev)

        outcome = await orch.investigate(
            _sec(),
            InvestigationRequest(question="bastion-gw-01 異常外傳排查", incident_id="INC-SSH-001"),
            on_event=cap,
        )
        assert outcome.mode == "degraded_deterministic"
        assert outcome.gate_status == "degraded_model_unavailable"
        assert events[-1] == "final_diagnosis"
        assert "error" not in events
    finally:
        telemetry.close()
        state.close()


# ----------------------------------------------------------------------------
# P2-02: Loose citation sweep
# ----------------------------------------------------------------------------
def _diag(text: str, cited: list[str]) -> str:
    return json.dumps({"summary": text, "root_cause": "rc", "cited_evidence_ids": cited}, ensure_ascii=False)


@pytest.mark.parametrize(
    "text",
    [
        "見 [LOG-1004, LOG-99999]",
        "見 [LOG-1004] 與 LOG-99999",
        "見 [LOG-1004] [log-99999]",
        "見 [LOG-1004]【LOG-99999】",
        "見 [LOG-1004]；另參考 sop-sec-01",
        "見 [LOG-1004] (FLOW-9999)",
    ],
)
def test_p2_02_gate_rejects_non_canonical_fabricated_citations(text: str) -> None:
    res = RuntimeVerificationGate().verify(_diag(text, ["LOG-1004"]), retrieved_whitelist={"LOG-1004"})
    assert res.passed is False
    assert res.fabricated_ids


@pytest.mark.parametrize(
    "text",
    [
        "見 [LOG-1004]",
        "見 [LOG-1004, SOP-TBL-01]",
        "見 log-1004 與 [SOP-TBL-01]。",
        "SYSLOG-1 與 NETFLOW-77 不是證據 ID [LOG-1004]",
    ],
)
def test_p2_02_gate_accepts_whitelisted_ids_in_any_format(text: str) -> None:
    res = RuntimeVerificationGate().verify(
        _diag(text, ["LOG-1004"]), retrieved_whitelist={"LOG-1004", "SOP-TBL-01"}
    )
    assert res.passed is True, res.failure_reason


# ----------------------------------------------------------------------------
# P2-05: Audit ledger masking for non-admins
# ----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p2_05_l1_gets_masked_ledger_and_admin_gets_full_ledger() -> None:
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", timeout=60) as client:
            admin = await _persona(client, "sec_admin")
            l1 = await _persona(client, "l1_ops")
            async with client.stream(
                "POST",
                "/api/v1/copilot/investigate",
                json={"question": _CONFIDENTIAL_QUESTION, "incident_id": "INC-SSH-001"},
                headers=admin,
            ) as stream:
                _ = "".join([chunk async for chunk in stream.aiter_text()])

            full = await client.get("/api/v1/audit/ledger", headers=admin)
            assert full.status_code == 200
            assert full.json()["redacted"] is False
            assert "SOP-SEC" in full.text

            masked = await client.get("/api/v1/audit/ledger", headers=l1)
            assert masked.status_code == 200
            data = masked.json()
            assert data["redacted"] is True
            assert "SOP-SEC" not in masked.text
            assert len(data["entries"]) == len(full.json()["entries"])
            for entry in data["entries"]:
                assert entry["retrieved_evidence_ids"] == []
                assert entry["payload_diff"] == {}
                assert entry["record_hash"] and entry["prev_hash"]

            verify = await client.get("/api/v1/audit/verify", headers=l1)
            assert verify.status_code == 200
            assert verify.json()["chain_valid"] is True


# ----------------------------------------------------------------------------
# P2-07: Version-conflict EXPIRED transitions are audited (dual-engine parity)
# ----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p2_07_sqlite_version_conflict_expires_with_audit_row() -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        admin = _sec()
        target = "bastion-gw-01"
        common: dict[str, Any] = {
            "target_resource": target,
            "supporting_citation_ids": ["LOG-1004"],
            "risk_note": "regression",
            "incident_id": "INC-SSH-001",
        }
        prop_a = await state.create_proposal(
            admin,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            proposed_params={"ip": "185.220.101.42", "ttl_hours": 24},
            **common,
        )
        prop_b = await state.create_proposal(
            admin,
            action_type=ActionType.ENABLE_DYNAMIC_THRESHOLD,
            proposed_params={"sigma_k": 3.0, "min_persist_windows": 2},
            **common,
        )
        assert prop_a.base_config_version == prop_b.base_config_version

        await state.approve_proposal(
            admin, proposal_id=prop_a.proposal_id, idempotency_key="idem-a-001",
            request_hash="a" * 64, trace_id="tr-a",
        )
        before = len(await state.list_audit_entries(admin, limit=500))
        with pytest.raises(VersionConflictError):
            await state.approve_proposal(
                admin, proposal_id=prop_b.proposal_id, idempotency_key="idem-b-001",
                request_hash="b" * 64, trace_id="tr-b",
            )
        entries = await state.list_audit_entries(admin, limit=500)
        assert len(entries) == before + 1
        conflict = entries[-1]
        assert conflict.event_type == "PROPOSAL_VERSION_CONFLICT"
        assert conflict.target_id == prop_b.proposal_id
        assert conflict.payload_diff["expected_version"] == prop_b.base_config_version
        assert conflict.payload_diff["found_version"] == prop_b.base_config_version + 1

        statuses = {p.proposal_id: p.status for p in await state.list_proposals(admin)}
        assert statuses[prop_b.proposal_id] == ProposalStatus.EXPIRED
        assert (await state.verify_audit_chain(admin)).chain_valid is True
    finally:
        telemetry.close()
        state.close()


class _FakeTx:
    def __init__(self, log: list[str]) -> None:
        self._log = log

    async def __aenter__(self) -> _FakeTx:
        self._log.append("BEGIN")
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._log.append("ROLLBACK" if exc_type else "COMMIT")
        return False


class _FakeConn:
    def __init__(self, proposal_row: dict[str, Any], policy_version: int) -> None:
        self.tx_log: list[str] = []
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self._proposal_row = proposal_row
        self._policy_version = policy_version

    def transaction(self) -> _FakeTx:
        return _FakeTx(self.tx_log)

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        if "INSERT INTO idempotency_keys" in sql:
            return {"idempotency_key": args[1]}
        if "FROM action_proposals" in sql:
            return self._proposal_row
        if "FROM device_policies" in sql:
            return {
                "policy_id": "POL-1",
                "tenant_id": TENANT_ALPHA,
                "target_resource": self._proposal_row["target_resource"],
                "current_version": self._policy_version,
                "config_json": "{}",
                "updated_at_iso": format_utc_iso(utc_now()),
            }
        if "FROM audit_ledger" in sql:
            return None
        raise AssertionError(f"unexpected fetchrow: {sql}")

    async def execute(self, sql: str, *args: Any) -> str:
        self.executed.append((sql, args))
        return "OK"


class _FakeAcquire:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn

    async def __aenter__(self) -> _FakeConn:
        return self._conn

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


class _FakePgPool:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn

    def acquire(self) -> _FakeAcquire:
        return _FakeAcquire(self._conn)


def _pg_proposal_row(*, expires_delta: timedelta, base_version: int = 1) -> dict[str, Any]:
    now = utc_now()
    return {
        "proposal_id": "PROP-PGTEST001",
        "tenant_id": TENANT_ALPHA,
        "incident_id": "INC-SSH-001",
        "investigation_id": None,
        "action_type": ActionType.ENABLE_DYNAMIC_THRESHOLD.value,
        "target_resource": "bastion-gw-01",
        "proposed_params_json": json.dumps({"sigma_k": 3.0, "min_persist_windows": 2}),
        "before_snapshot_json": "{}",
        "after_snapshot_json": "{}",
        "base_config_version": base_version,
        "applied_config_version": None,
        "supporting_citation_ids_json": json.dumps(["LOG-1004"]),
        "risk_note": "regression",
        "status": ProposalStatus.PENDING_APPROVAL.value,
        "created_by_user_id": "sec-lead-alpha",
        "decided_by_user_id": None,
        "decision_reason": None,
        "created_at_iso": format_utc_iso(now - timedelta(minutes=5)),
        "expires_at_iso": format_utc_iso(now + expires_delta),
        "decided_at_iso": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("expires_delta", "policy_version", "expected_exc", "expected_event"),
    [
        (timedelta(minutes=30), 2, VersionConflictError, "PROPOSAL_VERSION_CONFLICT"),
        (timedelta(minutes=-1), 1, ProposalExpiredError, "PROPOSAL_EXPIRED"),
    ],
    ids=["version_conflict", "expired"],
)
async def test_p2_07_postgres_commits_expired_transition_and_audit_before_raising(
    expires_delta: timedelta,
    policy_version: int,
    expected_exc: type[Exception],
    expected_event: str,
) -> None:
    conn = _FakeConn(_pg_proposal_row(expires_delta=expires_delta), policy_version=policy_version)
    pg = PostgresStateAndKnowledgeStore("postgresql://u:p@127.0.0.1:5432/sentinel_ops")
    pg._pool = _FakePgPool(conn)

    with pytest.raises(expected_exc):
        await pg.approve_proposal(
            _sec(),
            proposal_id="PROP-PGTEST001",
            idempotency_key="idem-pg-001",
            request_hash="c" * 64,
            trace_id="tr-pg",
        )

    # Transaction COMMITTED (not rolled back) before the 409/410 surfaced.
    assert conn.tx_log == ["BEGIN", "COMMIT"]
    sqls = [sql for sql, _ in conn.executed]
    assert any("DELETE FROM idempotency_keys" in s for s in sqls)
    expire_updates = [
        args for sql, args in conn.executed if "UPDATE action_proposals" in sql
    ]
    assert expire_updates and expire_updates[0][0] == ProposalStatus.EXPIRED.value
    audit_inserts = [args for sql, args in conn.executed if "INSERT INTO audit_ledger" in sql]
    assert len(audit_inserts) == 1
    assert audit_inserts[0][5] == expected_event
    # Never touched device_policies on the unapprovable path.
    assert not any("UPDATE device_policies" in s for s in sqls)
