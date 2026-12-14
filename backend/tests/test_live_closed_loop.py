"""End-to-end tests for Route B: bounded live ingest, correlator, and transactional outbox."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.models import (
    ActionType,
    AuthContext,
    IncidentStatus,
    IngestLogItem,
    IngestMetricItem,
    IngestNetFlowItem,
    OutboxEvent,
    OutboxOperation,
    OutboxStatus,
    Role,
    Severity,
)
from sentinel_ops.ports.actuation import ActuationResult
from sentinel_ops.services.correlator import IncidentCorrelator
from sentinel_ops.services.ingest import TelemetryIngestService
from sentinel_ops.services.outbox_dispatcher import OutboxDispatcher


class _FakeActuationGateway:
    """In-memory firewall gateway verifying snapshot -> dispatch -> compensate flow."""

    def __init__(self, *, should_fail: bool = False) -> None:
        self.should_fail = should_fail
        self.blocked_ips: dict[str, set[str]] = {}
        self.dispatched_ids: list[str] = []
        self.compensated_ids: list[str] = []

    async def fetch_snapshot(self, *, tenant_id: str, target_resource: str) -> dict[str, Any]:
        return {
            "tenant_id": tenant_id,
            "target_resource": target_resource,
            "blocked_ips": sorted(self.blocked_ips.get(target_resource, set())),
        }

    async def dispatch(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult:
        if self.should_fail:
            return ActuationResult(ok=False, detail="Simulated firewall API HTTP 503", status_code=503)
        self.dispatched_ids.append(event.outbox_id)
        ip = str(event.payload_json.get("proposed_params", {}).get("ip") or "")
        bucket = self.blocked_ips.setdefault(event.target_resource, set())
        if event.operation == OutboxOperation.APPLY and ip:
            bucket.add(ip)
        elif event.operation == OutboxOperation.ROLLBACK and ip:
            bucket.discard(ip)
        return ActuationResult(
            ok=True,
            detail=f"{event.operation.value} applied",
            status_code=200,
            device_snapshot={"blocked_ips": sorted(bucket)},
        )

    async def compensate(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult:
        self.compensated_ids.append(event.outbox_id)
        restored = set(pre_snapshot.get("blocked_ips") or [])
        self.blocked_ips[event.target_resource] = restored
        return ActuationResult(ok=True, detail="Restored pre-change snapshot", status_code=200)


def test_ingest_api_zero_trust_key_binding_and_validation() -> None:
    """Ingest endpoints reject missing/bad keys, forbid client tenant_id, and auto-mint IDs."""
    app = create_app(
        Settings(app_env="development", storage_profile="embedded", llm_mode="replay"),
        seed_on_startup=False,
    )
    with TestClient(app) as client:
        # Missing X-Ingest-Key -> 401
        r_no_key = client.post(
            "/api/v1/ingest/logs",
            json={"items": [{"host_id": "web-01", "message": "hello"}]},
        )
        assert r_no_key.status_code == 401

        # Wrong key -> 401
        r_bad_key = client.post(
            "/api/v1/ingest/logs",
            headers={"X-Ingest-Key": "wrong-key"},
            json={"items": [{"host_id": "web-01", "message": "hello"}]},
        )
        assert r_bad_key.status_code == 401

        # Client attempting to inject tenant_id in body -> 422 extra_forbidden
        r_extra = client.post(
            "/api/v1/ingest/logs",
            headers={"X-Ingest-Key": "dev-ingest-alpha"},
            json={"tenant_id": "tenant_beta", "items": [{"host_id": "web-01", "message": "hello"}]},
        )
        assert r_extra.status_code == 422

        # Valid machine ingest -> auto-mints LOG-LIVE-* & FLOW-LIVE-* and auto-provisions policy v1
        r_logs = client.post(
            "/api/v1/ingest/logs",
            headers={"X-Ingest-Key": "dev-ingest-alpha"},
            json={
                "items": [
                    {
                        "host_id": "intranet_server",
                        "severity": "CRITICAL",
                        "src_ip": "185.220.101.50",
                        "facility": "suricata",
                        "message": "ET SCAN Possible Nmap User-Agent Observed",
                    }
                ]
            },
        )
        assert r_logs.status_code == 200
        body = r_logs.json()
        assert body["tenant_id"] == "tenant_alpha"
        assert body["ingested"] == 1
        assert body["sample_log_ids"][0].startswith("LOG-LIVE-")

        # Authenticate as tenant_alpha to verify auto-provisioned policy v1
        login = client.post("/api/v1/auth/persona", json={"persona": "sec_admin", "tenant_id": "tenant_alpha"})
        token = login.json()["access_token"]
        pols = client.get("/api/v1/policies", headers={"Authorization": f"Bearer {token}"})
        assert pols.status_code == 200
        targets = {p["target_resource"] for p in pols.json()["policies"]}
        assert "intranet_server" in targets


def test_ingest_api_fails_closed_in_production_without_keys() -> None:
    app = create_app(
        Settings(
            app_env="production",
            storage_profile="embedded",
            llm_mode="replay",
            jwt_signing_key="a" * 40,
            csrf_secret_key="b" * 40,
            postgres_dsn="postgresql+asyncpg://prod:StrongPass99!@db:5432/ops",
            clickhouse_ingest_password="StrongChIngestPassword99!",
            clickhouse_ro_password="StrongChRoPassword99!",
        ),
        seed_on_startup=False,
    )
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/ingest/logs",
            headers={"X-Ingest-Key": "dev-ingest-alpha"},
            json={"items": [{"host_id": "web-01", "message": "should fail closed"}]},
        )
        assert resp.status_code == 401


@pytest.mark.asyncio
async def test_live_closed_loop_ingest_correlate_approve_outbox_and_recovery() -> None:
    """Full Route B loop: ingest baseline -> attack -> correlate OPEN -> approve -> outbox APPLY -> recover MITIGATED -> rollback."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        ingest = TelemetryIngestService(telemetry_store=telemetry, state_store=state)
        correlator = IncidentCorrelator(
            telemetry_store=telemetry,
            state_store=state,
            recovery_quiet_seconds=10,
        )
        gateway = _FakeActuationGateway()
        dispatcher = OutboxDispatcher(state_store=state, actuation_gateway=gateway, max_attempts=2)

        now = utc_now()
        # 1. Stream 5 normal baseline metrics & flows (no baselines supplied -> rolling baseline computed!)
        for idx in range(5):
            ts = format_utc_iso(now - timedelta(minutes=10 - idx))
            await ingest.ingest_metrics(
                "tenant_alpha",
                [IngestMetricItem(host_id="intranet_server", metric_name="outbound_mbps", value=0.08 + idx * 0.005, ts_iso=ts)],
            )
            await ingest.ingest_netflow(
                "tenant_alpha",
                [
                    IngestNetFlowItem(
                        host_id="intranet_server",
                        src_ip="10.143.2.50",
                        dst_ip="10.143.2.4",
                        dst_port=443,
                        bytes_out=40_000,
                        ts_iso=ts,
                    )
                ],
            )
        assert await correlator.correlate_tenant("tenant_alpha") == []

        # 2. Stream live attack burst from 185.220.101.50
        atk_ts = format_utc_iso(now - timedelta(seconds=20))
        await ingest.ingest_metrics(
            "tenant_alpha",
            [IngestMetricItem(host_id="intranet_server", metric_name="outbound_mbps", value=12.4, ts_iso=atk_ts)],
        )
        flow_res = await ingest.ingest_netflow(
            "tenant_alpha",
            [
                IngestNetFlowItem(
                    host_id="intranet_server",
                    src_ip="185.220.101.50",
                    dst_ip="192.168.230.122",
                    dst_port=80,
                    bytes_out=85_000_000,
                    ts_iso=atk_ts,
                )
            ],
        )
        log_res = await ingest.ingest_logs(
            "tenant_alpha",
            [
                IngestLogItem(
                    host_id="intranet_server",
                    severity=Severity.CRITICAL,
                    src_ip="185.220.101.50",
                    facility="suricata",
                    message="ET SCAN Possible Nmap User-Agent Observed -> WebShell RCE",
                    ts_iso=atk_ts,
                )
            ],
        )

        # 3. Correlator automatically opens INC-LIVE-INTRANET-SERVER-SEC
        incidents = await correlator.correlate_tenant("tenant_alpha")
        assert len(incidents) == 1
        inc = incidents[0]
        assert inc.incident_id == "INC-LIVE-INTRANET-SERVER-SEC"
        assert inc.status == IncidentStatus.OPEN
        assert inc.anomaly_z_score >= 10.0
        assert "185.220.101.50" in inc.summary

        # 4. Create & human-approve BLOCK_EXTERNAL_IP -> atomic outbox APPLY event created
        sec_auth = AuthContext(
            user_id="sec-lead-alpha",
            tenant_id="tenant_alpha",
            roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
        )
        prop = await state.create_proposal(
            sec_auth,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="intranet_server",
            proposed_params={"ip": "185.220.101.50", "ttl_hours": 24},
            supporting_citation_ids=[log_res["sample_log_ids"][0], flow_res["sample_flow_ids"][0]],
            risk_note="Block verified attacker IP.",
            incident_id=inc.incident_id,
        )
        dec = await state.approve_proposal(
            sec_auth,
            proposal_id=prop.proposal_id,
            idempotency_key="idem-live-apply-1",
            request_hash="hash-apply-1",
            trace_id="tr-live-1",
        )
        assert dec.outbox_event is not None
        assert dec.outbox_event.operation == OutboxOperation.APPLY
        assert dec.outbox_event.status == OutboxStatus.PENDING

        # 5. Outbox dispatcher actuates firewall gateway -> 185.220.101.50 actually blocked!
        dispatched = await dispatcher.dispatch_pending_once()
        assert len(dispatched) == 1
        assert dispatched[0].status == OutboxStatus.DISPATCHED
        assert "185.220.101.50" in gateway.blocked_ips["intranet_server"]

        # 6. Post-block recovery: 2 normal metrics arrive -> incident auto-transitions to MITIGATED!
        for offset_s in (4, 1):
            await ingest.ingest_metrics(
                "tenant_alpha",
                [
                    IngestMetricItem(
                        host_id="intranet_server",
                        metric_name="outbound_mbps",
                        value=0.09,
                        ts_iso=format_utc_iso(now - timedelta(seconds=offset_s)),
                    )
                ],
            )
        recovered = await correlator.correlate_tenant("tenant_alpha")
        assert recovered[0].status == IncidentStatus.MITIGATED

        # 7. Human rollback -> outbox ROLLBACK removes block from firewall gateway!
        rb = await state.rollback_proposal(
            sec_auth,
            proposal_id=prop.proposal_id,
            idempotency_key="idem-live-rb-1",
            request_hash="hash-rb-1",
            trace_id="tr-live-2",
        )
        assert rb.outbox_event is not None
        assert rb.outbox_event.operation == OutboxOperation.ROLLBACK
        rb_dispatched = await dispatcher.dispatch_pending_once()
        assert len(rb_dispatched) == 1
        assert rb_dispatched[0].status == OutboxStatus.DISPATCHED
        assert "185.220.101.50" not in gateway.blocked_ips["intranet_server"]

        # Hash-chained audit ledger stays 100% intact across all outbox events
        verify = await state.verify_audit_chain(sec_auth)
        assert verify.chain_valid is True
        assert verify.checked_count >= 5
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_outbox_dispatcher_compensates_and_audits_on_terminal_failure() -> None:
    """When external device rejects actuation after max_attempts, dispatcher compensates & records audit."""
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        sec_auth = AuthContext(
            user_id="sec-lead-alpha",
            tenant_id="tenant_alpha",
            roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
        )
        from sentinel_ops.domain.models import DevicePolicy

        await state.upsert_device_policy(
            DevicePolicy(
                policy_id="POL-fw-01",
                tenant_id="tenant_alpha",
                target_resource="fw-01",
                current_version=1,
                config_json={"blocked_ips": [], "dynamic_threshold": {"enabled": False}, "open_tickets": []},
                updated_at_iso=format_utc_iso(utc_now()),
            )
        )
        prop = await state.create_proposal(
            sec_auth,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="fw-01",
            proposed_params={"ip": "185.220.101.50", "ttl_hours": 24},
            supporting_citation_ids=["LOG-LIVE-001"],
            risk_note="Test failure compensation",
        )
        dec = await state.approve_proposal(
            sec_auth,
            proposal_id=prop.proposal_id,
            idempotency_key="idem-fail-1",
            request_hash="hash-fail-1",
            trace_id="tr-fail-1",
        )
        assert dec.outbox_event is not None

        failing_gw = _FakeActuationGateway(should_fail=True)
        dispatcher = OutboxDispatcher(state_store=state, actuation_gateway=failing_gw, max_attempts=2)

        first = await dispatcher.dispatch_pending_once()
        assert first[0].status == OutboxStatus.PENDING
        assert first[0].attempts == 1
        assert failing_gw.compensated_ids == []

        second = await dispatcher.dispatch_pending_once()
        assert second[0].status == OutboxStatus.FAILED_COMPENSATED
        assert second[0].attempts == 2
        assert failing_gw.compensated_ids == [dec.outbox_event.outbox_id]

        verify = await state.verify_audit_chain(sec_auth)
        assert verify.chain_valid is True
    finally:
        state.close()
