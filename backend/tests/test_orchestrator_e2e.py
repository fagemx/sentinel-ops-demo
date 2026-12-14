"""End-to-end bounded investigation tests across all 3 scenarios, honest refusal, and RT-04 attachment IDOR."""
from __future__ import annotations

from typing import Any

import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, TENANT_BETA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.errors import ResourceNotFoundError
from sentinel_ops.domain.models import ActionType, AttachmentRecord, AuthContext, ProposalStatus, Role
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import ModelGateway
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest


def _l1(tenant: str = TENANT_ALPHA, user_id: str = "l1-ops-e2e") -> AuthContext:
    return AuthContext(user_id=user_id, tenant_id=tenant, roles=frozenset({Role.L1_OPS}))


@pytest.mark.asyncio
async def test_e2e_ssh_exfil_investigation_parallel_tools_and_readonly_proposal() -> None:
    """Scenario 1: Parallel evidence gather, competing backup hypothesis ruled out, PENDING_APPROVAL draft only."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(
            tool_executor=tools, model_gateway=ModelGateway(), state_store=state
        )

        events: list[str] = []

        async def record_event(ev: str, payload: dict[str, Any]) -> None:
            events.append(ev)

        l1 = _l1()
        outcome = await orch.investigate(
            l1,
            InvestigationRequest(
                question="請分析 bastion-gw-01 異常外傳是否為夜間備份或帳號遭暴力破解？",
                incident_id="INC-SSH-001",
                language="zh-TW",
            ),
            on_event=record_event,
        )
        assert outcome.mode == "replay"
        assert outcome.gate_status == "passed"
        assert outcome.diagnosis.refusal is False
        assert "185.220.101.42" in outcome.diagnosis.root_cause
        assert any("備份" in h or "10.20.1.10" in h for h in outcome.diagnosis.ruled_out_hypotheses)
        assert set(outcome.diagnosis.cited_evidence_ids).issubset(set(outcome.retrieved_evidence_ids))

        # AI emitted PENDING_APPROVAL proposal but did NOT mutate device_policies!
        assert len(outcome.proposals) == 1
        prop = outcome.proposals[0]
        assert prop.action_type == ActionType.BLOCK_EXTERNAL_IP
        assert prop.proposed_params["ip"] == "185.220.101.42"
        assert prop.status == ProposalStatus.PENDING_APPROVAL

        policy = await state.get_device_policy(l1, "bastion-gw-01")
        assert policy is not None and policy.current_version == 1
        assert policy.config_json["blocked_ips"] == []

        # Event ordering & persistence for F5 reload
        assert events[0] == "context_pinned"
        assert "proposal_created" in events
        assert events[-2:] == ["gate_checked", "final_diagnosis"]

        saved = await state.list_investigations(l1, incident_id="INC-SSH-001")
        assert len(saved) == 1
        assert saved[0].investigation_id == outcome.investigation_id
        assert saved[0].status == "COMPLETED"
        assert (await state.verify_audit_chain(l1)).chain_valid is True
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_e2e_switch_crc_drift_rules_out_ddos_and_honest_refusal() -> None:
    """Scenario 2 rules out volumetric DDoS; unknown model query triggers honest refusal."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(
            tool_executor=tools, model_gateway=ModelGateway(), state_store=state
        )
        l1 = _l1()

        sw_out = await orch.investigate(
            l1,
            InvestigationRequest(
                question="core-sw-02 介面掉包是否為 DDoS 攻擊？",
                incident_id="INC-SW-002",
            ),
        )
        assert sw_out.mode == "replay"
        assert any("DDoS" in h for h in sw_out.diagnosis.ruled_out_hypotheses)
        assert len(sw_out.proposals) == 1
        assert sw_out.proposals[0].action_type == ActionType.CREATE_INCIDENT_TICKET
        assert sw_out.proposals[0].proposed_params["assignee_group"] == "net_infra_l2"

        # Honest refusal on unknown fictional hardware model
        refusal_out = await orch.investigate(
            l1,
            InvestigationRequest(question="請問 QuantumHyperDrive Z9999 的 CLI 韌體重設指令是什麼？"),
        )
        assert refusal_out.mode == "replay"
        assert refusal_out.diagnosis.refusal is True
        assert refusal_out.diagnosis.cited_evidence_ids == []
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_cross_tenant_attachment_idor_blocked_in_orchestrator() -> None:
    """RT-04: Using another tenant's attachment_id raises 404 before invoking any LLM."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        now_iso = format_utc_iso(utc_now())
        await state.save_attachment(
            AttachmentRecord(
                attachment_id="ATT-BETA-SECRET",
                tenant_id=TENANT_BETA,
                uploader_user_id="beta-user",
                filename="beta_secret.png",
                content_type="image/png",
                size_bytes=64,
                width=32,
                height=32,
                sha256_hex="deadbeef",
                storage_bytes_b64="iVBORw0KGgo=",
                created_at_iso=now_iso,
                expires_at_iso="2099-01-01T00:00:00.000000Z",
            )
        )
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(
            tool_executor=tools, model_gateway=ModelGateway(), state_store=state
        )

        with pytest.raises(ResourceNotFoundError):
            await orch.investigate(
                _l1(TENANT_ALPHA),
                InvestigationRequest(question="幫我判讀這張截圖", attachment_id="ATT-BETA-SECRET"),
            )
    finally:
        telemetry.close()
        state.close()
