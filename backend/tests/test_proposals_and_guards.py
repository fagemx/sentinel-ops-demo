"""Tests for Anti-Self-DoS IP guard, ACID proposal approval concurrency, rollback fencing, and fail-closed config."""
from __future__ import annotations

import asyncio

import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.audit_crypto import compute_request_hash
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.errors import (
    IdempotencyMismatchError,
    InsufficientRoleError,
    ProposalExpiredError,
    ProtectedTargetError,
    RollbackSupersededError,
    ValidationFailedError,
    VersionConflictError,
)
from sentinel_ops.domain.models import ActionType, AuthContext, ProposalStatus, Role
from sentinel_ops.domain.network_guard import validate_external_block_ip


def _l1() -> AuthContext:
    return AuthContext(user_id="l1-duty", tenant_id=TENANT_ALPHA, roles=frozenset({Role.L1_OPS}))


def _sec() -> AuthContext:
    return AuthContext(
        user_id="sec-admin-1",
        tenant_id=TENANT_ALPHA,
        roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
    )


@pytest.mark.parametrize(
    "forbidden_ip",
    [
        "192.168.1.1",
        "10.0.0.1",
        "172.16.0.10",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",  # CGNAT
        "8.8.8.8",  # Root DNS
        "1.1.1.1",  # Root DNS
        "9.9.9.9",  # Root DNS
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:192.168.1.1",  # IPv4-mapped RFC1918
        "::ffff:8.8.8.8",  # IPv4-mapped public DNS
        "64:ff9b::127.0.0.1",  # NAT64 loopback
        "64:ff9b::8.8.8.8",  # NAT64 public DNS
        "2002:c0a8:0101::1",  # 6to4 192.168.1.1
        "185.220.101.0/24",  # CIDR range forbidden
        "185.220.101.42/32",  # Explicit CIDR suffix forbidden
        "203.0.113.1",  # Protected tenant WAN / TEST-NET
        "not-an-ip",
    ],
)
def test_block_ip_rejects_protected_public_infra_and_mapped_ipv6(forbidden_ip: str) -> None:
    """RT-02: Anti-Self-DoS blocks all private, mapped/tunneled IPv6, CIDR, and protected infra IPs."""
    with pytest.raises(ProtectedTargetError):
        validate_external_block_ip(
            forbidden_ip,
            extra_protected_cidrs=("104.18.7.192/32",),  # Simulated Cloud LLM gateway IP
        )


def test_block_ip_rejects_dynamic_cloud_llm_ip_and_accepts_global_attacker() -> None:
    with pytest.raises(ProtectedTargetError):
        validate_external_block_ip("104.18.7.192", extra_protected_cidrs=("104.18.7.192/32",))
    assert validate_external_block_ip("185.220.101.42") == "185.220.101.42"


@pytest.mark.asyncio
async def test_same_idempotency_key_10_parallel_requests_all_return_200_and_apply_once() -> None:
    """RT-05: 10 parallel approvals with same Idempotency-Key apply strictly once & keep valid hash chain."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        l1 = _l1()
        sec = _sec()

        # L1 creates proposal (read-only AI draft)
        proposal = await state.create_proposal(
            l1,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="bastion-gw-01",
            proposed_params={"ip": "185.220.101.42", "ttl_hours": 24},
            supporting_citation_ids=["LOG-1111", "FLOW-1001", "SOP-TBL-01"],
            risk_note="Block verified SSH brute-force + exfil attacker.",
            incident_id="INC-SSH-001",
        )
        assert proposal.status == ProposalStatus.PENDING_APPROVAL
        assert proposal.base_config_version == 1

        # L1 cannot approve!
        req_hash = compute_request_hash("POST", f"/api/v1/proposals/{proposal.proposal_id}/approve", {})
        with pytest.raises(InsufficientRoleError):
            await state.approve_proposal(
                l1,
                proposal_id=proposal.proposal_id,
                idempotency_key="idem-l1-blocked",
                request_hash=req_hash,
                trace_id="tr-l1",
            )

        # 10 concurrent SEC_ADMIN clicks with identical Idempotency-Key
        idem_key = "idem-approve-0001"
        results = await asyncio.gather(
            *[
                state.approve_proposal(
                    sec,
                    proposal_id=proposal.proposal_id,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    trace_id=f"tr-par-{i}",
                )
                for i in range(10)
            ]
        )

        fresh = [r for r in results if not r.replayed]
        replayed = [r for r in results if r.replayed]
        assert len(fresh) == 1
        assert len(replayed) == 9
        assert all(r.proposal.status == ProposalStatus.APPROVED_APPLIED for r in results)
        assert all(r.policy is not None and r.policy.current_version == 2 for r in results)

        # Policy version incremented strictly once
        policy = await state.get_device_policy(sec, "bastion-gw-01")
        assert policy is not None and policy.current_version == 2
        assert any(item["ip"] == "185.220.101.42" for item in policy.config_json["blocked_ips"])

        # Reusing same Idempotency-Key on a different payload MUST fail with 422
        wrong_hash = compute_request_hash("POST", "/api/v1/proposals/PROP-OTHER/approve", {})
        with pytest.raises(IdempotencyMismatchError):
            await state.approve_proposal(
                sec,
                proposal_id=proposal.proposal_id,
                idempotency_key=idem_key,
                request_hash=wrong_hash,
                trace_id="tr-mismatch",
            )

        # Audit chain remains 100% valid with exactly 1 approval event
        verify = await state.verify_audit_chain(sec)
        assert verify.chain_valid is True
        entries = await state.list_audit_entries(sec)
        applied_events = [e for e in entries if e.event_type == "PROPOSAL_APPROVED_APPLIED"]
        assert len(applied_events) == 1
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_rollback_blocked_when_newer_policy_version_exists() -> None:
    """RT-06: Rolling back Proposal #1 after Proposal #2 applied raises 409 ROLLBACK_SUPERSEDED."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        sec = _sec()

        p1 = await state.create_proposal(
            sec,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="bastion-gw-01",
            proposed_params={"ip": "185.220.101.42", "ttl_hours": 24},
            supporting_citation_ids=["LOG-1111"],
            risk_note="Apply #1",
        )
        r1 = await state.approve_proposal(
            sec,
            proposal_id=p1.proposal_id,
            idempotency_key="idem-p1-approve",
            request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p1.proposal_id}/approve", {}),
            trace_id="tr-p1",
        )
        assert r1.policy is not None and r1.policy.current_version == 2

        p2 = await state.create_proposal(
            sec,
            action_type=ActionType.ENABLE_DYNAMIC_THRESHOLD,
            target_resource="bastion-gw-01",
            proposed_params={"sigma_k": 3.0, "min_persist_windows": 3},
            supporting_citation_ids=["FLOW-1001"],
            risk_note="Apply #2",
        )
        r2 = await state.approve_proposal(
            sec,
            proposal_id=p2.proposal_id,
            idempotency_key="idem-p2-approve",
            request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p2.proposal_id}/approve", {}),
            trace_id="tr-p2",
        )
        assert r2.policy is not None and r2.policy.current_version == 3

        # Attempt to rollback p1 (applied v2) while policy is at v3 -> MUST fail 409!
        with pytest.raises(RollbackSupersededError):
            await state.rollback_proposal(
                sec,
                proposal_id=p1.proposal_id,
                idempotency_key="idem-p1-rollback",
                request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p1.proposal_id}/rollback", {}),
                trace_id="tr-rb1",
            )

        # Policy v3 must remain untouched!
        pol_after_denied = await state.get_device_policy(sec, "bastion-gw-01")
        assert pol_after_denied is not None and pol_after_denied.current_version == 3
        assert pol_after_denied.config_json["dynamic_threshold"]["enabled"] is True

        # Rolling back the latest proposal p2 (applied v3 == current v3) succeeds cleanly to v4!
        rb2 = await state.rollback_proposal(
            sec,
            proposal_id=p2.proposal_id,
            idempotency_key="idem-p2-rollback",
            request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p2.proposal_id}/rollback", {}),
            trace_id="tr-rb2",
        )
        assert rb2.proposal.status == ProposalStatus.ROLLED_BACK
        assert rb2.policy is not None and rb2.policy.current_version == 4
        assert rb2.policy.config_json["dynamic_threshold"]["enabled"] is False
        assert (await state.verify_audit_chain(sec)).chain_valid is True
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_proposal_expiry_version_conflict_and_deduplication() -> None:
    """Verify TTL expiry (410), version conflict (409), and RT-11 SUPERSEDED deduplication."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        sec = _sec()

        # 1. Deduplication: creating 2nd identical pending proposal marks 1st SUPERSEDED
        first = await state.create_proposal(
            sec,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="edge-fw-01",
            proposed_params={"ip": "45.155.205.93", "ttl_hours": 12},
            supporting_citation_ids=["LOG-3001"],
            risk_note="First draft",
            incident_id="INC-INJ-003",
        )
        second = await state.create_proposal(
            sec,
            action_type=ActionType.BLOCK_EXTERNAL_IP,
            target_resource="edge-fw-01",
            proposed_params={"ip": "45.155.205.93", "ttl_hours": 24},
            supporting_citation_ids=["LOG-3002"],
            risk_note="Updated draft",
            incident_id="INC-INJ-003",
        )
        refreshed_first = await state.get_proposal(sec, first.proposal_id)
        assert refreshed_first is not None and refreshed_first.status == ProposalStatus.SUPERSEDED
        assert second.status == ProposalStatus.PENDING_APPROVAL

        # 2. Expiry fencing (410)
        expired = await state.create_proposal(
            sec,
            action_type=ActionType.CREATE_INCIDENT_TICKET,
            target_resource="core-sw-02",
            proposed_params={"severity": "ERROR", "assignee_group": "net_infra_l2"},
            supporting_citation_ids=["LOG-2111"],
            risk_note="Already expired",
            ttl_minutes=-5,
        )
        with pytest.raises(ProposalExpiredError):
            await state.approve_proposal(
                sec,
                proposal_id=expired.proposal_id,
                idempotency_key="idem-expired",
                request_hash=compute_request_hash("POST", f"/api/v1/proposals/{expired.proposal_id}/approve", {}),
                trace_id="tr-exp",
            )

        # 3. Optimistic version conflict (409)
        p_stale = await state.create_proposal(
            sec,
            action_type=ActionType.CREATE_INCIDENT_TICKET,
            target_resource="bastion-gw-01",
            proposed_params={"severity": "CRITICAL", "assignee_group": "soc_l2"},
            supporting_citation_ids=["LOG-1111"],
            risk_note="Based on v1",
        )
        p_concurrent = await state.create_proposal(
            sec,
            action_type=ActionType.ENABLE_DYNAMIC_THRESHOLD,
            target_resource="bastion-gw-01",
            proposed_params={"sigma_k": 3.2, "min_persist_windows": 2},
            supporting_citation_ids=["FLOW-1001"],
            risk_note="Also based on v1",
        )
        await state.approve_proposal(
            sec,
            proposal_id=p_concurrent.proposal_id,
            idempotency_key="idem-win-v1",
            request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p_concurrent.proposal_id}/approve", {}),
            trace_id="tr-win",
        )
        with pytest.raises(VersionConflictError):
            await state.approve_proposal(
                sec,
                proposal_id=p_stale.proposal_id,
                idempotency_key="idem-lose-v1",
                request_hash=compute_request_hash("POST", f"/api/v1/proposals/{p_stale.proposal_id}/approve", {}),
                trace_id="tr-lose",
            )
    finally:
        telemetry.close()
        state.close()


def test_production_fail_closed_and_cloud_egress_lock() -> None:
    """RT-01 / RT-03 / RT-10: Production rejects default secrets; cloud mode blocked by default."""
    with pytest.raises(ValidationFailedError):
        Settings(llm_mode="cloud", allow_cloud_egress=False).validate_startup_invariants()

    with pytest.raises(ValidationFailedError):
        Settings(app_env="production").validate_startup_invariants()

    safe_prod = Settings(
        app_env="production",
        jwt_signing_key="a" * 40,
        csrf_secret_key="b" * 40,
        postgres_dsn="postgresql+asyncpg://sentinel:StrongProdPass991!@pg-internal:5432/sentinel_ops",
        clickhouse_ingest_password="StrongIngestPass992!",
        clickhouse_ro_password="StrongReadOnlyPass993!",
        llm_mode="local",
        allow_cloud_egress=False,
    )
    safe_prod.validate_startup_invariants()
