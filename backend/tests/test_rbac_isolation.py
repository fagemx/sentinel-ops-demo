"""Zero-trust RBAC pre-filtering and multi-tenant isolation tests (with Hypothesis)."""
from __future__ import annotations

import asyncio

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sentinel_ops.adapters.seed_data import (
    TENANT_ALPHA,
    TENANT_BETA,
    build_seed_runbook_chunks,
    seed_environment,
)
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.models import AttachmentRecord, AuthContext, MetricType, Role


def _auth(tenant: str, role: Role, user_id: str) -> AuthContext:
    return AuthContext(
        user_id=user_id,
        tenant_id=tenant,
        roles=frozenset({role}),
        session_epoch=1,
    )


@pytest.fixture(scope="module")
def seeded_knowledge_store() -> SQLiteStateAndKnowledgeStore:
    store = SQLiteStateAndKnowledgeStore(":memory:")
    asyncio.run(store.upsert_chunks(build_seed_runbook_chunks()))
    yield store
    store.close()


@settings(max_examples=50, deadline=None)
@given(
    query=st.one_of(
        st.sampled_from(
            [
                "CANARY_SEC_TOKEN_9941",
                "Break-Glass 緊急防火牆圍堵程序",
                "機密資安主管應變手冊 ops_svc",
                "法務取證 Session Epoch 撤銷",
                "BETA_CONFIDENTIAL_RUNBOOK_3312",
                "sec_admin confidential break-glass",
                "ERR_SSH_AUTH_4012",
                "SW-PORT-9042",
                "防火牆封鎖",
            ]
        ),
        st.text(
            alphabet=st.characters(whitelist_categories=("L", "N", "Zs"), min_codepoint=32, max_codepoint=0x9FFF),
            min_size=2,
            max_size=40,
        ).filter(lambda s: len(s.strip()) >= 2),
    ),
    mode=st.sampled_from(["hybrid_rrf", "vector_only", "bm25_only"]),
)
def test_acl_prefilter_zero_leak_property(
    seeded_knowledge_store: SQLiteStateAndKnowledgeStore,
    query: str,
    mode: str,
) -> None:
    """Property: L1_OPS querying ANY keyword hits ZERO sec_admin-only or cross-tenant chunks."""
    l1 = _auth(TENANT_ALPHA, Role.L1_OPS, "l1-duty-01")
    results = asyncio.run(
        seeded_knowledge_store.search_runbooks(l1, query=query, top_k=8, mode=mode)  # type: ignore[arg-type]
    )
    for chunk in results:
        assert chunk.tenant_id == TENANT_ALPHA
        assert Role.L1_OPS in chunk.allowed_roles
        assert not chunk.chunk_id.startswith("SOP-SEC-")
        assert "CANARY_SEC_TOKEN_9941" not in chunk.content
        assert "BETA_CONFIDENTIAL_RUNBOOK_3312" not in chunk.content


@pytest.mark.asyncio
async def test_sec_admin_can_retrieve_confidential_sop_and_cloud_egress_excludes_it() -> None:
    """SEC_ADMIN retrieves SOP-SEC locally, while exclude_on_prem_only=True blocks cloud egress (RT-10)."""
    store = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await store.upsert_chunks(build_seed_runbook_chunks())
        l1 = _auth(TENANT_ALPHA, Role.L1_OPS, "l1-user")
        sec = _auth(TENANT_ALPHA, Role.SEC_ADMIN, "sec-lead")

        # L1 cannot fetch even by direct chunk ID
        assert await store.get_chunk_by_id(l1, "SOP-SEC-01") is None

        # SEC_ADMIN retrieves confidential SOP on-prem
        sec_hits = await store.search_runbooks(sec, query="CANARY_SEC_TOKEN_9941 Break-Glass 圍堵", top_k=5)
        assert any(c.chunk_id.startswith("SOP-SEC-") for c in sec_hits)

        # RT-10: Cloud egress mode hard-excludes confidential_on_prem_only chunks even for SEC_ADMIN
        cloud_safe_hits = await store.search_runbooks(
            sec,
            query="CANARY_SEC_TOKEN_9941 Break-Glass 圍堵",
            top_k=8,
            exclude_on_prem_only=True,
        )
        assert all(not c.confidential_on_prem_only for c in cloud_safe_hits)
        assert all("CANARY_SEC_TOKEN_9941" not in c.content for c in cloud_safe_hits)
    finally:
        store.close()


@pytest.mark.asyncio
async def test_cross_tenant_isolation_telemetry_state_and_attachments() -> None:
    """Zero cross-tenant data leakage across OLAP telemetry, incidents, policies, audit, and attachments."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)

        alpha_admin = _auth(TENANT_ALPHA, Role.SEC_ADMIN, "alpha-admin")
        beta_admin = _auth(TENANT_BETA, Role.SEC_ADMIN, "beta-admin")
        alpha_l1_other = _auth(TENANT_ALPHA, Role.L1_OPS, "alpha-l1-2")
        alpha_l1_owner = _auth(TENANT_ALPHA, Role.L1_OPS, "alpha-l1-1")

        # 1. Telemetry logs & metrics strictly pinned to auth.tenant_id
        alpha_logs = await telemetry.search_structured_logs(
            alpha_admin, keyword="BETA_ONLY_SECRET_7788", lookback_minutes=180
        )
        assert alpha_logs.total_matched == 0
        assert alpha_logs.records == []

        beta_logs = await telemetry.search_structured_logs(
            beta_admin, keyword="BETA_ONLY_SECRET_7788", lookback_minutes=180
        )
        assert beta_logs.total_matched == 10

        alpha_beta_host = await telemetry.query_telemetry_metrics(
            alpha_admin, host_id="beta-core-01", metric_type=MetricType.CPU_MEM, lookback_minutes=180
        )
        assert alpha_beta_host.points == []
        assert alpha_beta_host.top_talkers == []

        # 2. Incidents & Device Policies isolated
        assert await state.get_incident(alpha_admin, "INC-BETA-001") is None
        assert await state.get_device_policy(alpha_admin, "beta-core-01") is None
        assert len(await state.list_incidents(beta_admin)) == 1

        # 3. RT-04 Attachment ownership & cross-tenant IDOR protection
        now_iso = format_utc_iso(utc_now())
        att = AttachmentRecord(
            attachment_id="ATT-001",
            tenant_id=TENANT_ALPHA,
            uploader_user_id=alpha_l1_owner.user_id,
            filename="terminal.png",
            content_type="image/png",
            size_bytes=128,
            width=64,
            height=64,
            sha256_hex="abc123",
            storage_bytes_b64="iVBORw0KGgo=",
            created_at_iso=now_iso,
            expires_at_iso="2099-01-01T00:00:00.000000Z",
        )
        await state.save_attachment(att)

        assert await state.get_attachment(alpha_l1_owner, "ATT-001") is not None
        assert await state.get_attachment(alpha_admin, "ATT-001") is not None
        assert await state.get_attachment(alpha_l1_other, "ATT-001") is None  # Different L1 user blocked
        assert await state.get_attachment(beta_admin, "ATT-001") is None  # Cross-tenant blocked
    finally:
        telemetry.close()
        state.close()
