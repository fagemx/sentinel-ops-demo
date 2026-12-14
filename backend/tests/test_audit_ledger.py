"""Tamper-evident SHA-256 hash-chained audit ledger tests (including Hypothesis property tests)."""
from __future__ import annotations

import asyncio

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.domain.audit_crypto import compute_audit_hash, genesis_hash
from sentinel_ops.domain.models import AuthContext, Role


def _sec_admin(tenant_id: str = "tenant_alpha") -> AuthContext:
    return AuthContext(
        user_id="sec-lead-1",
        tenant_id=tenant_id,
        roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
        session_epoch=1,
    )


def test_audit_hash_canonical_order_independence() -> None:
    """Unsorted roles and evidence IDs MUST produce the exact same SHA-256 hash."""
    h1 = compute_audit_hash(
        prev_hash=genesis_hash("tenant_alpha"),
        seq_no=1,
        tenant_id="tenant_alpha",
        trace_id="trace-1",
        actor_user_id="alice",
        actor_roles=["sec_admin", "l1_ops"],
        event_type="PROPOSAL_APPROVED_APPLIED",
        target_id="PROP-01",
        retrieved_evidence_ids=["SOP-02", "LOG-1001", "FLOW-1001"],
        llm_mode="replay",
        model_id="deterministic",
        gate_status="passed",
        payload_diff={"b": 2, "a": 1},
        created_at_iso="2026-12-09T06:00:00.123456Z",
    )
    h2 = compute_audit_hash(
        prev_hash=genesis_hash("tenant_alpha"),
        seq_no=1,
        tenant_id="tenant_alpha",
        trace_id="trace-1",
        actor_user_id="alice",
        actor_roles=["l1_ops", "sec_admin"],
        event_type="PROPOSAL_APPROVED_APPLIED",
        target_id="PROP-01",
        retrieved_evidence_ids=["FLOW-1001", "SOP-02", "LOG-1001"],
        llm_mode="replay",
        model_id="deterministic",
        gate_status="passed",
        payload_diff={"a": 1, "b": 2},
        created_at_iso="2026-12-09T06:00:00.123456Z",
    )
    assert h1 == h2


@settings(max_examples=40, deadline=None)
@given(
    num_entries=st.integers(min_value=2, max_value=7),
    tamper_index_frac=st.floats(min_value=0.0, max_value=0.999),
    tamper_column=st.sampled_from(
        [
            "actor_user_id",
            "event_type",
            "target_id",
            "payload_diff_json",
            "created_at_iso",
            "prev_hash",
            "record_hash",
            "retrieved_evidence_ids_json",
        ]
    ),
    corrupt_suffix=st.text(
        alphabet=st.characters(min_codepoint=33, max_codepoint=122, blacklist_characters='\\"'),
        min_size=1,
        max_size=12,
    ),
)
def test_tamper_detection_property(
    num_entries: int,
    tamper_index_frac: float,
    tamper_column: str,
    corrupt_suffix: str,
) -> None:
    """Property: mutating ANY column of ANY historical audit_ledger row is 100% caught."""

    async def _run() -> None:
        store = SQLiteStateAndKnowledgeStore(":memory:")
        try:
            auth = _sec_admin("tenant_alpha")
            for idx in range(num_entries):
                await store.append_audit(
                    auth,
                    trace_id=f"tr-{idx}",
                    event_type="DIAGNOSIS_COMPLETED",
                    target_id=f"INC-{idx}",
                    retrieved_evidence_ids=[f"LOG-{1000 + idx}"],
                    payload_diff={"step": idx, "status": "ok"},
                )

            ok = await store.verify_audit_chain(auth)
            assert ok.chain_valid is True
            assert ok.checked_count == num_entries

            target_seq = int(tamper_index_frac * num_entries) + 1
            raw_conn = store.raw_connection
            row = raw_conn.execute(
                f"SELECT {tamper_column} FROM audit_ledger WHERE tenant_id = ? AND seq_no = ?",
                ("tenant_alpha", target_seq),
            ).fetchone()
            assert row is not None
            original_val = str(row[0])

            if tamper_column == "payload_diff_json":
                tampered_val = f'{{"tampered":"{corrupt_suffix}"}}'
            elif tamper_column == "retrieved_evidence_ids_json":
                tampered_val = f'["TAMPERED-{corrupt_suffix}"]'
            else:
                tampered_val = original_val + corrupt_suffix

            raw_conn.execute(
                f"UPDATE audit_ledger SET {tamper_column} = ? WHERE tenant_id = ? AND seq_no = ?",
                (tampered_val, "tenant_alpha", target_seq),
            )

            broken = await store.verify_audit_chain(auth)
            assert broken.chain_valid is False
            assert broken.broken_seq_no == target_seq
        finally:
            store.close()

    asyncio.run(_run())


@pytest.mark.asyncio
async def test_concurrent_audit_writes_preserve_linear_chain() -> None:
    """RT-07: Concurrent appends across two tenants never hit SQLITE_BUSY or fork chains."""
    store = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        alpha = _sec_admin("tenant_alpha")
        beta = _sec_admin("tenant_beta")

        tasks = [
            store.append_audit(
                alpha,
                trace_id=f"a-{i}",
                event_type="TOOL_EXECUTION",
                target_id=f"host-{i}",
                payload_diff={"i": i},
            )
            for i in range(25)
        ] + [
            store.append_audit(
                beta,
                trace_id=f"b-{i}",
                event_type="TOOL_EXECUTION",
                target_id=f"beta-host-{i}",
                payload_diff={"i": i},
            )
            for i in range(10)
        ]
        await asyncio.gather(*tasks)

        alpha_check = await store.verify_audit_chain(alpha)
        beta_check = await store.verify_audit_chain(beta)
        assert alpha_check.chain_valid is True
        assert alpha_check.checked_count == 25
        assert beta_check.chain_valid is True
        assert beta_check.checked_count == 10

        alpha_entries = await store.list_audit_entries(alpha)
        beta_entries = await store.list_audit_entries(beta)
        assert [e.seq_no for e in alpha_entries] == list(range(1, 26))
        assert alpha_entries[0].prev_hash == genesis_hash("tenant_alpha")
        assert beta_entries[0].prev_hash == genesis_hash("tenant_beta")
    finally:
        store.close()
