"""Single-source-of-truth SHA-256 hash-chain verifier for audit ledgers."""
from __future__ import annotations

from collections.abc import Sequence

from sentinel_ops.domain.audit_crypto import compute_audit_hash, genesis_hash
from sentinel_ops.domain.models import AuditEntry, AuditVerificationResult


def verify_audit_entries(tenant_id: str, entries: Sequence[AuditEntry]) -> AuditVerificationResult:
    """Verify monotonic seq_no, prev_hash links, tenant scope, and SHA-256 digests."""
    if not entries:
        return AuditVerificationResult(
            tenant_id=tenant_id,
            chain_valid=True,
            checked_count=0,
            broken_seq_no=None,
            reason=None,
        )

    expected_prev = genesis_hash(tenant_id)
    for expected_seq, entry in enumerate(entries, start=1):
        if entry.tenant_id != tenant_id:
            return AuditVerificationResult(
                tenant_id=tenant_id,
                chain_valid=False,
                checked_count=expected_seq,
                broken_seq_no=entry.seq_no,
                reason=f"Tenant mismatch at seq {entry.seq_no}: found '{entry.tenant_id}'.",
            )
        if entry.seq_no != expected_seq:
            return AuditVerificationResult(
                tenant_id=tenant_id,
                chain_valid=False,
                checked_count=expected_seq,
                broken_seq_no=entry.seq_no,
                reason=f"Sequence gap or reorder: expected seq_no={expected_seq}, found {entry.seq_no}.",
            )
        if entry.prev_hash != expected_prev:
            return AuditVerificationResult(
                tenant_id=tenant_id,
                chain_valid=False,
                checked_count=expected_seq,
                broken_seq_no=entry.seq_no,
                reason=f"Broken prev_hash link at seq_no={entry.seq_no}.",
            )

        recomputed = compute_audit_hash(
            prev_hash=entry.prev_hash,
            seq_no=entry.seq_no,
            tenant_id=entry.tenant_id,
            trace_id=entry.trace_id,
            actor_user_id=entry.actor_user_id,
            actor_roles=entry.actor_roles,
            event_type=entry.event_type,
            target_id=entry.target_id,
            retrieved_evidence_ids=entry.retrieved_evidence_ids,
            llm_mode=entry.llm_mode,
            model_id=entry.model_id,
            gate_status=entry.gate_status,
            payload_diff=entry.payload_diff,
            created_at_iso=entry.created_at_iso,
        )
        if recomputed != entry.record_hash:
            return AuditVerificationResult(
                tenant_id=tenant_id,
                chain_valid=False,
                checked_count=expected_seq,
                broken_seq_no=entry.seq_no,
                reason=f"Record hash mismatch at seq_no={entry.seq_no}: payload or hash was tampered.",
            )
        expected_prev = entry.record_hash

    return AuditVerificationResult(
        tenant_id=tenant_id,
        chain_valid=True,
        checked_count=len(entries),
        broken_seq_no=None,
        reason=None,
    )
