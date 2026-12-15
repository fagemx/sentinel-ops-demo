"""Port protocol for OLTP state, ACID proposal transitions, and hash-chained audit ledger."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from sentinel_ops.domain.models import (
    ActionProposal,
    ActionType,
    AttachmentRecord,
    AuditEntry,
    AuditVerificationResult,
    AuthContext,
    DevicePolicy,
    Incident,
    InvestigationRecord,
    OutboxEvent,
    OutboxStatus,
    ProposalDecisionResult,
    ProposalStatus,
    UserAccount,
)


@runtime_checkable
class StateAndAuditStore(Protocol):
    """ACID state store enforcing global lock ordering (Step 0 -> 1 -> 2 -> 3 -> 4)."""

    async def ping(self) -> bool: ...

    # --- Incidents ---
    async def upsert_incident(self, incident: Incident) -> None: ...

    async def insert_incident_if_absent(self, incident: Incident) -> bool:
        """Insert only; an existing row is never changed. True if a row was written."""
        ...

    async def list_incidents(self, auth: AuthContext) -> list[Incident]: ...

    async def get_incident(self, auth: AuthContext, incident_id: str) -> Incident | None: ...

    # --- Device Policies ---
    async def upsert_device_policy(self, policy: DevicePolicy) -> None: ...

    async def insert_device_policy_if_absent(self, policy: DevicePolicy) -> bool:
        """Insert only; an existing row is never changed. True if a row was written."""
        ...

    async def get_device_policy(
        self, auth: AuthContext, target_resource: str
    ) -> DevicePolicy | None: ...

    async def list_device_policies(self, auth: AuthContext) -> list[DevicePolicy]: ...

    # --- Action Proposals & ACID Human Approval State Machine ---
    async def create_proposal(
        self,
        auth: AuthContext,
        *,
        action_type: ActionType,
        target_resource: str,
        proposed_params: dict[str, Any],
        supporting_citation_ids: Sequence[str],
        risk_note: str,
        incident_id: str | None = None,
        investigation_id: str | None = None,
        ttl_minutes: int = 30,
        trace_id: str = "system",
        extra_protected_cidrs: tuple[str, ...] = (),
    ) -> ActionProposal: ...

    async def list_proposals(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        status: ProposalStatus | None = None,
    ) -> list[ActionProposal]: ...

    async def get_proposal(self, auth: AuthContext, proposal_id: str) -> ActionProposal | None: ...

    async def approve_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str = "Approved via SentinelOps Console",
    ) -> ProposalDecisionResult: ...

    async def reject_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str,
    ) -> ProposalDecisionResult: ...

    async def rollback_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str = "Rolled back via SentinelOps Console",
    ) -> ProposalDecisionResult: ...

    # --- Tamper-Evident Hash-Chained Audit Ledger ---
    async def append_audit(
        self,
        auth: AuthContext,
        *,
        trace_id: str,
        event_type: str,
        target_id: str,
        retrieved_evidence_ids: Sequence[str] = (),
        llm_mode: str = "none",
        model_id: str = "deterministic",
        gate_status: str = "passed",
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry: ...

    async def append_audit_if_ledger_empty(
        self,
        auth: AuthContext,
        *,
        trace_id: str,
        event_type: str,
        target_id: str,
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry | None:
        """Append only into an empty tenant ledger; check and append share one transaction. None if not empty."""
        ...

    async def list_audit_entries(self, auth: AuthContext, *, limit: int = 200) -> list[AuditEntry]: ...

    async def verify_audit_chain(self, auth: AuthContext) -> AuditVerificationResult: ...

    # --- Investigations & Attachments (F5 reload & RT-04/RT-11) ---
    async def save_investigation(self, record: InvestigationRecord) -> None: ...

    async def list_investigations(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        """Tenant-pinned history. Non-`SEC_ADMIN` callers MUST only see their own
        `user_id` records (cross-role confidential SOP diagnoses never leak to L1)."""
        ...

    async def save_attachment(self, record: AttachmentRecord) -> None: ...

    async def get_attachment(
        self, auth: AuthContext, attachment_id: str
    ) -> AttachmentRecord | None: ...

    # --- Session Epoch Revocation (RT-03) ---
    async def get_session_epoch(self, tenant_id: str, user_id: str) -> int: ...

    async def bump_session_epoch(self, tenant_id: str, user_id: str) -> int: ...

    # --- Enterprise Operator Accounts (Production Login) ---
    async def upsert_user(self, user: UserAccount) -> None: ...

    async def get_user_by_username(self, username: str) -> UserAccount | None: ...

    async def list_users(self, tenant_id: str) -> list[UserAccount]: ...

    # --- Transactional Outbox Events (Actuation Queue) ---
    async def list_outbox_events(
        self,
        auth: AuthContext,
        *,
        status: OutboxStatus | None = None,
        limit: int = 100,
    ) -> list[OutboxEvent]: ...

    async def list_pending_outbox_events(self, *, limit: int = 50) -> list[OutboxEvent]: ...

    async def update_outbox_event(
        self,
        tenant_id: str,
        outbox_id: str,
        *,
        status: OutboxStatus,
        attempts: int,
        last_error: str | None = None,
        device_snapshot_json: dict[str, Any] | None = None,
    ) -> OutboxEvent | None: ...
