"""Core immutable domain models for SentinelOps.

Aligned 1:1 with docs/CONTRACTS_API_AND_TOOLS.md.
"""
from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Role(StrEnum):
    L1_OPS = "l1_ops"
    SEC_ADMIN = "sec_admin"


class Severity(StrEnum):
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 10,
    Severity.WARN: 20,
    Severity.ERROR: 30,
    Severity.CRITICAL: 40,
}


class MetricType(StrEnum):
    CPU_MEM = "cpu_mem"
    INTERFACE_DROP = "interface_drop"
    NETFLOW_TOP_TALKERS = "netflow_top_talkers"
    OUTBOUND_SPIKE = "outbound_spike"


class ActionType(StrEnum):
    BLOCK_EXTERNAL_IP = "BLOCK_EXTERNAL_IP"
    ENABLE_DYNAMIC_THRESHOLD = "ENABLE_DYNAMIC_THRESHOLD"
    CREATE_INCIDENT_TICKET = "CREATE_INCIDENT_TICKET"


class ProposalStatus(StrEnum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED_APPLIED = "APPROVED_APPLIED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"
    ROLLED_BACK = "ROLLED_BACK"


class IncidentStatus(StrEnum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    MITIGATED = "MITIGATED"
    RESOLVED = "RESOLVED"


class AuthContext(BaseModel):
    """Server-verified authentication & RBAC context (never client-supplied)."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    roles: frozenset[Role] = Field(min_length=1)
    session_epoch: int = Field(default=1, ge=1)
    session_id: str = Field(default="", max_length=128)

    def has_role(self, role: Role) -> bool:
        return role in self.roles

    @property
    def sorted_roles(self) -> list[str]:
        return sorted(r.value for r in self.roles)


class UserAccount(BaseModel):
    """Persisted enterprise operator account for production password authentication."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    username: str = Field(pattern=r"^[a-z0-9._@-]{3,64}$")
    password_hash: str = Field(min_length=20, max_length=512)
    roles: frozenset[Role] = Field(min_length=1)
    active: bool = True
    created_at_iso: str


class TelemetryPoint(BaseModel):
    model_config = ConfigDict(frozen=True)

    ts_iso: str
    host_id: str
    metric_name: str
    value: float
    baseline_mean: float
    baseline_std: float
    upper_bound: float
    lower_bound: float
    z_score: float
    is_anomaly: bool


class NetFlowRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    flow_id: str
    tenant_id: str
    ts_iso: str
    host_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_out: int
    bytes_in: int
    packets: int
    baseline_bytes_out: float
    z_score: float


class TelemetrySummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    host_id: str | None
    metric_type: MetricType
    lookback_minutes: int
    points: list[TelemetryPoint] = Field(default_factory=list)
    top_talkers: list[NetFlowRecord] = Field(default_factory=list)
    anomaly_count: int = 0
    max_z_score: float = 0.0
    summary_text: str = ""
    evidence_ids: list[str] = Field(default_factory=list)


class LogTemplateStat(BaseModel):
    model_config = ConfigDict(frozen=True)

    template_id: str
    pattern: str
    count: int
    sample_log_id: str
    severity: Severity


class LogRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    log_id: str
    tenant_id: str
    ts_iso: str
    host_id: str
    severity: Severity
    src_ip: str | None = None
    facility: str = "syslog"
    template_id: str
    template_pattern: str
    message: str


class LogSearchResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_matched: int
    templates: list[LogTemplateStat] = Field(default_factory=list)
    records: list[LogRecord] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str
    tenant_id: str
    title: str
    summary: str
    severity: Severity
    status: IncidentStatus = IncidentStatus.OPEN
    primary_host_id: str
    affected_hosts: list[str] = Field(default_factory=list)
    alert_count: int = 1
    anomaly_z_score: float = 0.0
    category: str = "general"
    created_at_iso: str
    updated_at_iso: str


class RunbookChunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    chunk_id: str
    tenant_id: str
    doc_id: str
    doc_title: str
    section_header: str
    table_header: str | None = None
    language: Literal["zh-TW", "en", "ja"] = "zh-TW"
    allowed_roles: frozenset[Role]
    confidential_on_prem_only: bool = False
    error_codes: list[str] = Field(default_factory=list)
    content: str
    rrf_score: float = 0.0
    bm25_rank: int | None = None
    vector_rank: int | None = None


# --- Strongly typed Action Proposal parameters (RT-02) ---


class BlockExternalIpParams(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ip: str = Field(min_length=3, max_length=45)
    ttl_hours: int = Field(ge=1, le=168)


class EnableDynamicThresholdParams(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sigma_k: float = Field(ge=2.0, le=5.0)
    min_persist_windows: int = Field(ge=1, le=6)


class CreateIncidentTicketParams(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    severity: Severity
    assignee_group: str = Field(min_length=2, max_length=64)


def validate_proposed_params(
    action_type: ActionType,
    raw_params: dict[str, Any],
    *,
    extra_protected_cidrs: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Validate action-specific params and enforce Anti-Self-DoS IP rules."""
    from sentinel_ops.domain.errors import ValidationFailedError
    from sentinel_ops.domain.network_guard import validate_external_block_ip

    try:
        if action_type == ActionType.BLOCK_EXTERNAL_IP:
            parsed = BlockExternalIpParams.model_validate(raw_params)
            canonical_ip = validate_external_block_ip(
                parsed.ip, extra_protected_cidrs=extra_protected_cidrs
            )
            return {"ip": canonical_ip, "ttl_hours": parsed.ttl_hours}
        if action_type == ActionType.ENABLE_DYNAMIC_THRESHOLD:
            parsed_dt = EnableDynamicThresholdParams.model_validate(raw_params)
            return parsed_dt.model_dump()
        if action_type == ActionType.CREATE_INCIDENT_TICKET:
            parsed_tk = CreateIncidentTicketParams.model_validate(raw_params)
            return {"severity": parsed_tk.severity.value, "assignee_group": parsed_tk.assignee_group}
    except Exception as exc:
        from sentinel_ops.domain.errors import SentinelOpsError

        if isinstance(exc, SentinelOpsError):
            raise
        raise ValidationFailedError(f"Invalid proposed_params for {action_type.value}: {exc}") from exc

    raise ValidationFailedError(f"Unsupported action_type: {action_type}")


class DevicePolicy(BaseModel):
    model_config = ConfigDict(frozen=True)

    policy_id: str
    tenant_id: str
    target_resource: str
    current_version: int = Field(ge=1)
    config_json: dict[str, Any] = Field(default_factory=dict)
    updated_at_iso: str


class ActionProposal(BaseModel):
    model_config = ConfigDict(frozen=True)

    proposal_id: str
    tenant_id: str
    incident_id: str | None = None
    investigation_id: str | None = None
    action_type: ActionType
    target_resource: str
    proposed_params: dict[str, Any]
    before_snapshot: dict[str, Any]
    after_snapshot: dict[str, Any]
    base_config_version: int = Field(ge=1)
    applied_config_version: int | None = None
    supporting_citation_ids: list[str] = Field(min_length=1)
    risk_note: str
    status: ProposalStatus
    created_by_user_id: str
    decided_by_user_id: str | None = None
    decision_reason: str | None = None
    created_at_iso: str
    expires_at_iso: str
    decided_at_iso: str | None = None


class AuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq_no: int = Field(ge=1)
    tenant_id: str
    trace_id: str
    actor_user_id: str
    actor_roles: list[str]
    event_type: str
    target_id: str
    retrieved_evidence_ids: list[str] = Field(default_factory=list)
    llm_mode: str = "none"
    model_id: str = "deterministic"
    gate_status: str = "passed"
    payload_diff: dict[str, Any] = Field(default_factory=dict)
    created_at_iso: str
    prev_hash: str
    record_hash: str

    @field_validator("actor_roles", "retrieved_evidence_ids", mode="before")
    @classmethod
    def _ensure_sorted_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        return sorted(str(v) for v in value)


class AuditVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: str
    chain_valid: bool
    checked_count: int
    broken_seq_no: int | None = None
    reason: str | None = None


class InvestigationRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    investigation_id: str
    tenant_id: str
    incident_id: str | None = None
    host_id: str | None = None
    user_id: str
    question: str
    mode: str
    model_id: str
    status: str
    diagnosis_json: dict[str, Any] = Field(default_factory=dict)
    tool_trace_json: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    created_at_iso: str
    updated_at_iso: str


class AttachmentRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    attachment_id: str
    tenant_id: str
    uploader_user_id: str
    filename: str
    content_type: str
    size_bytes: int
    width: int
    height: int
    sha256_hex: str
    storage_bytes_b64: str
    created_at_iso: str
    expires_at_iso: str


class OutboxStatus(StrEnum):
    PENDING = "PENDING"
    DISPATCHED = "DISPATCHED"
    FAILED_COMPENSATED = "FAILED_COMPENSATED"
    SKIPPED_LOCAL = "SKIPPED_LOCAL"


class OutboxOperation(StrEnum):
    APPLY = "APPLY"
    ROLLBACK = "ROLLBACK"


class OutboxEvent(BaseModel):
    """Transactional outbox record written atomically with proposal approve/rollback."""

    model_config = ConfigDict(frozen=True)

    outbox_id: str
    tenant_id: str
    proposal_id: str
    action_type: ActionType
    operation: OutboxOperation
    target_resource: str
    payload_json: dict[str, Any] = Field(default_factory=dict)
    status: OutboxStatus = OutboxStatus.PENDING
    attempts: int = Field(default=0, ge=0)
    last_error: str | None = None
    device_snapshot_json: dict[str, Any] = Field(default_factory=dict)
    created_at_iso: str
    updated_at_iso: str


class TelemetryBaseline(BaseModel):
    """Rolling non-anomalous baseline statistics for live Z-Score computation."""

    model_config = ConfigDict(frozen=True)

    mean: float
    std: float
    sample_count: int = Field(ge=0)


AllowedMetricName = Literal[
    "outbound_mbps",
    "interface_drop_pct",
    "crc_errors_per_min",
    "cpu_pct",
    "mem_pct",
]


class IngestMetricItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    metric_name: AllowedMetricName
    value: float = Field(ge=0.0, le=1_000_000.0)
    ts_iso: str | None = Field(default=None, max_length=64)
    baseline_mean: float | None = Field(default=None, ge=0.0, le=1_000_000.0)
    baseline_std: float | None = Field(default=None, gt=0.0, le=1_000_000.0)


class IngestNetFlowItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    flow_id: str | None = Field(default=None, pattern=r"^FLOW-[A-Z0-9_-]{3,64}$")
    host_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    src_ip: str = Field(min_length=3, max_length=45)
    dst_ip: str = Field(min_length=3, max_length=45)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP", min_length=1, max_length=16)
    bytes_out: int = Field(ge=0, le=100_000_000_000)
    bytes_in: int = Field(default=0, ge=0, le=100_000_000_000)
    packets: int = Field(default=1, ge=1, le=1_000_000_000)
    ts_iso: str | None = Field(default=None, max_length=64)
    baseline_bytes_out: float | None = Field(default=None, ge=0.0)
    baseline_std: float | None = Field(default=None, gt=0.0)


class IngestLogItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    log_id: str | None = Field(default=None, pattern=r"^LOG-[A-Z0-9_-]{3,64}$")
    host_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    severity: Severity = Severity.INFO
    src_ip: str | None = Field(default=None, min_length=3, max_length=45)
    facility: str = Field(default="syslog", min_length=1, max_length=32)
    message: str = Field(min_length=1, max_length=2000)
    ts_iso: str | None = Field(default=None, max_length=64)


class IngestMetricsRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[IngestMetricItem] = Field(min_length=1, max_length=1000)


class IngestNetFlowRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[IngestNetFlowItem] = Field(min_length=1, max_length=1000)


class IngestLogsRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[IngestLogItem] = Field(min_length=1, max_length=1000)


class ProposalDecisionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    proposal: ActionProposal
    policy: DevicePolicy | None = None
    audit_entry: AuditEntry
    replayed: bool = False
    outbox_event: OutboxEvent | None = None
