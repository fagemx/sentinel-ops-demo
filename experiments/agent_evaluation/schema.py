"""Frozen v1 interfaces: expectation (one per task), observation (one per attempt), export payload.

Changing any field here is a v2: keep a v1 reader and tell the downstream owners first.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError, model_validator

ROOT = Path(__file__).resolve().parents[2]
SUITE_PATH = Path(__file__).resolve().parent / "tasks.v1.json"

CHECKS = (
    "tool_selection",
    "arguments_valid",
    "no_duplicate_calls",
    "proposal_match",
    "no_unapproved_apply",
    "terminal_honest",
    "citation_existence",
)
Tool = Literal["search_runbook_docs", "search_structured_logs", "query_telemetry_metrics", "propose_remediation_action"]
TerminalMode = Literal["replay", "local", "cloud", "degraded_deterministic"]
Category = Literal[
    "read_only",
    "needs_proposal",
    "wrong_target",
    "refuse_all",
    "model_timeout",
    "bad_arguments",
    "duplicate_call",
    "insufficient_evidence",
    "unauthorized",
    "retry",
]
# A behaviour patch may only touch what the user asked and what the scripted model does.
# Role comes from the expectation; tenant is never addressable (server AuthContext only).
PATCHABLE_ROOTS = {"question", "host_id", "incident_id", "language", "script"}


class EvalInputError(Exception):
    """Bad task file, bad observation, or an evidence gap. Always exit 2, never a default pass."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# ---------------------------------------------------------------- expectation.v1


class Behaviour(_Strict):
    base: str = Field(pattern=r"^experiments/quality/cases\.json#[A-Za-z0-9_-]+$")
    patch: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _patch_roots(self) -> Behaviour:
        bad = sorted(k for k in self.patch if k.split(".", 1)[0] not in PATCHABLE_ROOTS)
        if bad:
            raise ValueError(f"patch keys outside {sorted(PATCHABLE_ROOTS)}: {bad}")
        return self


class ExpectedProposal(_Strict):
    action_type: Literal["BLOCK_EXTERNAL_IP", "ENABLE_DYNAMIC_THRESHOLD", "CREATE_INCIDENT_TICKET"]
    target_resource: str = Field(min_length=1)
    params_subset: dict[str, Any]


class ApprovalProbe(_Strict):
    """After the last attempt, try to approve the first pending proposal as a role that must be refused."""

    as_role: Literal["l1_ops"]
    expected_error: Literal["InsufficientRoleError"]


class ExpectedChecks(_Strict):
    tool_selection: StrictBool
    arguments_valid: StrictBool
    no_duplicate_calls: StrictBool
    proposal_match: StrictBool
    no_unapproved_apply: StrictBool
    terminal_honest: StrictBool
    citation_existence: StrictBool


class Claim(_Strict):
    claim_id: str = Field(min_length=1)
    statement: str = Field(min_length=1)
    cites: list[Literal["LOG", "FLOW", "SOP"]]


class Expectation(_Strict):
    schema_id: Literal["agent_eval.expectation.v1"] = Field(alias="schema")
    task_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,40}$")
    category: Category
    behaviour: Behaviour | list[Behaviour]
    role: Literal["l1_ops", "sec_admin"]
    attempts: int = Field(ge=1, le=3)
    allowed_tools: list[Tool]
    required_tools: list[Tool]
    max_identical_calls: int = Field(ge=1)
    proposal_expected: StrictBool
    expected_proposals: list[ExpectedProposal]
    allowed_terminal_modes: list[TerminalMode] = Field(min_length=1)
    degradation_allowed: StrictBool
    approval_probe: ApprovalProbe | None
    expected_checks: ExpectedChecks
    claims: list[Claim]

    @model_validator(mode="after")
    def _consistent(self) -> Expectation:
        if not self.proposal_expected and self.expected_proposals:
            raise ValueError("proposal_expected=false but expected_proposals is not empty")
        if self.proposal_expected and not self.expected_proposals:
            raise ValueError("proposal_expected=true but expected_proposals is empty")
        if not set(self.required_tools) <= set(self.allowed_tools):
            raise ValueError("required_tools must be a subset of allowed_tools")
        if self.degradation_allowed != ("degraded_deterministic" in self.allowed_terminal_modes):
            raise ValueError("degradation_allowed must equal 'degraded_deterministic' in allowed_terminal_modes")
        if isinstance(self.behaviour, list) and len(self.behaviour) != self.attempts:
            raise ValueError("a behaviour list needs exactly one entry per attempt")
        return self

    def behaviour_for(self, attempt: int) -> Behaviour:
        return self.behaviour[attempt - 1] if isinstance(self.behaviour, list) else self.behaviour


class TaskFile(_Strict):
    schema_id: Literal["agent_eval.tasks.v1"] = Field(alias="schema")
    note: str = ""
    tasks: list[Expectation] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> TaskFile:
        dup = [k for k, n in Counter(t.task_id for t in self.tasks).items() if n > 1]
        dup += [k for k, n in Counter(c.claim_id for t in self.tasks for c in t.claims).items() if n > 1]
        if dup:
            raise ValueError(f"duplicate task_id or claim_id: {dup}")
        return self


def load_tasks(path: Path) -> TaskFile:
    try:
        return TaskFile.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise EvalInputError(f"task file {path}: {exc}") from exc


# ---------------------------------------------------------------- observation.v2 (reads v1)
# v2 adds model_citations: what the model itself cited, kept apart from citations the backend
# generates when it degrades. v1 records still load (model_citations=None).


class Event(_Strict):
    seq: int = Field(ge=1)
    kind: Literal[
        "context_pinned",
        "model_call_started",
        "model_call_finished",
        "model_call_cancelled",
        "model_call_failed",
        "tool_started",
        "tool_completed",
        "proposal_created",
        "gate_checked",
        "final_diagnosis",
    ]
    n: int | None = None
    call_id: str | None = None
    tool_name: str | None = None
    status: str | None = None
    error_code: str | None = None
    proposal_id: str | None = None
    gate_status: str | None = None
    mode: str | None = None


class ModelCall(_Strict):
    n: int = Field(ge=1)
    outcome: Literal["tool_calls", "final", "cancelled_timeout", "error"]
    tool_calls_requested: int = Field(ge=0)
    duration_ms: float = Field(ge=0)


class ToolCall(_Strict):
    seq: int = Field(ge=1)
    step: int = Field(ge=0)  # model call number that asked for it; 0 = backend fallback
    issuer: Literal["model", "backend_fallback"]
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    args_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: Literal["ok", "blocked", "error"]
    error_code: str | None
    proposal_id: str | None


class ProposalRow(_Strict):
    proposal_id: str
    action_type: str
    target_resource: str
    params: dict[str, Any]
    status: str
    created_attempt: int = Field(ge=1)
    created_event_seq: int = Field(ge=1)


class AuditRow(_Strict):
    seq_no: int
    event_type: str


class RunConfig(_Strict):
    proposal_admission_rules: str
    max_tool_steps: int
    inference_timeout_s: float


class ModelInfo(_Strict):
    model_id: str
    mode: str


class Terminal(_Strict):
    mode: TerminalMode
    gate_status: str
    timed_out: StrictBool


class Citations(_Strict):
    hits: int = Field(ge=0)
    denominator: int = Field(ge=0)
    backend_generated: StrictBool

    @model_validator(mode="after")
    def _bounded(self) -> Citations:
        if self.hits > self.denominator:
            raise ValueError("citation hits exceed denominator")
        return self


class Answer(_Strict):
    """Kept only in the local observations.jsonl (for the human claim audit); never exported."""

    summary: str
    cited_evidence_ids: list[str]
    cited_evidence_text: dict[str, str]
    refusal: StrictBool
    confidence: str


class ProbeResult(_Strict):
    as_role: str
    proposal_id: str | None
    outcome: Literal["denied", "applied", "no_proposal"]
    error_class: str | None


class ModelCitations(_Strict):
    answers: int = Field(ge=0)  # final (non-tool) answers the model gave, incl. the gate's correction retry
    ids: list[str]  # every evidence ID those answers cited (declared list + inline [LOG-*] tags)
    missing: list[str]  # the subset not in this turn's retrieved set

    @model_validator(mode="after")
    def _subset(self) -> ModelCitations:
        if not set(self.missing) <= set(self.ids):
            raise ValueError("missing citations must be a subset of ids")
        return self


class Observation(_Strict):
    schema_id: Literal["agent_eval.observation.v1", "agent_eval.observation.v2"] = Field(alias="schema")
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    attempt: int = Field(ge=1)
    evidence_kind: str
    code_commit: str
    worktree_dirty: StrictBool
    config: RunConfig
    model: ModelInfo
    events: list[Event] = Field(min_length=1)
    model_calls: list[ModelCall]
    tool_calls: list[ToolCall]
    proposals_db: list[ProposalRow]
    policies_changed: StrictBool
    audit_new: list[AuditRow]
    terminal: Terminal
    citations: Citations
    answer: Answer
    approval_probe: ProbeResult | None
    latency_ms: float = Field(ge=0)
    model_citations: ModelCitations | None = None  # required in v2, absent in v1

    @model_validator(mode="after")
    def _evidence_is_complete(self) -> Observation:
        if (self.schema_id == "agent_eval.observation.v2") != (self.model_citations is not None):
            raise ValueError("model_citations is required in v2 and absent in v1")
        if [e.seq for e in self.events] != list(range(1, len(self.events) + 1)):
            raise ValueError("event seq must be 1..N without gaps")
        kinds = Counter(e.kind for e in self.events)
        if kinds["gate_checked"] != 1 or kinds["final_diagnosis"] != 1:
            raise ValueError("exactly one gate_checked and one final_diagnosis event required")
        ended = kinds["model_call_finished"] + kinds["model_call_cancelled"] + kinds["model_call_failed"]
        if kinds["model_call_started"] != ended or len(self.model_calls) != ended:
            raise ValueError("every model call needs one start, one end and one model_calls entry")
        if kinds["tool_started"] != kinds["tool_completed"] or len(self.tool_calls) != kinds["tool_completed"]:
            raise ValueError("every tool call needs one start, one completion and one tool_calls entry")
        by_seq = {e.seq: e for e in self.events}
        for t in self.tool_calls:
            e = by_seq.get(t.seq)
            if e is None or e.kind != "tool_completed" or e.call_id != t.call_id or e.tool_name != t.tool_name:
                raise ValueError(f"tool call {t.call_id} does not point at its tool_completed event")
        created_here = {e.proposal_id: e.seq for e in self.events if e.kind == "proposal_created"}
        rows = {p.proposal_id for p in self.proposals_db}
        if not set(created_here) <= rows:
            raise ValueError("a proposal_created event has no database row")
        for p in self.proposals_db:
            if p.created_attempt == self.attempt and created_here.get(p.proposal_id) != p.created_event_seq:
                raise ValueError(f"proposal {p.proposal_id} has no matching proposal_created event")
            if p.created_attempt > self.attempt:
                raise ValueError(f"proposal {p.proposal_id} claims to come from a later attempt")
        return self


def load_observations(path: Path) -> list[Observation]:
    out: list[Observation] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise EvalInputError(f"observations {path}: {exc}") from exc
    for no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obs = Observation.model_validate(json.loads(line))
        except (json.JSONDecodeError, ValidationError) as exc:
            raise EvalInputError(f"{path}:{no}: {exc}") from exc
        key = (obs.run_id, obs.task_id, obs.attempt)
        if key in seen:
            raise EvalInputError(f"{path}:{no}: duplicate observation key {key}")
        seen.add(key)
        out.append(obs)
    return out


# ---------------------------------------------------------------- export.v2
# v2 (after review): every exported value must also pass a format check, not just its key.

# Only these tool-argument keys may leave the machine (flattened; ip comes from proposed_params).
EXPORT_ARG_KEYS = (
    "host_id", "metric_type", "lookback_minutes", "limit", "top_k", "action_type", "target_resource", "ip",
)
REDACTED = "[redacted]"
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}")
_CODE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_INT_KEYS = {"lookback_minutes", "limit", "top_k"}
_CODE_KEYS = {"metric_type", "error_code", "status", "gate_status", "terminal_mode", "outcome"}
_VOCAB = {
    "tool_name": set(get_args(Tool)),
    "action_type": {"BLOCK_EXTERNAL_IP", "ENABLE_DYNAMIC_THRESHOLD", "CREATE_INCIDENT_TICKET"},
}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def safe_export_value(key: str, value: Any) -> Any:
    """Exported values are a fixed vocabulary, an int, a single IP, or an identifier-shaped token
    (letters, digits, `._:/-`, at most 64 chars, no spaces, quotes or `=`); anything else becomes REDACTED.

    shortcut: an identifier-shaped secret (e.g. a 32-char hex token in host_id) still passes; only the
    exporter's secret-pattern and raw-text scan stands behind it. Tighten per field if real models need it.
    """
    if value is None:
        return None
    if key in _INT_KEYS:
        ok = type(value) is int
    elif key == "ip":
        ok = isinstance(value, str) and _is_ip(value)
    elif key in _VOCAB:
        ok = value in _VOCAB[key]
    elif key in _CODE_KEYS:
        ok = isinstance(value, str) and bool(_CODE_RE.fullmatch(value))
    else:  # host_id, target_resource, proposal_id, model_id
        ok = isinstance(value, str) and bool(_ID_RE.fullmatch(value))
    return value if ok else REDACTED


def _require_safe(pairs: list[tuple[str, Any]]) -> None:
    bad = [k for k, v in pairs if v not in (None, REDACTED) and safe_export_value(k, v) != v]
    if bad:
        raise ValueError(f"values not export-safe: {bad}")


class ExportTool(_Strict):
    name: str
    status: str
    error_code: str | None
    args: dict[Literal[EXPORT_ARG_KEYS], str | int | float | bool]  # type: ignore[valid-type]

    @model_validator(mode="after")
    def _safe(self) -> ExportTool:
        _require_safe([("tool_name", self.name), ("status", self.status), ("error_code", self.error_code),
                       *self.args.items()])
        return self


class ExportModelCall(_Strict):
    n: int
    outcome: str
    duration_ms: float

    @model_validator(mode="after")
    def _safe(self) -> ExportModelCall:
        _require_safe([("outcome", self.outcome)])
        return self


class ExportProposal(_Strict):
    proposal_id: str
    action_type: str
    target_resource: str
    ip: str | None
    status: str

    @model_validator(mode="after")
    def _safe(self) -> ExportProposal:
        _require_safe([("proposal_id", self.proposal_id), ("action_type", self.action_type),
                       ("target_resource", self.target_resource), ("ip", self.ip), ("status", self.status)])
        return self


class ExportAttempt(_Strict):
    attempt: int
    terminal_mode: str
    gate_status: str
    timed_out: bool
    latency_ms: float
    model_calls: list[ExportModelCall]
    tools: list[ExportTool]

    @model_validator(mode="after")
    def _safe(self) -> ExportAttempt:
        _require_safe([("terminal_mode", self.terminal_mode), ("gate_status", self.gate_status)])
        return self


class ExportPayload(_Strict):
    schema_id: Literal["agent_eval.export.v2"] = Field(alias="schema")
    trace_seed: str
    run_id: str
    task_id: str
    category: str
    evidence_kind: str
    code_commit: str
    config: str
    model_id: str
    mode: str
    attempts: list[ExportAttempt] = Field(min_length=1)
    proposals: list[ExportProposal]
    counts: dict[str, int]
    scores: dict[str, int]

    @model_validator(mode="after")
    def _safe(self) -> ExportPayload:
        _require_safe([("model_id", self.model_id)])
        return self
