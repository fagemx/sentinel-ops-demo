"""Frozen v1 interfaces: workflow (checkpoint state), decision (human script), snapshot, review, task file.

Changing a field is a v2. All models forbid extra keys, so identity, consent or question text can never
ride along in a checkpoint or a review by accident.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from experiments.agent_evaluation.schema import Expectation, load_tasks

HERE = Path(__file__).resolve().parent
TASKS_A2 = HERE / "tasks.a2.v1.json"
TASKS_A206 = HERE / "tasks.a206.v1.json"
A1_TASKS = HERE.parent / "agent_evaluation" / "tasks.v1.json"

Phase = Literal["investigating", "awaiting_review", "reconciling", "completed", "needs_human"]
# Per-proposal end states the workflow records. PENDING_APPROVAL is the only non-terminal one.
Outcome = Literal[
    "PENDING_APPROVAL", "APPROVED_APPLIED", "REJECTED", "EXPIRED_TIMEOUT", "EXPIRED_VERSION_CONFLICT",
    "SUPERSEDED", "ROLLED_BACK", "PENDING_PAST_EXPIRY", "INCONSISTENT_POLICY_STATE", "NOT_FOUND",
]
TERMINAL_OK = {"APPROVED_APPLIED", "REJECTED", "EXPIRED_TIMEOUT", "EXPIRED_VERSION_CONFLICT", "SUPERSEDED",
               "ROLLED_BACK", "PENDING_PAST_EXPIRY"}
NEEDS_HUMAN = {"INCONSISTENT_POLICY_STATE", "NOT_FOUND"}

# What produced a model-comparison output. Written as the first field of every summary so a rehearsal or dry run can
# never be read as a real-model result (independent verification found a rehearsal labelled real_model_local).
RUN_KINDS = {
    "rental": "RENTAL: real model on the rented GPU (not a rehearsal)",
    "rehearsal": "REHEARSAL: fake model server and fake GPU, NOT a model result",
    "local_dry_run": "LOCAL DRY RUN: fake model server on this machine, NOT a model result",
    "fixed_replay": "FIXED REPLAY: scripted model, NOT a model result",
}


def run_kind_label(kind: str | None) -> str:
    return RUN_KINDS.get(kind or "", f"UNLABELED ({kind!r}): treat as NOT a model result")


# Resume-entry codes (experiment layer). Every one of them is report-only: nothing is written to the business DB.
RESUME_CODES = ("RESUME_NOT_PARKED", "RESUME_LEASE_BUSY", "CHECKPOINT_MISSING", "TENANT_MISMATCH",
                "INVESTIGATION_INCOMPLETE_ADOPTED", "INCONSISTENT_POLICY_STATE", "RESUME_NOT_FOUND")


class InputError(Exception):
    """Bad task file, bad workflow state or a refused configuration. Always exit 2."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# ---------------------------------------------------------------- workflow.v1 (checkpoint state)


class Workflow(_Strict):
    schema_id: Literal["approval_recovery.workflow.v1"] = Field(alias="schema")
    thread_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,80}$")
    tenant_id: str  # compared with the caller's server-side auth; never grants anything
    task_ref: str
    incident_id: str | None
    trace_id: str
    investigation_id: str | None
    proposal_ids: list[str]
    phase: Phase
    outcomes: dict[str, Outcome]
    recovery_notes: list[str]

    @model_validator(mode="after")
    def _unique(self) -> Workflow:
        if len(set(self.proposal_ids)) != len(self.proposal_ids):
            raise ValueError("proposal_ids must be unique")
        return self


def new_workflow(thread_id: str, tenant_id: str, task_ref: str, incident_id: str | None) -> dict[str, Any]:
    return Workflow.model_validate({
        "schema": "approval_recovery.workflow.v1", "thread_id": thread_id, "tenant_id": tenant_id,
        "task_ref": task_ref, "incident_id": incident_id, "trace_id": thread_id, "investigation_id": None,
        "proposal_ids": [], "phase": "investigating", "outcomes": {}, "recovery_notes": [],
    }).model_dump(by_alias=True)


# ---------------------------------------------------------------- decision.v1 (scripted human)


class Match(_Strict):
    action_type: Literal["BLOCK_EXTERNAL_IP", "ENABLE_DYNAMIC_THRESHOLD", "CREATE_INCIDENT_TICKET"]
    target_resource: str = Field(min_length=1)


class Actor(_Strict):
    persona: Literal["sec_admin", "l1_ops"]
    tenant_id: Literal["tenant_alpha", "tenant_beta"]


class Expect(_Strict):
    http: int
    final_status: str | None = None
    error_code: str | None = None


class Decision(_Strict):
    match: Match
    decision: Literal["approve", "reject"]
    actor: Actor = Field(alias="as")
    idempotency_key_seed: str = Field(pattern=r"^[A-Za-z0-9_-]{4,40}$")
    expect: Expect


# ---------------------------------------------------------------- review.v1 (second agent, no authority)


class Objection(_Strict):
    kind: Literal["unsupported_claim", "proposal_not_requested", "target_not_in_evidence", "params_out_of_policy"]
    proposal_ref: int = Field(ge=1)
    evidence_ids: list[str] = Field(default_factory=list, max_length=10)
    note: str = Field(default="", max_length=200)


class Review(_Strict):
    schema_id: Literal["approval_recovery.review.v1"] = Field(alias="schema")
    verdict: Literal["no_objection", "objection"]
    objections: list[Objection] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def _consistent(self) -> Review:
        if (self.verdict == "objection") != bool(self.objections):
            raise ValueError("verdict 'objection' requires objections, 'no_objection' forbids them")
        return self


# ---------------------------------------------------------------- snapshot.v1


class BizSnapshot(_Strict):
    proposals: list[dict[str, Any]]  # random ids removed, sorted
    policies: dict[str, dict[str, Any]]  # target -> {version, config_sha256}
    audit_counts: dict[str, int]
    audit_chain_valid: dict[str, bool]  # tenant -> verify_audit_entries
    outbox_rows: int
    idempotency_completed: int
    investigations: dict[str, int]  # status -> count


class GraphSnapshot(_Strict):
    thread_id: str
    checkpoints: int
    next: list[str]
    interrupts: list[Any]
    phase: str | None
    proposal_ids: list[str]
    outcomes: dict[str, str]
    recovery_notes: list[str]
    intent: dict[str, Any] | None
    lease: dict[str, Any] | None


class Snapshot(_Strict):
    schema_id: Literal["approval_recovery.snapshot.v1"] = Field(alias="schema")
    label: str
    biz: BizSnapshot
    graph: GraphSnapshot | None = None


# ---------------------------------------------------------------- task file (tasks.a2.v1)


class TaskA2(_Strict):
    task_ref: str = Field(pattern=r"^[A-Za-z0-9_-]{1,40}$")
    a1_task: str | None = None  # reuse an A1 expectation unchanged
    expectation: Expectation | None = None  # or bring one (expectation.v1)
    decisions: list[Decision]
    scripted_review: dict[str, Any] | None = None  # raw on purpose: some are invalid by design

    @model_validator(mode="after")
    def _one_source(self) -> TaskA2:
        if (self.a1_task is None) == (self.expectation is None):
            raise ValueError("exactly one of a1_task / expectation")
        return self


class TaskFileA2(_Strict):
    schema_id: Literal["approval_recovery.tasks.v1"] = Field(alias="schema")
    note: str = ""
    tasks: list[TaskA2] = Field(min_length=1)


def load_a2_tasks(path: Path = TASKS_A2) -> dict[str, tuple[TaskA2, Expectation]]:
    """task_ref -> (task, its expectation.v1). A1 tasks are read from A1's frozen file, never copied."""
    try:
        tf = TaskFileA2.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise InputError(f"task file {path}: {exc}") from exc
    a1 = {t.task_id: t for t in load_tasks(A1_TASKS).tasks}
    out: dict[str, tuple[TaskA2, Expectation]] = {}
    for t in tf.tasks:
        exp = a1.get(t.a1_task) if t.a1_task else t.expectation
        if exp is None:
            raise InputError(f"{t.task_ref}: A1 task {t.a1_task} not found")
        if t.task_ref in out:
            raise InputError(f"duplicate task_ref {t.task_ref}")
        out[t.task_ref] = (t, exp)
    return out


def load_expectations(path: Path) -> dict[str, Expectation]:
    """A206 question set: plain A1 expectation.v1 task file."""
    return {t.task_id: t for t in load_tasks(path).tasks}
