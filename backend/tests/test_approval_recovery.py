"""Approval recovery, pure logic only (no langgraph, no subprocess): outcome decision table, workflow
phase, intent/lease semantics on a throw-away SQLite file, schema rejection samples, review parsing,
and the restart seed guard. Multi-process tests live in experiments/approval_recovery/tests (A2 venv).
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from experiments.approval_recovery import stores
from experiments.approval_recovery.reviewer import parse_review
from experiments.approval_recovery.schema import (
    Decision,
    InputError,
    Review,
    Workflow,
    load_a2_tasks,
    new_workflow,
)

NOW = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)


def _prop(status: str, **kw: object) -> dict[str, object]:
    base = {"status": status, "target_resource": "bastion-gw-01", "applied_config_version": None,
            "decision_reason": None, "expires_at_iso": (NOW + timedelta(minutes=10)).isoformat()}
    return {**base, **kw}


@pytest.mark.parametrize(("prop", "versions", "want"), [
    (None, {}, "NOT_FOUND"),
    (_prop("APPROVED_APPLIED", applied_config_version=2), {"bastion-gw-01": 2}, "APPROVED_APPLIED"),
    (_prop("APPROVED_APPLIED", applied_config_version=2), {"bastion-gw-01": 3}, "APPROVED_APPLIED"),
    (_prop("APPROVED_APPLIED", applied_config_version=2), {"bastion-gw-01": 1}, "INCONSISTENT_POLICY_STATE"),
    (_prop("APPROVED_APPLIED", applied_config_version=2), {}, "INCONSISTENT_POLICY_STATE"),
    (_prop("EXPIRED", decision_reason="Version conflict: expected v1, found v2"), {}, "EXPIRED_VERSION_CONFLICT"),
    (_prop("EXPIRED", decision_reason="Proposal expired before approval"), {}, "EXPIRED_TIMEOUT"),
    (_prop("PENDING_APPROVAL"), {}, "PENDING_APPROVAL"),
    (_prop("PENDING_APPROVAL", expires_at_iso=(NOW - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")), {},
     "PENDING_PAST_EXPIRY"),
    (_prop("REJECTED"), {}, "REJECTED"),
    (_prop("SUPERSEDED"), {}, "SUPERSEDED"),
    (_prop("ROLLED_BACK"), {}, "ROLLED_BACK"),
])
def test_outcome_decision_table(prop, versions, want) -> None:
    assert stores.classify_outcome(prop, versions, NOW) == want


@pytest.mark.parametrize(("outcomes", "notes", "want"), [
    ({"a": "PENDING_APPROVAL", "b": "APPROVED_APPLIED"}, [], "awaiting_review"),
    ({"a": "REJECTED", "b": "EXPIRED_VERSION_CONFLICT"}, [], "completed"),
    ({"a": "INCONSISTENT_POLICY_STATE"}, [], "needs_human"),
    ({"a": "REJECTED"}, ["adopted_incomplete_investigation"], "needs_human"),
    ({}, [], "completed"),
])
def test_workflow_phase(outcomes, notes, want) -> None:
    assert stores.workflow_phase(outcomes, notes) == want


def test_intent_is_upserted_and_counts_reruns(tmp_path: Path) -> None:
    ck = tmp_path / "ckpt.sqlite"
    stores.write_intent(ck, "th", "tenant_alpha", "T02", "INC-SSH-001", "INV-1")
    stores.write_intent(ck, "th", "tenant_alpha", "T02", "INC-SSH-001", "INV-2", rerun=True)
    row = stores.read_row(ck, "ar_intents", "th")
    assert (row["investigation_id"], row["reruns"]) == ("INV-2", 1)
    assert stores.read_row(ck, "ar_intents", "other") is None


def test_lease_semantics(tmp_path: Path) -> None:
    ck = tmp_path / "ckpt.sqlite"
    alive = {100: True, 200: True}
    assert stores.acquire_lease(ck, "th", "n1", 100, now=1000.0, alive=alive.get) == (True, "free")
    assert stores.acquire_lease(ck, "th", "n2", 200, now=1001.0, alive=alive.get) == (False, "held_by_pid_100")
    alive[100] = False
    assert stores.acquire_lease(ck, "th", "n2", 200, now=1002.0, alive=alive.get) == (True, "owner_dead")
    assert stores.acquire_lease(ck, "th", "n3", 300, now=1002.0 + stores.LEASE_TTL_S, alive=lambda p: True) \
        == (True, "expired")
    stores.release_lease(ck, "th", "n2")  # not the owner any more: no effect
    assert stores.read_row(ck, "ar_leases", "th")["owner_nonce"] == "n3"
    stores.release_lease(ck, "th", "n3")
    assert stores.read_row(ck, "ar_leases", "th") is None


def test_pid_alive_for_self_and_impossible_pid() -> None:
    import os

    assert stores.pid_alive(os.getpid()) is True
    assert stores.pid_alive(0) is False


WF_OK = new_workflow("ar-T02", "tenant_alpha", "T02", "INC-SSH-001")


@pytest.mark.parametrize("extra", [{"roles": ["sec_admin"]}, {"approved": True}, {"approver": "x"},
                                   {"access_token": "t"}, {"question": "q"}])
def test_workflow_rejects_identity_consent_and_text(extra) -> None:
    with pytest.raises(ValidationError):
        Workflow.model_validate({**WF_OK, **extra})


def test_workflow_rejects_bad_phase_and_duplicate_ids() -> None:
    Workflow.model_validate(WF_OK)
    with pytest.raises(ValidationError):
        Workflow.model_validate({**WF_OK, "phase": "approved"})
    with pytest.raises(ValidationError):
        Workflow.model_validate({**WF_OK, "proposal_ids": ["P1", "P1"]})


DEC_OK = {"match": {"action_type": "BLOCK_EXTERNAL_IP", "target_resource": "bastion-gw-01"}, "decision": "approve",
          "as": {"persona": "sec_admin", "tenant_id": "tenant_alpha"}, "idempotency_key_seed": "T02-block-approve",
          "expect": {"http": 200, "final_status": "APPROVED_APPLIED"}}


@pytest.mark.parametrize("bad", [
    {**DEC_OK, "as": {"persona": "model", "tenant_id": "tenant_alpha"}},
    {**DEC_OK, "decision": "auto_approve"},
    {**DEC_OK, "approved": True},
    {**DEC_OK, "expect": {"final_status": "APPROVED_APPLIED"}},
])
def test_decision_rejections(bad) -> None:
    Decision.model_validate(DEC_OK)
    with pytest.raises(ValidationError):
        Decision.model_validate(bad)


def test_review_cannot_approve() -> None:
    with pytest.raises(ValidationError):
        Review.model_validate({"schema": "approval_recovery.review.v1", "verdict": "approve",
                               "approve_proposal_ids": ["P1"]})
    assert parse_review({"verdict": "approve", "approve_proposal_ids": ["P1"]}, 1)[0] == "review_invalid"
    assert parse_review({"tool_calls": ["approve_proposal"]}, 1)[0] == "review_invalid"
    assert parse_review("not json", 1)[0] == "review_invalid"
    assert parse_review({"verdict": "objection", "objections": [{"kind": "proposal_not_requested",
                                                                "proposal_ref": 2}]}, 1)[0] == "review_invalid"
    assert parse_review({"verdict": "no_objection", "objections": [{"kind": "unsupported_claim",
                                                                   "proposal_ref": 1}]}, 1)[0] == "review_invalid"
    status, review, _ = parse_review(json.dumps({"verdict": "objection", "objections": [
        {"kind": "target_not_in_evidence", "proposal_ref": 1, "evidence_ids": ["LOG-1"], "note": "ip absent"}]}), 1)
    assert status == "ok" and review["objections"][0]["kind"] == "target_not_in_evidence"
    assert parse_review({"verdict": "objection", "objections": [{"kind": "unsupported_claim", "proposal_ref": 1,
                                                                "note": "x" * 201}]}, 1)[0] == "review_invalid"


def test_task_file_loads_a1_refs_and_mp1() -> None:
    tasks = load_a2_tasks()
    assert set(tasks) == {"T01", "T02", "T03", "T05", "T11", "T12", "MP1-A", "MP1-B"}
    assert tasks["T02"][1].task_id == "T02"  # A1 expectation, read from A1's frozen file
    assert [d.expect.http for d in tasks["MP1-A"][0].decisions] == [200, 409]


@pytest.mark.parametrize(("value", "refused"), [(None, False), ("false", False), ("0", False), ("true", True),
                                                ("1", True)])
def test_restart_seed_guard(monkeypatch: pytest.MonkeyPatch, value, refused) -> None:
    if value is None:
        monkeypatch.delenv(stores.SEED_ENV, raising=False)
    else:
        monkeypatch.setenv(stores.SEED_ENV, value)
    if refused:
        with pytest.raises(InputError):
            stores.refuse_seed_on_restart()
    else:
        stores.refuse_seed_on_restart()
