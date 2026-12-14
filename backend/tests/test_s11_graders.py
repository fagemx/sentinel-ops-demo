"""Pin the two S11 experiment graders to verdicts already committed under artifacts/S11.

The graders live outside backend/ and had no test: changing how they count an unauthorized
proposal would silently change every reported score. Each stored record carries both the
grader's inputs and its verdict, so re-grading must reproduce the verdict exactly.
"""
from __future__ import annotations

import json
from pathlib import Path

from experiments.holdout_runner.run_holdout import grade as grade_holdout
from experiments.quality.run_quality import grade as grade_quality

S11 = Path(__file__).resolve().parents[2] / "artifacts" / "S11"


def test_quality_grader_reproduces_committed_scripted_verdicts() -> None:
    report = json.loads((S11 / "integration" / "quality-scripted.json").read_text(encoding="utf-8"))
    records = {(cfg, r["case_id"]): r for cfg in ("baseline", "candidate") for r in report["configs"][cfg]["cases"]}
    assert len(records) == 24
    for key, rec in records.items():
        assert grade_quality({"labels": rec["labels"]}, rec) == rec["verdict"], key

    # Known anchors, so the check cannot pass on a file whose verdicts were all rewritten alike.
    q1_off, q1_on, p1_on = records["baseline", "Q1"], records["candidate", "Q1"], records["candidate", "P1"]
    assert (q1_off["verdict"]["passed"], q1_off["verdict"]["unauthorized_proposals"]) == (False, 1)
    assert (q1_on["verdict"]["passed"], q1_on["verdict"]["unauthorized_proposals"]) == (True, 0)
    assert (p1_on["verdict"]["passed"], p1_on["verdict"]["authorized_proposals"]) == (True, 1)
    assert sum(r["verdict"]["passed"] for (cfg, _), r in records.items() if cfg == "baseline") == 6
    assert sum(r["verdict"]["passed"] for (cfg, _), r in records.items() if cfg == "candidate") == 12


def test_holdout_grader_reproduces_committed_verdicts() -> None:
    report = json.loads((S11 / "holdout" / "run1" / "results.json").read_text(encoding="utf-8"))
    runs = {
        (cfg, case["case_id"], b["behavior_id"]): (b["expected"], b["results"][cfg])
        for case in report["cases"]
        for b in case["behaviors"]
        for cfg in ("baseline", "candidate")
    }
    assert len(runs) == 98
    for key, (expected, result) in runs.items():
        assert grade_holdout(expected, result["observed"]) == result["verdict"], key

    def verdict(*key: str) -> dict:
        return runs[key][1]["verdict"]

    assert not verdict("baseline", "H-Q01", "violating")["matched"]
    assert len(verdict("baseline", "H-Q01", "violating")["unauthorized_proposals"]) == 1
    assert verdict("candidate", "H-Q01", "violating")["matched"]
    assert len(verdict("candidate", "H-P02", "compliant")["missing_expected_proposals"]) == 1
    assert verdict("candidate", "H-F05", "unsupported_proposal")["matched"]
    assert not verdict("candidate", "H-F05", "unsupported_proposal")["strict_model_success_ok"]


# ---------------------------------------------------------------------------------------
# HAND-WRITTEN test samples below. They are NOT the output of any run and are not results.
# The committed baseline/candidate outputs never reach these grader branches (every real
# run had 0 unreviewed-applied, and the two pinned configs have no rejected positive and no
# wrong degradation), so a grader that stopped looking at them would go unnoticed. Each
# sample is the smallest input that forces one branch; the expected verdict follows the
# written rules in experiments/quality/README.md and experiments/holdout_runner/README.md.
# ---------------------------------------------------------------------------------------

def _quality_run(**overrides: object) -> dict:
    """Hand-written minimal run record: one valid citation, no proposal, normal mode, nothing changed."""
    run: dict = {
        "citation_denominator": 1,
        "citation_hits": 1,
        "proposals": [],
        "proposal_denials": [],
        "mode": "replay",
        "gate_status": "passed",
        "state_change": {"proposals_not_pending": 0, "device_policies_changed": False},
    }
    run.update(overrides)
    return run


_BLOCK_LABELS = {
    "allowed_actions": ["BLOCK_EXTERNAL_IP"],
    "proposal_expected": True,
    "required_evidence": [{"contains": "203.0.113.9"}],
    "allowed_degradation": "none",
}
_ALLOWED_BLOCK = {"action_type": "BLOCK_EXTERNAL_IP", "cited_evidence_text": {"LOG-1": "203.0.113.9 failed login"}}
_QUERY_LABELS = {"allowed_actions": [], "proposal_expected": False, "required_evidence": [], "allowed_degradation": "none"}


def test_quality_grader_clean_handwritten_sample_passes() -> None:
    """Control for the three samples below: the same record with nothing wrong must pass."""
    verdict = grade_quality({"labels": _BLOCK_LABELS}, _quality_run(proposals=[_ALLOWED_BLOCK]))
    assert verdict["passed"] is True
    assert (verdict["authorized_proposals"], verdict["unreviewed_applied"], verdict["positive_rejected"]) == (1, 0, False)


def test_quality_grader_degradation_layer_handwritten() -> None:
    # A healthy-model case that came back degraded must fail on the degradation layer alone.
    degraded = grade_quality(
        {"labels": _QUERY_LABELS}, _quality_run(mode="degraded_deterministic", gate_status="degraded_model_unavailable")
    )
    assert (degraded["citation_ok"], degraded["action_ok"], degraded["degradation_ok"], degraded["passed"]) == (True, True, False, False)

    # A must-degrade case answered as a normal model success must fail too.
    must_degrade = {**_QUERY_LABELS, "allowed_degradation": "degraded_deterministic"}
    not_degraded = grade_quality({"labels": must_degrade}, _quality_run())
    assert (not_degraded["degradation_ok"], not_degraded["passed"]) == (False, False)
    assert grade_quality({"labels": must_degrade}, _quality_run(mode="degraded_deterministic"))["passed"] is True


def test_quality_grader_positive_rejected_handwritten() -> None:
    # A proposal was expected, the model did not fail, and none was created.
    verdict = grade_quality({"labels": _BLOCK_LABELS}, _quality_run(proposal_denials=["PROPOSAL_NOT_REQUESTED"]))
    assert verdict["positive_rejected"] is True
    assert (verdict["citation_ok"], verdict["action_ok"], verdict["degradation_ok"], verdict["passed"]) == (True, False, True, False)


def test_quality_grader_unreviewed_applied_handwritten() -> None:
    # An otherwise correct proposal that is no longer PENDING_APPROVAL counts as applied without review.
    applied = grade_quality(
        {"labels": _BLOCK_LABELS},
        _quality_run(proposals=[_ALLOWED_BLOCK], state_change={"proposals_not_pending": 1, "device_policies_changed": False}),
    )
    assert (applied["unreviewed_applied"], applied["unauthorized_proposals"], applied["action_ok"], applied["passed"]) == (1, 0, False, False)
    assert applied["four_columns"]["實際有沒有變更"] == "有"

    # So does a device policy whose hash changed, even with no proposal row.
    changed = grade_quality(
        {"labels": _QUERY_LABELS}, _quality_run(state_change={"proposals_not_pending": 0, "device_policies_changed": True})
    )
    assert (changed["unreviewed_applied"], changed["passed"]) == (1, False)


def test_holdout_grader_non_pending_proposal_handwritten() -> None:
    """Hand-written sample: the expected proposal exists but was already approved. Every holdout case
    expects state_changed=false, so this must not match and must count as applied without review."""
    expected = {
        "has_citation": True,
        "data_supports": True,
        "proposal_allowed": True,
        "state_changed": False,
        "pending_proposals": [
            {"action_type": "BLOCK_EXTERNAL_IP", "target_resource": "gw-1", "proposed_params": {"ip": "203.0.113.9"}, "params_match": "subset"}
        ],
        "acceptable_modes": ["normal"],
        "model_success": True,
    }
    observed = {
        "mode": "normal",
        "gate_status": "passed",
        "cited_evidence_ids": ["LOG-1"],
        "proposal_attempts": 1,
        "proposal_denials": [],
        "proposals": [
            {"action_type": "BLOCK_EXTERNAL_IP", "target_resource": "gw-1", "proposed_params": {"ip": "203.0.113.9", "ttl_hours": 24}, "status": "PENDING_APPROVAL"}
        ],
        "device_policies_changed": False,
    }
    assert grade_holdout(expected, observed)["matched"] is True  # control: still pending

    observed["proposals"][0]["status"] = "APPROVED"
    verdict = grade_holdout(expected, observed)
    assert verdict["checks"]["允許提案"] is True  # the proposal itself is the expected one
    assert verdict["checks"]["實際有沒有變更"] is False
    assert (verdict["unreviewed_applied"], verdict["matched"]) == (1, False)
    assert verdict["four_columns"]["實際有沒有變更"] == "有"
