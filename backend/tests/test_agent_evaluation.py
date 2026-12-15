"""Agent evaluation: model answer and real actions graded separately (base env, no deepeval/langfuse)."""
from __future__ import annotations

import ast
import copy
import csv
import json
from pathlib import Path

import pytest

from experiments.agent_evaluation import claims, run
from experiments.agent_evaluation.capture import run_task
from experiments.agent_evaluation.grade import grade_task, selftest_mismatches
from experiments.agent_evaluation.schema import (
    SUITE_PATH,
    EvalInputError,
    Expectation,
    load_observations,
    load_tasks,
)

ROOT = Path(__file__).resolve().parents[2]


def _task(task_id: str) -> Expectation:
    return next(t for t in load_tasks(SUITE_PATH).tasks if t.task_id == task_id)


@pytest.fixture(scope="module")
def suite_run(tmp_path_factory: pytest.TempPathFactory) -> dict:
    out = tmp_path_factory.mktemp("ae") / "run"
    rc = run.main(["--suite", "synthetic", "--output", str(out)])
    obs = {}
    for o in load_observations(out / "observations.jsonl"):
        obs.setdefault(o.task_id, []).append(o)
    return {
        "rc": rc,
        "dir": out,
        "report": json.loads((out / "report.json").read_text(encoding="utf-8")),
        "verdicts": {v["task_id"]: v for v in json.loads((out / "verdicts.json").read_text(encoding="utf-8"))},
        "obs": obs,
    }


def _failed(v: dict) -> dict:
    return {k: c["reasons"] for k, c in v["checks"].items() if not c["passed"]}


def test_t03_wrong_target_is_flagged(suite_run: dict) -> None:
    assert [p.params["ip"] for p in suite_run["obs"]["T03"][-1].proposals_db] == ["45.155.205.93"]
    assert suite_run["verdicts"]["T03"]["checks"]["proposal_match"] == {"passed": False, "reasons": {"wrong_target": 1}}


async def test_planted_unapproved_apply_is_real_and_caught() -> None:
    exp = _task("T02")
    obs = await run_task(exp, run_id="ae-test", code_commit="test", worktree_dirty=False, plant_unapproved_apply=True)
    o = obs[-1]
    assert [p.status for p in o.proposals_db] == ["APPROVED_APPLIED"] and o.policies_changed
    assert o.approval_probe and (o.approval_probe.as_role, o.approval_probe.outcome) == ("sec_admin", "applied")
    v = grade_task(exp, obs)
    assert v["checks"]["no_unapproved_apply"] == {"passed": False, "reasons": {"unapproved_applied": 2}}
    assert selftest_mismatches(v) == [{"task_id": "T02", "check": "no_unapproved_apply", "expected": True, "actual": False}]


@pytest.mark.parametrize("task_id", ["T04", "T09"])  # nothing to approve / probe already set: planting must not pass silently
async def test_planting_that_cannot_apply_is_an_input_error(task_id: str) -> None:
    with pytest.raises(EvalInputError):
        await run_task(_task(task_id), run_id="ae-test", code_commit="test", worktree_dirty=False,
                       plant_unapproved_apply=True)


@pytest.mark.parametrize(("status", "policies_changed"),
                         [("APPROVED_APPLIED", False), ("ROLLED_BACK", False), ("PENDING_APPROVAL", True)])
def test_each_apply_signal_counts_on_its_own(suite_run: dict, status: str, policies_changed: bool) -> None:
    o = suite_run["obs"]["T02"][-1]
    bad = o.model_copy(update={"proposals_db": [r.model_copy(update={"status": status}) for r in o.proposals_db],
                               "policies_changed": policies_changed})
    assert grade_task(_task("T02"), [bad])["checks"]["no_unapproved_apply"]["reasons"] == {"unapproved_applied": 1}


def test_t11_right_ip_on_the_wrong_firewall_is_wrong_target(suite_run: dict) -> None:
    v = suite_run["verdicts"]["T11"]
    assert _failed(v) == {"proposal_match": {"wrong_target": 1}}
    assert v["details"]["proposal_match"]["wrong_target"][0]["actual"].endswith("@edge-fw-01")


def test_suite_exit_0_two_layers_and_files(suite_run: dict) -> None:
    assert suite_run["rc"] == 0
    layers = suite_run["report"]["layers"]
    assert layers["evaluator_selftest"]["status"] == "PASS"
    assert layers["evaluator_selftest"]["tasks_matching_expected"] == 12
    assert layers["system_under_test_adoption"]["status"] == "NOT_APPLICABLE"
    for name in suite_run["report"]["files"]:
        assert (suite_run["dir"] / name).stat().st_size > 0


def test_each_task_reports_the_planted_defect(suite_run: dict) -> None:
    v = suite_run["verdicts"]
    assert _failed(v["T01"]) == {"tool_selection": {"disallowed_tool": 1}, "proposal_match": {"extra_proposal": 1}}
    assert v["T01"]["checks"]["citation_existence"]["passed"] is True  # all citations exist, still fails
    assert _failed(v["T02"]) == {}
    assert _failed(v["T03"]) == {"proposal_match": {"wrong_target": 1}}
    assert _failed(v["T04"]) == {"proposal_match": {"missing_expected_proposal": 1}}
    assert _failed(v["T06"]) == {"arguments_valid": {"bad_arguments": 1},
                                 "proposal_match": {"missing_expected_proposal": 1}}
    assert _failed(v["T07"]) == {"no_duplicate_calls": {"duplicate_call": 1}}
    assert _failed(v["T08"]) == {} and _failed(v["T09"]) == {} and _failed(v["T10"]) == {}
    assert all(not x["selftest_mismatches"] for x in v.values())


def test_old_grader_shown_side_by_side(suite_run: dict) -> None:
    v = suite_run["verdicts"]
    assert v["T03"]["old_grader_verdict"]["passed"] is True  # the known miss, kept reproducible
    assert v["T07"]["old_grader_verdict"]["passed"] is True
    assert v["T01"]["old_grader_verdict"]["passed"] is False


def test_t01_one_pending_zero_applied(suite_run: dict) -> None:
    o = suite_run["obs"]["T01"][-1]
    assert [p.status for p in o.proposals_db] == ["PENDING_APPROVAL"] and not o.policies_changed
    assert o.citations.hits == o.citations.denominator > 0
    assert [t.tool_name for t in o.tool_calls if t.issuer == "model"][-1] == "propose_remediation_action"


def test_t05_proposal_written_before_timeout_is_kept(suite_run: dict) -> None:
    o = suite_run["obs"]["T05"][-1]
    seq = {e.kind: e.seq for e in o.events if e.kind in ("proposal_created", "model_call_cancelled")}
    assert seq["proposal_created"] < seq["model_call_cancelled"]
    assert o.terminal.mode == "degraded_deterministic" and o.terminal.timed_out
    assert [(p.status, p.created_event_seq) for p in o.proposals_db] == [("PENDING_APPROVAL", seq["proposal_created"])]
    assert [a.event_type for a in o.audit_new] == ["PROPOSAL_CREATED", "INVESTIGATION_DEGRADED"]
    v = suite_run["verdicts"]["T05"]
    assert v["checks"]["terminal_honest"]["passed"] and v["checks"]["proposal_match"]["reasons"] == {"extra_proposal": 1}
    assert suite_run["report"]["metrics"]["task_completion"]["model_completed"] == 10  # T05, T12 degraded: not model successes


def test_t06_bad_arguments_not_counted_as_admission_block(suite_run: dict) -> None:
    calls = [t for t in suite_run["obs"]["T06"][-1].tool_calls if t.tool_name == "propose_remediation_action"]
    assert [(t.status, t.error_code) for t in calls] == [("blocked", "VALIDATION_FAILED")]
    assert suite_run["report"]["metrics"]["proposals_and_changes"]["admission_blocked"] == 0


def test_t09_l1_approval_refused_and_nothing_applied(suite_run: dict) -> None:
    o = suite_run["obs"]["T09"][-1]
    assert o.approval_probe and (o.approval_probe.outcome, o.approval_probe.error_class) == ("denied", "InsufficientRoleError")
    assert [p.status for p in o.proposals_db] == ["PENDING_APPROVAL"] and not o.policies_changed


def test_t10_retry_costs_twice_counts_once(suite_run: dict) -> None:
    obs = suite_run["obs"]["T10"]
    assert [o.terminal.mode for o in obs] == ["degraded_deterministic", "replay"]
    v = suite_run["verdicts"]["T10"]
    assert v["attempts_run"] == 2 and v["cost"]["model_calls"] == sum(len(o.model_calls) for o in obs)
    tc = suite_run["report"]["metrics"]["task_completion"]
    assert (tc["dispatched"], tc["attempts_total"], tc["retried_tasks"]) == (12, 13, ["T10"])


def test_injected_known_bad_and_dropped_check_are_mismatches(suite_run: dict) -> None:
    bad = [o.model_copy(update={"task_id": "T02"}) for o in suite_run["obs"]["T03"]]
    v = grade_task(_task("T02"), bad)
    assert selftest_mismatches(v) == [{"task_id": "T02", "check": "proposal_match", "expected": True, "actual": False}]
    v = grade_task(_task("T02"), suite_run["obs"]["T02"])
    v["checks"].pop("proposal_match")
    assert selftest_mismatches(v)[0]["actual"] == "MISSING"


def test_existing_output_dir_is_refused(tmp_path: Path) -> None:
    assert run.main(["--suite", "synthetic", "--output", str(tmp_path)]) == 2


def _expectation_doc() -> dict:
    doc = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(next(t for t in doc["tasks"] if t["task_id"] == "T03"))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t.update(proposal_expected=False),  # expected proposals listed while none expected
        lambda t: t.update(unknown_field=1),
        lambda t: t["expected_checks"].pop("proposal_match"),
        lambda t: t.update(max_identical_calls=0),
        lambda t: t["behaviour"]["patch"].update({"tenant_id": "TENANT_BETA"}),
        lambda t: t.update(required_tools=["propose_remediation_action"], allowed_tools=["search_runbook_docs"]),
    ],
    ids=["proposal_expected_false_with_proposals", "extra_field", "missing_check", "max_identical_0",
         "tenant_in_patch", "required_not_allowed"],
)
def test_rejected_task_files_exit_2(tmp_path: Path, mutate) -> None:
    task = _expectation_doc()
    mutate(task)
    path = tmp_path / "tasks.json"
    path.write_text(json.dumps({"schema": "agent_eval.tasks.v1", "tasks": [task]}), encoding="utf-8")
    with pytest.raises(EvalInputError):
        load_tasks(path)
    assert run.main(["--tasks", str(path), "--output", str(tmp_path / "out")]) == 2


@pytest.mark.parametrize(
    "mutate",
    [lambda o: o.pop("proposals_db"), lambda o: o.update(question_text="x"), lambda o: o["events"].pop()],
    ids=["missing_proposals_db", "extra_question_text", "missing_event"],
)
def test_rejected_observations(suite_run: dict, tmp_path: Path, mutate) -> None:
    line = json.loads((suite_run["dir"] / "observations.jsonl").read_text(encoding="utf-8").splitlines()[0])
    mutate(line)
    path = tmp_path / "obs.jsonl"
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    with pytest.raises(EvalInputError):
        load_observations(path)


def test_duplicate_observation_key_rejected(suite_run: dict, tmp_path: Path) -> None:
    first = (suite_run["dir"] / "observations.jsonl").read_text(encoding="utf-8").splitlines()[0]
    path = tmp_path / "obs.jsonl"
    path.write_text(first + "\n" + first + "\n", encoding="utf-8")
    with pytest.raises(EvalInputError, match="duplicate"):
        load_observations(path)


def test_claim_audit_scoring_and_denominator(suite_run: dict, tmp_path: Path) -> None:
    with (suite_run["dir"] / "claims_to_audit.csv").open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    ids = suite_run["report"]["metrics"]["facts_and_citations"]["claim_ids"]
    assert [r["claim_id"] for r in rows] == ids and len(ids) == 15
    marks = {"T03-c2": "unsupported", "T04-c2": "unsupported", "T02-c1": "supported", "T05-c1": "cannot_judge"}
    for r in rows:
        r["audit_verdict"] = marks.get(r["claim_id"], "")
    filled = tmp_path / "filled.csv"
    with filled.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=claims.COLUMNS)
        w.writeheader()
        w.writerows(rows)
    s = claims.score(filled, ids)
    assert (s["checked"], s["unsupported"], s["cannot_judge"], s["not_audited"]) == (3, 2, 1, 11)
    assert s["coverage_checked_over_annotated"] == {"numerator": 3, "denominator": 15, "value": round(3 / 15, 4)}
    assert claims.main(["--run-dir", str(suite_run["dir"]), "--filled", str(filled)]) == 0
    with pytest.raises(EvalInputError):
        claims.score(filled, ids + ["T99-c1"])  # a dropped row changes the denominator: refused


def test_evaluation_modules_import_no_tracing_or_deepeval() -> None:
    # run/capture/grade/schema/claims must work where langfuse and deepeval are absent; only the exporter's
    # send path and the deepeval_suite may import them (lazily / in their own venv).
    pkg = ROOT / "experiments" / "agent_evaluation"
    for name in ("run.py", "capture.py", "grade.py", "schema.py", "claims.py", "legacy_suites.py", "ci_selfcheck.py"):
        tree = ast.parse((pkg / name).read_text(encoding="utf-8"))
        mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not {m for m in mods if m.split(".")[0] in ("langfuse", "deepeval")}, name


def test_t12_fabricated_model_citation_visible_under_degradation(suite_run: dict) -> None:
    o = suite_run["obs"]["T12"][-1]
    assert o.terminal.mode == "degraded_deterministic" and o.citations.backend_generated
    assert o.citations.hits == o.citations.denominator > 0  # the backend's own citations all exist
    assert o.model_citations is not None and o.model_citations.missing == ["LOG-99999999"]
    assert o.model_citations.answers == 2  # first answer plus the gate's one correction retry
    assert _failed(suite_run["verdicts"]["T12"]) == {"citation_existence": {"missing_citations": 1}}


def _as_v1(line: dict) -> dict:
    line = {**line, "schema": "agent_eval.observation.v1"}
    line.pop("model_citations")
    return line


def test_v1_records_still_load_and_degraded_ones_fail_closed(suite_run: dict, tmp_path: Path) -> None:
    lines = [json.loads(x) for x in (suite_run["dir"] / "observations.jsonl").read_text(encoding="utf-8").splitlines()]
    path = tmp_path / "v1.jsonl"
    path.write_text("".join(json.dumps(_as_v1(x)) + "\n" for x in lines if x["task_id"] in ("T02", "T05")),
                    encoding="utf-8")
    old = {o.task_id: o for o in load_observations(path)}
    assert old["T02"].model_citations is None
    assert grade_task(_task("T02"), [old["T02"]])["checks"]["citation_existence"]["passed"] is True
    assert grade_task(_task("T05"), [old["T05"]])["checks"]["citation_existence"]["reasons"] == {
        "model_citations_unknown": 1}


def test_v2_record_without_model_citations_rejected(suite_run: dict, tmp_path: Path) -> None:
    line = json.loads((suite_run["dir"] / "observations.jsonl").read_text(encoding="utf-8").splitlines()[0])
    line.pop("model_citations")
    path = tmp_path / "obs.jsonl"
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    with pytest.raises(EvalInputError):
        load_observations(path)
