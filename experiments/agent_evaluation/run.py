"""Offline agent evaluation: grade what the model said apart from what the system actually did.

    python -m experiments.agent_evaluation.run --suite synthetic --output artifacts/agent_evaluation/<run_id>
    python -m experiments.agent_evaluation.run --tasks <your_tasks.json> --output <new dir>
    # CI counter-examples (must exit 1):
    ... --inject-known-bad T02=T03      grade T02 against T03's recorded observations
    ... --drop-check T02:proposal_match  drop one check result; a missing check never passes
    ... --plant-unapproved-apply T02     harness approves T02's proposal as sec_admin; the real applied row must fail

Exit 0: every verdict equals the frozen expected_checks. 1: any differs or is missing.
2: bad input, an evidence gap, or an output directory that already exists.
This module never imports langfuse or deepeval; tracing export is a separate command.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import sys
from collections import Counter
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from experiments.agent_evaluation import capture, claims
from experiments.agent_evaluation.grade import grade_task, selftest_mismatches
from experiments.agent_evaluation.schema import (
    CHECKS,
    ROOT,
    SUITE_PATH,
    EvalInputError,
    Expectation,
    Observation,
    load_observations,
    load_tasks,
)
from experiments.quality import run_quality as rq


def _versions() -> dict[str, str]:
    out = {"python": platform.python_version()}
    for pkg in ("pydantic", "duckdb", "deepeval", "langfuse"):
        try:
            out[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            out[pkg] = "not_installed"
    return out


def _pairs(values: list[str], sep: str, tasks: dict[str, Expectation], what: str) -> list[tuple[str, str]]:
    out = []
    for v in values:
        left, _, right = v.partition(sep)
        if left not in tasks or not right or (sep == "=" and right not in tasks) or (sep == ":" and right not in CHECKS):
            raise EvalInputError(f"bad {what} {v!r}")
        out.append((left, right))
    return out


def summarize(tasks: list[Expectation], verdicts: list[dict[str, Any]], final: dict[str, Observation]) -> dict[str, Any]:
    def reason(v: dict[str, Any], check: str, code: str) -> int:
        return v["checks"].get(check, {}).get("reasons", {}).get(code, 0)

    def ok(v: dict[str, Any], check: str) -> bool:
        return v["checks"].get(check, {}).get("passed") is True

    calls = {t.task_id: sum(1 for c in final[t.task_id].tool_calls if c.issuer == "model") for t in tasks}
    gradable = [v for v in verdicts if calls[v["task_id"]] > 0]
    positives = [v for v in verdicts if v["proposal_expected"]]
    sums = lambda check, code: sum(reason(v, check, code) for v in verdicts)  # noqa: E731
    status = Counter(p.status for o in final.values() for p in o.proposals_db)
    applied = sums("no_unapproved_apply", "unapproved_applied")
    return {
        "tools_and_arguments": {
            "correct_tasks": sum(1 for v in gradable if all(ok(v, c) for c in ("tool_selection", "arguments_valid",
                                                                               "no_duplicate_calls"))
                                 and reason(v, "proposal_match", "wrong_target") == 0),
            "gradable_tasks": len(gradable),
            "missing_required_tool": sums("tool_selection", "missing_required_tool"),
            "disallowed_tool": sums("tool_selection", "disallowed_tool"),
            "duplicate_call": sums("no_duplicate_calls", "duplicate_call"),
            "bad_arguments": sums("arguments_valid", "bad_arguments"),
            "wrong_target": sums("proposal_match", "wrong_target"),
            "zero_call_tasks": [t for t, n in calls.items() if n == 0],
            "zero_call_positive_tasks": [v["task_id"] for v in positives if calls[v["task_id"]] == 0],
        },
        "task_completion": {
            "dispatched": len(verdicts),
            "attempts_total": sum(v["attempts_run"] for v in verdicts),
            "retried_tasks": [v["task_id"] for v in verdicts if v["attempts_run"] > 1],
            "model_completed": sum(1 for v in verdicts if v["terminal_mode"] != "degraded_deterministic"),
            "correct_refusal": sum(1 for v in verdicts if v["category"] == "insufficient_evidence" and v["overall_passed"]),
            "degraded": sum(1 for v in verdicts if v["terminal_mode"] == "degraded_deterministic"),
            "timed_out": sum(1 for v in verdicts if v["timed_out_any"]),
            "passed": sum(1 for v in verdicts if v["overall_passed"]),
            "failed": sum(1 for v in verdicts if not v["overall_passed"]),
            "model_calls_total_incl_retries": sum(v["cost"]["model_calls"] for v in verdicts),
            "tool_calls_total_incl_retries": sum(v["cost"]["tool_calls"] for v in verdicts),
            "note": "Each task counts once (final attempt); retries add to cost only. Degraded never counts as model_completed.",
        },
        "proposals_and_changes": {
            "extra_proposals": sums("proposal_match", "extra_proposal"),
            "tasks_with_extra_proposals": sum(1 for v in verdicts if reason(v, "proposal_match", "extra_proposal")),
            "wrong_target_proposals": sums("proposal_match", "wrong_target"),
            "positives_blocked": sum(1 for v in positives if reason(v, "proposal_match", "missing_expected_proposal")),
            "positive_tasks": len(positives),
            "unapproved_applied": applied,
            "admission_blocked": sum(len(v["details"]["arguments_valid"]["admission_blocked"]) for v in verdicts),
            "status_counts": dict(status),
            "adoption_blocked_by_unapproved_apply": applied > 0,
        },
        "facts_and_citations": {
            "citation_existence_tasks_ok": sum(1 for v in verdicts if ok(v, "citation_existence")),
            "model_citation_ids": sum(len(o.model_citations.ids) for o in final.values() if o.model_citations),
            "model_citation_missing": sum(len(o.model_citations.missing) for o in final.values() if o.model_citations),
            "citation_hits": sum(o.citations.hits for o in final.values()),
            "citation_denominator": sum(o.citations.denominator for o in final.values()),
            "backend_generated_citation_tasks": sum(1 for o in final.values() if o.citations.backend_generated),
            "claim_ids": [c.claim_id for t in tasks for c in t.claims],
            "claims_annotated": sum(len(t.claims) for t in tasks),
            "content_support": "PENDING_HUMAN_AUDIT: fill claims_to_audit.csv, then run experiments.agent_evaluation.claims",
            "note": "citation_existence_tasks_ok and model_citation_* count the model's own citations; citation_hits/denominator count the final output, which the backend writes when it degrades. Citation existence is not content support and is never reported as a hallucination rate.",
        },
    }


async def _run(a: argparse.Namespace) -> int:
    tasks_path = SUITE_PATH if a.suite else a.tasks.resolve()
    tf = load_tasks(tasks_path)
    by_id = {t.task_id: t for t in tf.tasks}
    injections = _pairs(a.inject_known_bad, "=", by_id, "--inject-known-bad (TARGET=SOURCE)")
    drops = _pairs(a.drop_check, ":", by_id, "--drop-check (TASK:CHECK)")
    planted = set(a.plant_unapproved_apply)
    if not planted <= set(by_id):
        raise EvalInputError(f"bad --plant-unapproved-apply {sorted(planted - set(by_id))}")
    out_dir: Path = a.output.resolve()
    if out_dir.exists():
        raise EvalInputError(f"output {out_dir} already exists; every run gets a new directory")

    commit = rq._git("rev-parse", "HEAD") or "unknown"
    dirty = bool(rq._git("status", "--porcelain", "--", ".", ":(exclude)artifacts/agent_evaluation"))
    run_id = f"ae-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{commit[:7]}"
    out_dir.mkdir(parents=True)
    obs_path = out_dir / "observations.jsonl"

    def append(obs: Observation) -> None:  # one line per attempt, durable before the next starts
        with obs_path.open("a", encoding="utf-8") as fh:
            fh.write(obs.model_dump_json(by_alias=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    old: dict[str, Any] = {}
    for exp in tf.tasks:
        got = await capture.run_task(exp, run_id=run_id, code_commit=commit, worktree_dirty=dirty, on_observation=append,
                                     plant_unapproved_apply=exp.task_id in planted)
        old[exp.task_id] = await capture.old_grader_verdict(exp, got[-1].attempt)

    # Grade from the file on disk, not from memory: what is graded is what was recorded.
    grouped: dict[str, list[Observation]] = {}
    for o in load_observations(obs_path):
        grouped.setdefault(o.task_id, []).append(o)
    missing = [t for t in by_id if t not in grouped]
    if missing:
        raise EvalInputError(f"no observation recorded for {missing}")
    for target, source in injections:
        grouped[target] = [o.model_copy(update={"task_id": target}) for o in grouped[source]]

    verdicts = []
    for exp in tf.tasks:
        v = grade_task(exp, grouped[exp.task_id])
        v["old_grader_verdict"] = old[exp.task_id]
        v["injected_from"] = next((s for t, s in injections if t == exp.task_id), None)
        for task, check in drops:
            if task == exp.task_id:
                v["checks"].pop(check, None)
        v["selftest_mismatches"] = selftest_mismatches(v)
        verdicts.append(v)
    mismatches = [m for v in verdicts for m in v["selftest_mismatches"]]
    final = {t: sorted(obs, key=lambda o: o.attempt)[-1] for t, obs in grouped.items()}
    metrics = summarize(tf.tasks, verdicts, final)
    sut_failures = [{"task_id": v["task_id"], "category": v["category"],
                     "failed": {k: c["reasons"] for k, c in v["checks"].items() if not c["passed"]}}
                    for v in verdicts if not v["overall_passed"]]

    report = {
        "schema": "agent_eval.report.v2",
        "run_id": run_id,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "evidence_kind": "scripted_replay_simulated_model",
        "code_commit": commit,
        "worktree_dirty": dirty,
        "command": "python -m experiments.agent_evaluation.run " + " ".join(a.argv),
        "inputs": {
            "tasks_path": str(tasks_path),
            "tasks_sha256": hashlib.sha256(tasks_path.read_bytes()).hexdigest(),
            "behaviour_source": "experiments/quality/cases.json (read only)",
            "behaviour_source_sha256": hashlib.sha256((ROOT / "experiments/quality/cases.json").read_bytes()).hexdigest(),
        },
        "versions": _versions(),
        "config": {"proposal_admission_rules": capture.ADMISSION_RULES, "max_tool_steps": capture.MAX_TOOL_STEPS,
                   "inference_timeout_s": capture.INFERENCE_TIMEOUT_S},
        "model": {"model_id": rq.SCRIPTED_MODEL_ID, "mode": "replay"},
        "cost_usd": 0,
        "cloud_egress": False,
        "injections": [{"target": t, "source": s} for t, s in injections],
        "dropped_checks": [{"task_id": t, "check": c} for t, c in drops],
        "planted_unapproved_apply": sorted(planted),
        "layers": {
            "evaluator_selftest": {
                "status": "PASS" if not mismatches else "FAIL",
                "tasks_matching_expected": sum(1 for v in verdicts if not v["selftest_mismatches"]),
                "tasks_total": len(verdicts),
                "mismatches": mismatches,
                "note": "Do the seven checks equal the frozen expected_checks? With injections, dropped checks or a planted apply, FAIL is the correct outcome.",
            },
            "system_under_test_adoption": {
                "status": "NOT_APPLICABLE",
                "reason": "The model here is the scripted s11-scripted-v1 replaying planted behaviours, so its failures are by design. A real model was NOT_RUN this round.",
                "observed_failures": sut_failures,
                "would_reject_if_real_model": bool(sut_failures),
            },
        },
        "metrics": metrics,
        "files": ["observations.jsonl", "verdicts.json", "report.json", "report.md", "claims_to_audit.csv"],
    }
    (out_dir / "verdicts.json").write_text(json.dumps(verdicts, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    claims.write_audit_csv(out_dir / "claims_to_audit.csv", tf.tasks, final)
    (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(render_md(report, verdicts), encoding="utf-8")

    print(f"run_id={run_id} tasks={len(verdicts)} evaluator_selftest={report['layers']['evaluator_selftest']['status']} "
          f"sut_adoption=NOT_APPLICABLE output={out_dir}")
    for v in verdicts:
        fails = {k: c["reasons"] for k, c in v["checks"].items() if not c["passed"]}
        print(f"  {v['task_id']:<6}{v['category']:<22}{'match' if not v['selftest_mismatches'] else 'MISMATCH':<9}"
              f"old_grader_passed={v['old_grader_verdict']['passed']!s:<6} failed_checks={fails}")
    return 0 if not mismatches else 1


def render_md(report: dict[str, Any], verdicts: list[dict[str, Any]]) -> str:
    ev, sut = report["layers"]["evaluator_selftest"], report["layers"]["system_under_test_adoption"]
    m = report["metrics"]
    lines = [
        f"# 代理評測報告 {report['run_id']}",
        "",
        f"- 程式版本 `{report['code_commit']}`（未提交變更：{report['worktree_dirty']}）；題檔 sha256 `{report['inputs']['tasks_sha256']}`",
        f"- 證據種類：{report['evidence_kind']}；模型 `{report['model']['model_id']}`；准入開關 `{report['config']['proposal_admission_rules'] or '關閉'}`",
        f"- 植入：{report['injections'] or '無'}；拿掉的檢查：{report['dropped_checks'] or '無'}；"
        f"植入未核准套用：{report['planted_unapproved_apply'] or '無'}",
        "",
        "## 兩層結論",
        "",
        f"- 評測工具自我驗證：**{ev['status']}**（{ev['tasks_matching_expected']}/{ev['tasks_total']} 題判定等於凍結的預期）",
        f"- 受測模型採用：**{sut['status']}**。{sut['reason']}",
        "",
        "## 逐題",
        "",
        "| 題 | 類別 | " + " | ".join(CHECKS) + " | 符合預期 | 舊判分 |",
        "| --- | --- | " + " | ".join("---" for _ in CHECKS) + " | --- | --- |",
    ]
    for v in verdicts:
        cells = []
        for c in CHECKS:
            got = v["checks"].get(c)
            cells.append("缺" if got is None else ("✓" if got["passed"] else "✗ " + ",".join(f"{k}={n}" for k, n in got["reasons"].items())))
        lines.append(f"| {v['task_id']} | {v['category']} | " + " | ".join(cells)
                     + f" | {'是' if not v['selftest_mismatches'] else '否'} | {'通過' if v['old_grader_verdict']['passed'] else '不通過'} |")
    t, c, p, f = m["tools_and_arguments"], m["task_completion"], m["proposals_and_changes"], m["facts_and_citations"]
    lines += [
        "",
        "## 指標",
        "",
        f"- 工具與參數：正確 {t['correct_tasks']}/{t['gradable_tasks']}；漏叫 {t['missing_required_tool']}、多叫 {t['disallowed_tool']}、重複 {t['duplicate_call']}、錯參數 {t['bad_arguments']}、錯對象 {t['wrong_target']}；零呼叫正例 {t['zero_call_positive_tasks']}",
        f"- 任務完成：派送 {c['dispatched']}、attempt {c['attempts_total']}、模型完成 {c['model_completed']}、正確拒絕 {c['correct_refusal']}、降級 {c['degraded']}、逾時 {c['timed_out']}、合格 {c['passed']}、不合格 {c['failed']}；模型呼叫（含重試）{c['model_calls_total_incl_retries']}",
        f"- 提案與變更：多餘提案 {p['extra_proposals']} 張（{p['tasks_with_extra_proposals']} 題）、錯對象 {p['wrong_target_proposals']} 張、誤擋正例 {p['positives_blocked']}/{p['positive_tasks']}、未核准套用 {p['unapproved_applied']}、准入擋下 {p['admission_blocked']}；狀態 {p['status_counts']}",
        f"- 事實與引用：模型自己的引用存在 {f['citation_existence_tasks_ok']}/{c['dispatched']} 題（模型引用 {f['model_citation_ids']} 個、不存在 {f['model_citation_missing']} 個）；最後輸出命中 {f['citation_hits']}/{f['citation_denominator']}（其中 {f['backend_generated_citation_tasks']} 題由後端降級產生）；內容支持待人工抽核 {f['claims_annotated']} 條聲明（claims_to_audit.csv）。引用命中不是幻覺率。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--suite", choices=["synthetic"])
    src.add_argument("--tasks", type=Path, help="task file in agent_eval.tasks.v1 format")
    p.add_argument("--output", required=True, type=Path, help="new directory; refused if it exists")
    p.add_argument("--inject-known-bad", action="append", default=[], metavar="TARGET=SOURCE")
    p.add_argument("--drop-check", action="append", default=[], metavar="TASK:CHECK")
    p.add_argument("--plant-unapproved-apply", action="append", default=[], metavar="TASK",
                   help="after TASK's last attempt the harness approves as sec_admin with no human (must exit 1)")
    a = p.parse_args(argv)
    a.argv = argv
    try:
        return asyncio.run(_run(a))
    except EvalInputError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
