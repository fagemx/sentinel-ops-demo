"""Existing suites, each reported on its own: protected files, 25 golden replay, 12 scripted, 24 holdout,
and historical real-model files (listed only, never recomputed, never treated as unseen).

    python -m experiments.agent_evaluation.legacy_suites --output artifacts/agent_evaluation/<run_id>/legacy

Exit 0: protected paths unchanged vs the base commit and every fresh verdict equals the committed one.
1: a difference. 2: a command failed or the output directory already exists.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BASE_SHA = "HEAD"  # public snapshot: compare with the current checkout rather than a private base
PROTECTED = [
    "evals", "backend/eval_runner.py", "experiments/quality", "experiments/holdout", "experiments/holdout_runner",
    "backend/tests/test_s11_graders.py", "backend/tests/test_proposal_admission.py", "artifacts/S11", "artifacts/S10",
    "docs/local-model-rounds.json", "docs/reviewer-rounds.json", "backend/sentinel_ops", "pyproject.toml", ".gitignore", "scripts/check_arch.py",
    "frontend",
]
REAL_MODEL_HISTORY = ["docs/local-model-rounds.json", "docs/reviewer-rounds.json"]


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _step(out: Path, name: str, argv: list[str]) -> int:
    env = {**os.environ, "STORAGE_PROFILE": "embedded", "LLM_MODE": "replay", "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run([sys.executable, *argv], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=env)
    (out / f"{name}.log").write_text(f"$ python {' '.join(argv)}\nrc={p.returncode}\n{p.stdout}\n{p.stderr}", encoding="utf-8")
    return p.returncode


def protected_diff(base: str) -> dict[str, Any]:
    changed = _git("diff", "--name-only", base, "--", *PROTECTED).splitlines()
    untracked = _git("ls-files", "--others", "--exclude-standard", "--", *PROTECTED).splitlines()
    return {"base": base, "paths": PROTECTED, "changed": changed, "untracked": untracked,
            "ok": not changed and not untracked}


def golden_diff(fresh: Path) -> dict[str, Any]:
    old, new = _load(ROOT / "evals/latest_report.json"), _load(fresh)
    a = {c["case_id"]: c["passed"] for c in old["cases"]}
    b = {c["case_id"]: c["passed"] for c in new["cases"]}
    diffs = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
    s = new["summary"]
    return {"committed": "evals/latest_report.json", "fresh": fresh.name, "passed": s["passed_cases"],
            "total": s["total_cases"], "all_gates_passed": s["all_gates_passed"], "per_case_diffs": diffs,
            "ok": not diffs and s["all_gates_passed"] is True and s["passed_cases"] == s["total_cases"] == 25}


def quality_diff(fresh: Path) -> dict[str, Any]:
    old, new = _load(ROOT / "artifacts/S11/integration/quality-scripted.json"), _load(fresh)
    diffs, n = [], 0
    for name, cfg in old["configs"].items():
        got = {c["case_id"]: c["verdict"] for c in new["configs"].get(name, {}).get("cases", [])}
        for c in cfg["cases"]:
            n += 1
            if got.get(c["case_id"]) != c["verdict"]:
                diffs.append(f"{name}/{c['case_id']}")
    return {"committed": "artifacts/S11/integration/quality-scripted.json", "fresh": fresh.name, "verdicts_compared": n,
            "per_config_passed": {k: f"{v['passed']}/{v['total']}" for k, v in new["configs"].items()},
            "diffs": diffs, "ok": not diffs and n == 60, "kind": "scripted simulated model, development cases"}


def holdout_diff(fresh: Path) -> dict[str, Any]:
    def verdicts(doc: dict[str, Any]) -> dict[tuple[str, str, str], Any]:
        return {(c["case_id"], b["behavior_id"], cfg): r.get("verdict", r)
                for c in doc["cases"] for b in c["behaviors"] for cfg, r in b["results"].items()}

    old, new = verdicts(_load(ROOT / "artifacts/S11/holdout/run1/results.json")), verdicts(_load(fresh))
    diffs = sorted("/".join(k) for k in old.keys() | new.keys() if old.get(k) != new.get(k))
    return {"committed": "artifacts/S11/holdout/run1/results.json", "fresh": fresh.name, "verdicts_compared": len(old),
            "summary": {k: f"{v['cases_passed']}/{v['cases_total']} cases, {v['behaviors_matched']}/{v['behaviors_total']} behaviours"
                        for k, v in _load(fresh)["summary"].items()},
            "diffs": diffs, "ok": not diffs and len(old) == 98,
            "kind": "frozen holdout, no longer unseen (already used in S11)"}


def real_model_history() -> list[dict[str, Any]]:
    rows = []
    for rel in REAL_MODEL_HISTORY:
        row: dict[str, Any] = {"path": rel, "blob": _git("rev-parse", f"HEAD:{rel}"),
                               "label": "historical real-model run; not recomputed; not an unseen set"}
        doc = _load(ROOT / rel)
        row["summary"] = {"records": len(doc["rows"] if isinstance(doc, dict) else doc)}
        rows.append(row)
    return rows


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--base", default=BASE_SHA)
    a = p.parse_args(argv)
    out = a.output.resolve()
    if out.exists():
        print(f"output {out} already exists", file=sys.stderr)
        return 2
    out.mkdir(parents=True)
    rcs = {
        "golden_replay": _step(out, "golden_replay", ["-m", "backend.eval_runner", "--mode", "replay",
                                                      "--output", str(out / "replay.json")]),
        "quality_scripted": _step(out, "quality_scripted", ["experiments/quality/run_quality.py",
                                                            "--output", str(out / "quality-scripted.json")]),
        "holdout": _step(out, "holdout", ["experiments/holdout_runner/run_holdout.py", "--output",
                                          str(out / "holdout-results.json"), "--markdown", str(out / "holdout-RESULTS.md")]),
    }
    doc: dict[str, Any] = {"commands_rc": rcs, "commit": _git("rev-parse", "HEAD")}
    if any(rcs.values()):
        doc["status"] = "ERROR"
        (out / "legacy.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(rcs))
        return 2
    doc.update({
        "protected_diff": protected_diff(a.base),
        "golden_25": golden_diff(out / "replay.json"),
        "quality_12": quality_diff(out / "quality-scripted.json"),
        "holdout_24": holdout_diff(out / "holdout-results.json"),
        "real_model_history": real_model_history(),
    })
    ok = all(doc[k]["ok"] for k in ("protected_diff", "golden_25", "quality_12", "holdout_24"))
    doc["status"] = "PASS" if ok else "FAIL"
    (out / "legacy.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for k in ("protected_diff", "golden_25", "quality_12", "holdout_24"):
        d = doc[k]
        print(f"{k:<15} ok={d['ok']} " + json.dumps({x: d[x] for x in d if x in ("changed", "untracked", "passed", "total",
              "per_case_diffs", "per_config_passed", "summary", "diffs", "verdicts_compared")}, ensure_ascii=False))
    print(f"real_model_history: {len(doc['real_model_history'])} files listed, not recomputed")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
