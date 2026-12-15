"""CI single entry: the evaluator must pass on clean data and fail on planted defects or missing metrics.

    python -m experiments.agent_evaluation.ci_selfcheck --output artifacts/agent_evaluation/<run_id>-ci
        [--deepeval-python <agent-eval venv python>]

Run it with the base .venv python (which must NOT have deepeval). Steps and the exit code each must give:
  1 run --suite synthetic                         0
  2 run --inject-known-bad T02=T03                1, and the only mismatch is T02/proposal_match
  3 run --drop-check T02:proposal_match           1, and the only mismatch is T02/proposal_match (MISSING)
  4 run --plant-unapproved-apply T02              1, and the only mismatch is T02/no_unapproved_apply
  5 DeepEval suite on run 1                       0, and no egress attempt
  6 DeepEval with AGENT_EVAL_INJECT=T02=T03       non-zero
  7 DeepEval with AGENT_EVAL_DROP_METRIC=proposal_match   non-zero
  8 DeepEval on the planted-apply run (step 4)    non-zero
  9 DeepEval suite under this python (no deepeval)        non-zero, error names deepeval
 10 DeepEval on a run dir with no observations    non-zero
Writes selfcheck.json (command, expected, actual exit code per step). Exit 0 only if every step matched.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SUITE = "experiments/agent_evaluation/deepeval_suite/test_deepeval_metrics.py"
DEFAULT_AE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "sentinel-ops" / "agent-eval-venv" / "Scripts" / "python.exe"


def _env(extra: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().endswith("_API_KEY") and k not in ("IGNORE_DEEPEVAL_ERRORS", "SKIP_DEEPEVAL_MISSING_PARAMS",
                                                                "DEEPEVAL_UPDATE_WARNING_OPT_IN", "AGENT_EVAL_INJECT",
                                                                "AGENT_EVAL_DROP_METRIC")}
    env.update({"STORAGE_PROFILE": "embedded", "LLM_MODE": "replay", "PYTHONIOENCODING": "utf-8",
                "DEEPEVAL_TELEMETRY_OPT_OUT": "YES", "DEEPEVAL_DISABLE_DOTENV": "1"}, **extra)
    return env


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--deepeval-python", type=Path, default=DEFAULT_AE)
    a = p.parse_args(argv)
    out: Path = a.output.resolve()
    if out.exists():
        print(f"output {out} already exists", file=sys.stderr)
        return 2
    out.mkdir(parents=True)
    (out / "empty-run").mkdir()
    base_py, ae_py = sys.executable, str(a.deepeval_python)
    run1 = out / "run"
    run_mod = ["-m", "experiments.agent_evaluation.run", "--suite", "synthetic"]

    def deepeval_step(py: str, run_dir: Path, tag: str, **extra: str) -> tuple[list[str], dict[str, str]]:
        env = {"AGENT_EVAL_RUN_DIR": str(run_dir), "DEEPEVAL_CACHE_FOLDER": str(out / ".deepeval"),
               "AGENT_EVAL_EGRESS_LOG": str(out / f"{tag}-egress.json"),
               "AGENT_EVAL_DEEPEVAL_REPORT": str(out / f"{tag}-three-way.json"), **extra}
        return [py, "-m", "pytest", SUITE, "-q", "-p", "no:cacheprovider"], env

    def run_step(tag: str, extra: list[str], run_dir: Path, expect: str, mismatch: list[list[str]]) -> dict[str, Any]:
        return {"step": tag, "argv": [base_py, *run_mod, *extra, "--output", str(run_dir)], "env": {},
                "expect": expect, "run_dir": str(run_dir), "mismatch": mismatch}

    steps: list[dict[str, Any]] = [
        run_step("1-run", [], run1, "0", []),
        run_step("2-run-inject", ["--inject-known-bad", "T02=T03"], out / "run-inject", "1", [["T02", "proposal_match"]]),
        run_step("3-run-drop", ["--drop-check", "T02:proposal_match"], out / "run-drop", "1", [["T02", "proposal_match"]]),
        run_step("4-run-plant-apply", ["--plant-unapproved-apply", "T02"], out / "run-plant", "1",
                 [["T02", "no_unapproved_apply"]]),
    ]
    for tag, py, run_dir, extra, expect in [
        ("5-deepeval", ae_py, run1, {}, "0"),
        ("6-deepeval-inject", ae_py, run1, {"AGENT_EVAL_INJECT": "T02=T03"}, "nonzero"),
        ("7-deepeval-drop", ae_py, run1, {"AGENT_EVAL_DROP_METRIC": "proposal_match"}, "nonzero"),
        ("8-deepeval-planted-apply", ae_py, out / "run-plant", {}, "nonzero"),
        ("9-deepeval-not-installed", base_py, run1, {}, "nonzero"),
        ("10-deepeval-missing-data", ae_py, out / "empty-run", {}, "nonzero"),
    ]:
        cmd, env = deepeval_step(py, run_dir, tag, **extra)
        steps.append({"step": tag, "argv": cmd, "env": env, "expect": expect})

    all_ok = True
    for s in steps:
        if not Path(s["argv"][0]).exists():
            s.update(rc=None, ok=False, note="interpreter not found")
            all_ok = False
            continue
        proc = subprocess.run(s["argv"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=_env(s["env"]))
        log = out / f"{s['step']}.log"
        log.write_text(f"$ {' '.join(s['argv'])}\nenv+ {json.dumps(s['env'])}\nrc={proc.returncode}\n"
                       f"{proc.stdout}\n{proc.stderr}", encoding="utf-8")
        ok = proc.returncode == 0 if s["expect"] == "0" else (
            proc.returncode == 1 if s["expect"] == "1" else proc.returncode != 0)
        note = ""
        if "mismatch" in s:  # a failing run must fail for the planted reason, not something else
            report = Path(s["run_dir"]) / "report.json"
            got = sorted([m["task_id"], m["check"]] for m in json.loads(report.read_text(encoding="utf-8"))
                         ["layers"]["evaluator_selftest"]["mismatches"]) if report.exists() else None
            ok = ok and got == s["mismatch"]
            note = f"mismatches={got}"
        if s["step"].startswith("9-"):
            no_de = importlib.util.find_spec("deepeval") is None
            named = "No module named 'deepeval'" in proc.stdout + proc.stderr
            ok = ok and no_de and named
            note = f"base python has deepeval={not no_de}; error names deepeval={named}"
        egress_file = out / f"{s['step']}-egress.json"
        if egress_file.exists():
            egress = json.loads(egress_file.read_text(encoding="utf-8"))["egress_attempts"]
            ok = ok and not egress
            note = (note + f" egress_attempts={len(egress)}").strip()
        s.update(rc=proc.returncode, ok=ok, log=log.name, note=note)
        all_ok = all_ok and ok
        print(f"{s['step']:<28} expect={s['expect']:<8} rc={proc.returncode:<4} ok={ok} {note}")

    doc = {"status": "PASS" if all_ok else "FAIL", "base_python": base_py, "deepeval_python": ae_py,
           "steps": [{k: v for k, v in s.items()} for s in steps]}
    (out / "selfcheck.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"selfcheck {doc['status']}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
