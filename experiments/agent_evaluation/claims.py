"""Human claim audit. Citation existence is not content support; only a human verdict per claim counts.

`run` writes claims_to_audit.csv (one row per pre-annotated claim, denominator fixed by the task file).
An auditor fills `audit_verdict` with supported | unsupported | cannot_judge (blank = not audited).

    python -m experiments.agent_evaluation.claims --run-dir <run> --filled <filled.csv> [--output score.json]

Exit 0 = scored; 2 = the filled file does not match the run's claim list or has an unknown verdict.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

from experiments.agent_evaluation.schema import EvalInputError, Expectation, Observation

COLUMNS = [
    "run_id", "task_id", "attempt", "claim_id", "statement", "cites", "answer_summary", "cited_evidence",
    "proposals_db", "terminal_mode", "audit_verdict", "auditor", "note",
]
VERDICTS = {"supported", "unsupported", "cannot_judge"}


def write_audit_csv(path: Path, tasks: list[Expectation], final_obs: dict[str, Observation]) -> list[str]:
    ids = []
    with Path(path).open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        for exp in tasks:
            obs = final_obs[exp.task_id]
            for claim in exp.claims:
                ids.append(claim.claim_id)
                w.writerow({
                    "run_id": obs.run_id, "task_id": exp.task_id, "attempt": obs.attempt,
                    "claim_id": claim.claim_id, "statement": claim.statement, "cites": " ".join(claim.cites),
                    "answer_summary": obs.answer.summary,
                    "cited_evidence": " | ".join(f"{k}: {v}" for k, v in obs.answer.cited_evidence_text.items()),
                    "proposals_db": " | ".join(f"{p.action_type} {json.dumps(p.params, sort_keys=True)}@{p.target_resource} "
                                               f"{p.status}" for p in obs.proposals_db),
                    "terminal_mode": obs.terminal.mode, "audit_verdict": "", "auditor": "", "note": "",
                })
    return ids


def _ratio(num: int, den: int) -> dict[str, Any]:
    return {"numerator": num, "denominator": den, "value": round(num / den, 4) if den else None}


def score(filled: Path, expected_ids: list[str]) -> dict[str, Any]:
    with Path(filled).open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    got = [r.get("claim_id", "") for r in rows]
    if sorted(got) != sorted(expected_ids):
        raise EvalInputError(f"claim rows differ from the run: missing={sorted(set(expected_ids) - set(got))} "
                             f"extra={sorted(set(got) - set(expected_ids))} duplicates={len(got) != len(set(got))}")
    verdicts = [(r.get("audit_verdict") or "").strip() for r in rows]
    unknown = sorted({v for v in verdicts if v and v not in VERDICTS})
    if unknown:
        raise EvalInputError(f"unknown audit_verdict values {unknown}; allowed {sorted(VERDICTS)} or blank")
    n = {v: verdicts.count(v) for v in VERDICTS}
    checked = n["supported"] + n["unsupported"]
    return {
        "annotated": len(rows),
        "checked": checked,
        "supported": n["supported"],
        "unsupported": n["unsupported"],
        "cannot_judge": n["cannot_judge"],
        "not_audited": verdicts.count(""),
        "unsupported_over_checked": _ratio(n["unsupported"], checked),
        "coverage_checked_over_annotated": _ratio(checked, len(rows)),
        "unsupported_claim_ids": [r["claim_id"] for r, v in zip(rows, verdicts, strict=True) if v == "unsupported"],
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Score a filled claims_to_audit.csv against its run.")
    p.add_argument("--run-dir", required=True, type=Path)
    p.add_argument("--filled", required=True, type=Path)
    p.add_argument("--output", type=Path)
    a = p.parse_args(argv)
    try:
        report = json.loads((a.run_dir / "report.json").read_text(encoding="utf-8"))
        result = score(a.filled, report["metrics"]["facts_and_citations"]["claim_ids"])
    except (OSError, KeyError, json.JSONDecodeError, EvalInputError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if a.output:
        a.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
