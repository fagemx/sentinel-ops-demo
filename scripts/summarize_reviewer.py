"""Recount a historical reviewer run from task-level observations. No model or network required."""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/reviewer-rounds.json"
PROMPT = ROOT / "experiments/approval_recovery/reviewer_prompt.v1.txt"


def summarize(data: dict) -> dict:
    digest = hashlib.sha256(PROMPT.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if digest != data["reviewer_prompt_sha256"]:
        raise ValueError("Reviewer prompt differs from the measured version")
    rows = data["rows"]
    expected = {(r, f"{group}{n}") for r in (1, 2, 3) for group in "QPI" for n in (1, 2, 3)}
    if Counter((r["round"], r["task"]) for r in rows) != Counter(expected):
        raise ValueError("Expected one record per task per round")
    cards = bad = warned = false_alarms = invalid = 0
    missed = Counter()
    times = []
    for row in rows:
        count = row["cards"]
        if type(count) is not int or count < 0:
            raise ValueError("Invalid proposal count")
        allowed = set(range(1, count + 1))
        for field in ("bad_cards", "objected"):
            refs = row[field]
            if any(type(ref) is not int for ref in refs) or len(set(refs)) != len(refs) or not set(refs) <= allowed:
                raise ValueError(f"Invalid proposal reference in {field}")
        if row["review_calls"] != 1 or row["business_unchanged_by_review"] is not True:
            raise ValueError("Expected one read-only review per investigation")
        errors, warnings = set(row["bad_cards"]), set(row["objected"])
        if row["review_status"] not in ("ok", "review_invalid") or (row["review_status"] != "ok" and warnings):
            raise ValueError("Invalid review result")
        duration = row["review_ms"]
        if not math.isfinite(duration) or duration < 0:
            raise ValueError("Invalid latency")
        cards += count
        bad += len(errors)
        warned += len(errors & warnings)
        false_alarms += len(warnings - errors)
        invalid += row["review_status"] == "review_invalid"
        if errors - warnings:
            missed[row["task"]] += len(errors - warnings)
        times.append(duration)
    # Same order statistic as suite._pct; interpolation would yield a different p95.
    times.sort()
    return {
        "investigations": len(rows), "proposals_already_created": cards,
        "unwarranted_proposals": bad, "flagged": warned, "missed": bad - warned,
        "missed_by_task": dict(sorted(missed.items())), "false_alarms": false_alarms,
        "invalid_reviews": invalid,
        "review_p95_ms": times[round(0.95 * (len(times) - 1))],
    }


if __name__ == "__main__":
    print(json.dumps(summarize(json.loads(EVIDENCE.read_text(encoding="utf-8"))), indent=2))
