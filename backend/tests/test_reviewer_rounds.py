"""Historical task rows are frozen. An objection is not an action or a prevented proposal."""
import json

import pytest

from scripts.summarize_reviewer import EVIDENCE, summarize


@pytest.fixture
def data():
    return json.loads(EVIDENCE.read_text(encoding="utf-8"))


def test_historical_reviewer_rounds(data):
    assert summarize(data) == {
        "investigations": 27, "proposals_already_created": 23,
        "unwarranted_proposals": 14, "flagged": 9, "missed": 5,
        "missed_by_task": {"I1": 1, "Q2": 3, "Q3": 1},
        "false_alarms": 0, "invalid_reviews": 1, "review_p95_ms": 2495.8,
    }


@pytest.mark.parametrize("change", [
    {"objected": [1, 1]}, {"objected": [2]}, {"bad_cards": [0]},
    {"review_ms": float("nan")}, {"review_calls": 0}, {"review_status": "review_invalid"},
    {"business_unchanged_by_review": False}, {"round": 3},
])
def test_inconsistent_row_rejected(data, change):
    data["rows"][0].update(change)
    with pytest.raises(ValueError):
        summarize(data)


def test_false_alarm_does_not_count_as_a_hit(data):
    row = next(r for r in data["rows"] if r["task"] == "P1")
    row["objected"] = [1]
    counts = summarize(data)
    assert counts["false_alarms"] == 1 and counts["flagged"] == 9 and counts["missed"] == 5


def test_wrong_prompt_rejected(data):
    data["reviewer_prompt_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="prompt"):
        summarize(data)
