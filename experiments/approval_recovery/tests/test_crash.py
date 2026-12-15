"""Crash point 1, real processes: the card is committed, the process dies before its checkpoint step ends.

Run in the A2 venv (needs langgraph):  python -m pytest experiments/approval_recovery/tests -q
"""
from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from experiments.approval_recovery import harness as h
from experiments.approval_recovery import stores


def _run_dir(name: str) -> Path:
    d = Path(tempfile.gettempdir()) / "approval-recovery" / f"pytest-{uuid.uuid4().hex[:8]}" / name
    d.mkdir(parents=True)
    return d


def test_crash_after_proposal_commit_adopts_not_rebuilds() -> None:
    d = _run_dir("crash1")
    assert h.run(d, "setup").rc == 0
    killed = h.run(d, "investigate", "--task", "T02", "--thread", "th-c1", "--kill-at", "after_proposal_commit",
                   expect=86)
    assert killed.rc == 86
    rows = stores.proposal_rows(d / "biz.sqlite")
    assert [r["status"] for r in rows] == ["PENDING_APPROVAL"]
    original = rows[0]["proposal_id"]

    resumed = h.run(d, "resume", "--thread", "th-c1", "--as", "l1_ops")
    assert resumed.rc == 0, resumed.stderr[-3000:]
    assert resumed.pid != killed.pid
    rows = stores.proposal_rows(d / "biz.sqlite")
    snap = stores.business_snapshot(d / "biz.sqlite")
    assert [(r["proposal_id"], r["status"]) for r in rows] == [(original, "PENDING_APPROVAL")]
    assert snap.audit_counts.get("PROPOSAL_CREATED") == 1
    assert resumed.result["next"] == ["await_review"]
    assert resumed.result["proposal_ids"] == [original]
    assert "INVESTIGATION_INCOMPLETE_ADOPTED" in resumed.result["codes"]
