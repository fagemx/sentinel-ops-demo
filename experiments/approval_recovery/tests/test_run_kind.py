"""Rehearsal and dry-run outputs must say so in their most visible fields; a rental run must say it is not a
rehearsal. Found by independent verification: a rehearsal's dual.json read `real_model_local` and identity `match`."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from experiments.approval_recovery import fake_llm, ollama_ctl
from experiments.approval_recovery.schema import TASKS_A206
from experiments.approval_recovery.suite import main

MODEL = "qwen3.8:27b-16k"


@pytest.fixture
def root(tmp_path: Path):
    srv = fake_llm.make_server(0, tmp_path / "requests.jsonl", model=MODEL)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _two_tasks(tmp_path: Path) -> Path:
    doc = json.loads(TASKS_A206.read_text(encoding="utf-8"))
    doc["tasks"] = [t for t in doc["tasks"] if t["task_id"] in ("P1", "Q1")]
    path = tmp_path / "tasks.json"
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def _dual(root: str, tmp_path: Path, name: str, *extra: str) -> int:
    return main(["dual", "--mode", "local", "--rounds", "1", "--tasks", str(_two_tasks(tmp_path)),
                 "--local-llm-base-url", f"{root}/v1", "--local-llm-model", MODEL, "--output", str(tmp_path / name),
                 *extra])


def test_local_run_without_a_run_kind_is_refused(root: str, tmp_path: Path) -> None:
    assert _dual(root, tmp_path, "unlabelled") == 2


@pytest.mark.parametrize(("kind", "head", "evidence"), [
    ("rehearsal", "REHEARSAL", "fake_model_rehearsal"),
    ("local_dry_run", "LOCAL DRY RUN", "fake_model_local_dry_run"),
    ("rental", "RENTAL", "real_model_local"),
])
def test_every_dual_output_carries_the_run_kind(root: str, tmp_path: Path, kind: str, head: str, evidence: str) -> None:
    assert _dual(root, tmp_path, kind, "--run-kind", kind) == 0
    out = tmp_path / kind
    dual = json.loads((out / "dual.json").read_text(encoding="utf-8"))
    assert next(iter(dual)) == "run_kind" and dual["run_kind"].startswith(head)
    assert next(iter(dual["summary"])) == "run_kind" and dual["summary"]["run_kind"].startswith(head)
    assert dual["summary"]["evidence_kind"] == evidence
    assert all(r["run_kind"] == kind for r in dual["rows"])
    assert (out / "dual.md").read_text(encoding="utf-8").splitlines()[0].startswith(f"# {head}")
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    assert run["run_kind"].startswith(head)
    if kind != "rental":
        assert "NOT a model result" in dual["run_kind"] and "real_model" not in json.dumps(dual["summary"])
    else:
        assert "not a rehearsal" in dual["run_kind"]


def test_preload_and_identity_records_carry_the_run_kind(root: str, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    from experiments.approval_recovery.vast import model_identity

    monkeypatch.setenv("A206_RUN_KIND", "rehearsal")
    assert ollama_ctl.main(["preload", str(tmp_path), MODEL, root]) == 0
    pre = json.loads((tmp_path / "model" / "preload.json").read_text(encoding="utf-8"))
    assert next(iter(pre)) == "run_kind" and pre["run_kind"].startswith("REHEARSAL")
    monkeypatch.setattr("sys.argv", ["model_identity.py", str(tmp_path / "model"), root])
    assert model_identity.main() == 0
    ident = json.loads((tmp_path / "model" / "identity.json").read_text(encoding="utf-8"))
    assert next(iter(ident)) == "run_kind" and ident["run_kind"].startswith("REHEARSAL")
    monkeypatch.delenv("A206_RUN_KIND")
    assert ollama_ctl.main(["preload", str(tmp_path), MODEL, root]) == 0
    pre = json.loads((tmp_path / "model" / "preload.json").read_text(encoding="utf-8"))
    assert pre["run_kind"].startswith("UNLABELED")
