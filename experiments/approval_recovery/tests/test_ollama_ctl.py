"""Preload, warm-up verdicts and per-task residency against the fake Ollama (A2 venv). Durations are scaled down by
patching the module constants in the test only; the shipped limits (900 s preload, 300 s uncounted, 12 s probe) stay."""
from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

from experiments.approval_recovery import fake_llm, ollama_ctl
from experiments.approval_recovery.suite import main

MODEL = "qwen3.8:27b-16k"


@pytest.fixture
def serve(tmp_path: Path):
    servers = []

    def start(**sim: object) -> tuple[str, fake_llm.Sim, Path]:
        state = fake_llm.Sim(**sim)  # type: ignore[arg-type]
        log = tmp_path / f"requests-{len(servers)}.jsonl"
        srv = fake_llm.make_server(0, log, model=MODEL, sim=state)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}", state, log

    yield start
    for srv in servers:
        srv.shutdown()


def test_preload_keeps_alive_without_options(serve) -> None:
    root, _, log = serve(load_s=0.2)
    rec = ollama_ctl.preload(root, MODEL)
    assert rec["ok"] and rec["resident"] and rec["ms"] >= 200
    reqs = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    assert [(r["path"], r["keep_alive"], r["options"]) for r in reqs] == [("/api/generate", -1, None)]


def test_preload_timeout_and_partial_gpu_are_not_resident(serve) -> None:
    root, _, _ = serve(load_s=1.0)
    rec = ollama_ctl.preload(root, MODEL, timeout_s=0.3)
    assert not rec["ok"] and "did not finish" in rec["error"] and not rec["resident"]
    root, _, _ = serve(vram_fraction=0.8)
    rec = ollama_ctl.preload(root, MODEL)
    assert rec["ok"] and not rec["resident"]


def test_warmup_tells_too_slow_from_not_resident(serve, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ollama_ctl, "PROBE_TIMEOUT_S", 1.0)
    monkeypatch.setattr(ollama_ctl, "UNCOUNTED_TIMEOUT_S", 5.0)
    root, _, _ = serve()
    ollama_ctl.preload(root, MODEL)
    rc, rec = asyncio.run(ollama_ctl.warmup(root, MODEL))
    assert rc == 0 and len(rec["uncounted"]) == 2 and all(p["clean"] for p in rec["probes"])
    root, _, _ = serve(slow_s=1.5)  # resident, every call slower than the probe limit
    ollama_ctl.preload(root, MODEL)
    rc, rec = asyncio.run(ollama_ctl.warmup(root, MODEL))
    assert rc == 1 and rec["resident_after"] and all(p["timeouts"] for p in rec["probes"])
    assert all(u["clean"] for u in rec["uncounted"])  # the uncounted calls are not cut at the probe limit
    # unloaded after the 6 uncounted calls; a reload started by a probe outlasts the probe limit and is aborted
    root, _, _ = serve(load_s=2.0, abort_inline_over_s=1.0, evict_after=6)
    ollama_ctl.preload(root, MODEL)
    rc, rec = asyncio.run(ollama_ctl.warmup(root, MODEL))
    assert rc == 2 and not rec["resident_after"]


def test_ensure_resident_reloads_only_when_unloaded(serve) -> None:
    root, sim, _ = serve(load_s=0.2)
    ollama_ctl.preload(root, MODEL)
    assert ollama_ctl.ensure_resident(root, MODEL)["resident_before"] is True
    sim.loaded = False
    rec = ollama_ctl.ensure_resident(root, MODEL)
    assert rec["reloaded"] and rec["resident_after"] and rec["reload_ms"] >= 200
    sim.loaded, sim.evicted, sim.no_reload = False, True, True
    assert ollama_ctl.ensure_resident(root, MODEL)["resident_after"] is False


def _dual(root: str, out: Path) -> tuple[int, dict]:
    rc = main(["dual", "--mode", "local", "--rounds", "1", "--timeout-seconds", "12", "--output", str(out),
               "--local-llm-base-url", f"{root}/v1", "--local-llm-model", MODEL, "--ollama-root", root,
               "--run-kind", "local_dry_run"])
    return rc, json.loads((out / "dual.json").read_text(encoding="utf-8")) if (out / "dual.json").exists() else {}


def test_comparison_reloads_an_unloaded_model_and_records_it(serve, tmp_path: Path) -> None:
    # unloaded inside the third task; the in-task reload is aborted (as when it outlasts 12 s), so the per-task check
    # must reload it before the next task
    root, _, _ = serve(load_s=0.2, abort_inline_over_s=0.1, evict_after=8)
    ollama_ctl.preload(root, MODEL)
    rc, d = _dual(root, tmp_path / "reload")
    assert rc == 0, d.get("summary")
    assert d["summary"]["residency"]["reloads"] >= 1 and d["summary"]["residency"]["stopped"] is None
    assert len(d["rows"]) == 9 and all(r["residency"]["resident_after"] for r in d["rows"])
    assert sum(1 for r in d["rows"] if r["investigation_mode"] == "degraded_deterministic") >= 1  # the hit task, recorded


def test_comparison_stops_when_the_model_cannot_be_reloaded(serve, tmp_path: Path) -> None:
    root, _, _ = serve(load_s=0.2, evict_after=8, no_reload=True)
    ollama_ctl.preload(root, MODEL)
    rc, d = _dual(root, tmp_path / "stuck")
    run = json.loads((tmp_path / "stuck" / "run.json").read_text(encoding="utf-8"))
    assert rc == 1 and "model_kept_resident" in run["scenarios"][0]["failed_checks"]
    assert d["summary"]["residency"]["stopped"] and len(d["rows"]) < 9
