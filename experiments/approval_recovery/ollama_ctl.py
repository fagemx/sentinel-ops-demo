"""Keep the model resident on the rented GPU (Ollama only; the product never uses this).

Loading ~17 GB into VRAM is not an inference call, so the product's 12 s limit applies neither to the preload nor to the
uncounted warm-up. Run a206-001 failed exactly there: every 12 s warm-up call disconnected mid-load, Ollama aborted the
load ("client connection closed before llama-server finished loading") and the next call started over. The 12 s probe
and the formal comparison keep the 12 s limit and the three tool rounds unchanged.

  python -m experiments.approval_recovery.ollama_ctl preload <out_dir> <model> <ollama_root>
      exit 0 resident and fully on GPU | 1 load failed or timed out | 2 loaded but not fully on GPU | 3 unreachable
  python -m experiments.approval_recovery.ollama_ctl warmup <out_dir> <model> <ollama_root>
      exit 0 a 12 s probe ran clean | 1 probes timed out while the model is resident (too slow at 12 s)
      | 2 probes failed and the model is not resident | 3 unreachable or model errors that are not timeouts
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx

from experiments.approval_recovery import flows
from experiments.approval_recovery.schema import TASKS_A206, load_expectations, run_kind_label

PRELOAD_TIMEOUT_S = float(os.environ.get("A206_PRELOAD_TIMEOUT_S", "900"))  # env override exists for the rehearsal
UNCOUNTED_TIMEOUT_S = 300.0  # first real-shaped requests after a load were ~45 s slower on this host type
UNCOUNTED_RUNS = 2
PROBE_TIMEOUT_S = flows.LOCAL_TIMEOUT_S  # 12 s, the product limit
PROBES = 3
WARMUP_TASK = "P1"  # a frozen A206 question, used only for its request shape; never counted


def ps_entry(root: str, model: str) -> dict[str, Any] | None:
    models = httpx.get(f"{root}/api/ps", timeout=10).json().get("models", [])
    return next((m for m in models if model in (m.get("name"), m.get("model"))), None)


def resident(entry: dict[str, Any] | None) -> bool:
    return bool(entry) and (entry.get("size") or 0) > 0 and (entry.get("size_vram") or 0) >= entry["size"]


def preload(root: str, model: str, timeout_s: float = PRELOAD_TIMEOUT_S) -> dict[str, Any]:
    """Load without a prompt and keep it loaded. No options: the alias' own num_ctx must match later requests,
    or Ollama would reload the model on the first real call."""
    t0 = time.perf_counter()
    error = None
    try:
        httpx.post(f"{root}/api/generate", json={"model": model, "keep_alive": -1}, timeout=timeout_s).raise_for_status()
    except httpx.TimeoutException:
        error = f"load did not finish within {timeout_s:.0f} s"
    except httpx.HTTPError as exc:
        error = f"{type(exc).__name__}: {str(exc)[:200]}"
    ms = round((time.perf_counter() - t0) * 1000)
    entry = ps_entry(root, model)  # unreachable here raises: the caller reports it
    return {"ok": error is None, "error": error, "ms": ms, "ps": entry, "resident": resident(entry)}


def ensure_resident(root: str, model: str) -> dict[str, Any]:
    """Before each formal task: reload (uncounted, no 12 s limit) if the model was unloaded meanwhile."""
    try:
        entry = ps_entry(root, model)
        if resident(entry):
            return {"resident_before": True, "resident_after": True, "size_vram": entry["size_vram"]}
        p = preload(root, model)
    except httpx.HTTPError as exc:
        return {"resident_before": None, "resident_after": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    return {"resident_before": False, "resident_after": p["resident"], "reloaded": True, "reload_ms": p["ms"],
            "reload_error": p["error"]}


async def _investigation(exp: Any, root: str, model: str, timeout_s: float, work: Path) -> dict[str, Any]:
    cfg = flows.ModelConfig(mode="local", base_url=f"{root}/v1", model_id=model, timeout_s=timeout_s)
    t0 = time.perf_counter()
    inv = await flows.investigate_fresh(work / "biz.sqlite", exp, cfg, run_id=work.name, task_id=exp.task_id, strict=False)
    calls = inv.provider.calls
    timeouts = flows.timed_out_calls(calls, timeout_s)
    errors = sum(1 for c in calls if c["outcome"] in ("cancelled_timeout", "error")) - timeouts
    return {"timeout_s": timeout_s, "ms": round((time.perf_counter() - t0) * 1000), "mode": inv.outcome.mode,
            "model_calls": [{"outcome": c["outcome"], "ms": c["duration_ms"]} for c in calls],
            "timeouts": timeouts, "errors": errors, "clean": timeouts == 0 and errors == 0}


async def warmup(root: str, model: str) -> tuple[int, dict[str, Any]]:
    exp = load_expectations(TASKS_A206)[WARMUP_TASK]
    rec: dict[str, Any] = {"task": WARMUP_TASK, "counted": False, "uncounted_timeout_s": UNCOUNTED_TIMEOUT_S,
                           "probe_timeout_s": PROBE_TIMEOUT_S, "uncounted": [], "probes": []}
    with tempfile.TemporaryDirectory(prefix="a206-warmup-") as tmp:
        for i in range(UNCOUNTED_RUNS):
            rec["uncounted"].append(await _investigation(exp, root, model, UNCOUNTED_TIMEOUT_S, Path(tmp) / f"u{i}"))
        for i in range(PROBES):
            rec["probes"].append(await _investigation(exp, root, model, PROBE_TIMEOUT_S, Path(tmp) / f"p{i}"))
    try:
        rec["ps_after"] = ps_entry(root, model)
    except httpx.HTTPError as exc:
        rec["verdict"] = f"model service unreachable after warm-up: {type(exc).__name__}"
        return 3, rec
    rec["resident_after"] = resident(rec["ps_after"])
    if any(p["clean"] for p in rec["probes"]):
        rec["verdict"] = "ok: at least one 12 s probe finished without a timeout or error"
        return 0, rec
    t = sum(p["timeouts"] for p in rec["probes"])
    e = sum(p["errors"] for p in rec["probes"])
    if not rec["resident_after"]:
        rec["verdict"] = f"model not resident on GPU after the probes ({t} timeouts, {e} errors): unloaded or never loaded"
        return 2, rec
    if t and not e:
        rec["verdict"] = f"model resident on GPU but all {PROBES} probes hit the 12 s limit ({t} timeouts): too slow here"
        return 1, rec
    rec["verdict"] = f"model resident but the probes got {e} errors that are not timeouts (and {t} timeouts)"
    return 3, rec


def main(argv: list[str] | None = None) -> int:
    cmd, out, model, root = (argv or sys.argv[1:])[:4]
    out_dir = Path(out) / "model"
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        if cmd == "preload":
            rec = preload(root, model)
            rc = 0 if rec["resident"] else (1 if not rec["ok"] or rec["ps"] is None else 2)
            if rc == 2:
                rec["error"] = f"loaded but only {rec['ps'].get('size_vram')}/{rec['ps'].get('size')} bytes on GPU"
        elif cmd == "warmup":
            rc, rec = asyncio.run(warmup(root, model))
        else:
            raise SystemExit(f"unknown command {cmd}")
    except Exception as exc:  # an uncaught exception would exit 1, which the runner reads as a model verdict
        rc, rec = 3, {"error": f"{type(exc).__name__}: {str(exc)[:500]}"}
    rec = {"run_kind": run_kind_label(os.environ.get("A206_RUN_KIND")), **rec}  # first field, see schema.RUN_KINDS
    (out_dir / f"{cmd}.json").write_text(json.dumps(rec, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rec, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
