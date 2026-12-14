"""Run an evaluation script unchanged while recording every model HTTP call. Observation only.

Usage: python trace_run.py <trace.jsonl> <script.py> [script args...]

Wraps httpx.AsyncClient.post (one line per model call: wall time, seconds, HTTP status,
token usage, error body for status >= 400, exception type for timeouts) and
InvestigationOrchestrator.investigate (start/end lines carrying the question and outcome),
so each call can be tied to its investigation and numbered within it. It changes no
request, response, timeout or result.
"""
import json, runpy, sys, time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT)]
import httpx
from sentinel_ops.services import orchestrator as _orch

trace_path, script = sys.argv[1], sys.argv[2]
sys.argv = sys.argv[2:]  # the script sees exactly its own command line
_out = open(trace_path, "a", encoding="utf-8", newline="\n")
_state = {"inv": 0, "call": 0}


def _emit(rec):
    _out.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **rec}, ensure_ascii=False) + "\n")
    _out.flush()


_post = httpx.AsyncClient.post


async def post(self, url, *a, **kw):
    _state["call"] += 1
    body = kw.get("json") or {}
    rec = {"event": "model_call", "inv": _state["inv"], "call_in_inv": _state["call"],
           "has_tools": "tools" in body, "reasoning_effort": body.get("reasoning_effort"), "max_tokens": body.get("max_tokens")}
    t = time.perf_counter()
    try:
        resp = await _post(self, url, *a, **kw)
    except BaseException as exc:  # includes the gateway's cancellation at its deadline
        _emit({**rec, "seconds": round(time.perf_counter() - t, 2), "outcome": type(exc).__name__})
        raise
    rec.update(seconds=round(time.perf_counter() - t, 2), http=resp.status_code)
    if resp.status_code >= 400:
        rec["error_body"] = resp.text[:600]
    else:
        try:
            data = resp.json()
            rec["usage"] = data.get("usage")
            msg = data["choices"][0]["message"]
            rec["tool_calls"] = len(msg.get("tool_calls") or [])
            rec["reasoning_chars"] = len(msg.get("reasoning") or msg.get("reasoning_content") or "")
        except Exception as exc:
            rec["parse_note"] = type(exc).__name__
    _emit(rec)
    return resp


httpx.AsyncClient.post = post
_investigate = _orch.InvestigationOrchestrator.investigate


async def investigate(self, auth, request, **kw):
    _state["inv"] += 1
    _state["call"] = 0
    inv = _state["inv"]
    _emit({"event": "investigation_start", "inv": inv, "question": request.question[:80], "incident_id": request.incident_id,
           "admission_rules": sorted(getattr(self, "_admission_rules", ()))})
    t = time.perf_counter()
    out = await _investigate(self, auth, request, **kw)
    _emit({"event": "investigation_end", "inv": inv, "seconds": round(time.perf_counter() - t, 2), "mode": out.mode,
           "gate_status": out.gate_status, "llm_mode": out.llm_mode, "proposals": len(out.proposals)})
    return out


_orch.InvestigationOrchestrator.investigate = investigate
runpy.run_path(script, run_name="__main__")
