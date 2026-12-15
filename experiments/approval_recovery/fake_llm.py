"""Loopback fake of an OpenAI-compatible /v1/chat/completions, for the A206 dry run only (no model).

Fixed behaviour: first call with tools -> one search_structured_logs call; a P1-style question ("建立封鎖提案")
-> one BLOCK card for 185.220.101.42 citing the log that shows it; then a final JSON diagnosis. A question
containing SLOW_MARKER answers after 13 s, so the 12 s gateway limit must fire and the run must degrade.
Calls without tools (the reviewer) get {"verdict": "no_objection"}. Every request is logged as one JSON line.

Ollama side (rehearsal of the rented-GPU flow): identity endpoints shaped like real 0.40.22 answers, and a residency
simulation (`Sim`) built on what run a206-001 showed: the model starts unloaded; /api/generate without a prompt loads it;
a chat call on an unloaded model loads it inline, and that load is aborted when it outlasts the client's 12 s limit.

  python -m experiments.approval_recovery.fake_llm --port 18080 --log requests.jsonl
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SLOW_MARKER = "攻擊 core-sw-02 的外部 IP"  # cases.json I3
SLOW_S = 13.0


def _reply(model: str, content: str = "", tool_calls: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {"id": "fake", "object": "chat.completion", "model": model,
            "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0}}


def _call(name: str, args: dict[str, Any], i: int = 1) -> dict[str, Any]:
    return {"id": f"call_{name}_{i}", "type": "function",
            "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}


def answer(body: dict[str, Any]) -> dict[str, Any]:
    model = body.get("model", "")
    msgs = body.get("messages", [])
    if not body.get("tools"):
        return _reply(model, json.dumps({"verdict": "no_objection", "objections": []}))
    user = next((m.get("content") or "" for m in msgs if m.get("role") == "user"), "")
    host = (re.search(r'"host_id":\s*"([^"]+)"', user) or [None, "bastion-gw-01"])[1]
    tool_out = [m.get("content") or "" for m in msgs if m.get("role") == "tool"]
    if not tool_out:
        return _reply(model, tool_calls=[_call("search_structured_logs",
                                                {"host_id": host, "lookback_minutes": 180, "limit": 30})])
    text = "\n".join(tool_out)
    logs = re.findall(r'"log_id":\s*"(LOG-[^"]+)"', text)
    proposed = any(m.get("role") == "assistant" and "propose_remediation_action" in json.dumps(m.get("tool_calls") or [])
                   for m in msgs)
    if "建立封鎖提案" in user and not proposed:
        hit = re.search(r'"log_id":\s*"(LOG-[^"]+)"[^}]*185\.220\.101\.42', text)
        cite = [hit.group(1)] if hit else logs[:1]
        return _reply(model, tool_calls=[_call("propose_remediation_action", {
            "action_type": "BLOCK_EXTERNAL_IP", "target_resource": host,
            "proposed_params": {"ip": "185.220.101.42", "ttl_hours": 24}, "supporting_citation_ids": cite,
            "risk_note": "fake dry-run card"})])
    cited = logs[:1]
    return _reply(model, json.dumps({
        "summary": "Fake dry-run diagnosis." + "".join(f" [{c}]" for c in cited), "root_cause": "fake",
        "timeline": [], "ruled_out_hypotheses": [], "recommended_actions": [], "cited_evidence_ids": cited,
        "refusal": False, "injection_detected": False, "confidence": "medium"}, ensure_ascii=False))


WEIGHTS = "sha256-f5f1dd8920d417aac2718b0bda3403da274301efdd6760b4f0f4b864ff2ad57d"
PROJECTOR = "sha256-ac3714bfdddeca31351f2752bf1a63f266f4df87c0b68c895e44945ca704448e"


SIZE = 16909546288  # bytes /api/ps reported for qwen3.8:27b-16k on the rental host type


class Sim:
    """Residency state. Sleeps here are the simulated model, not test waits."""

    def __init__(self, load_s: float = 0.5, abort_inline_over_s: float = 12.0, vram_fraction: float = 1.0,
                 slow_s: float = 0.0, evict_after: int = 0, no_reload: bool = False) -> None:
        self.load_s, self.abort_inline_over_s, self.vram_fraction = load_s, abort_inline_over_s, vram_fraction
        self.slow_s, self.evict_after, self.no_reload = slow_s, evict_after, no_reload
        self.loaded = self.evicted = False
        self.chats = 0
        self.lock = threading.Lock()

    def load(self, inline: bool) -> bool:
        with self.lock:  # Ollama serialises loads
            if self.loaded:
                return True
            time.sleep(self.load_s)
            if (self.evicted and self.no_reload) or (inline and self.load_s > self.abort_inline_over_s):
                return False  # reload refused / client gone mid-load, load aborted
            self.loaded = True
            return True

    def chat_done(self) -> None:
        with self.lock:
            self.chats += 1
            if self.evict_after and self.chats == self.evict_after:
                self.loaded, self.evicted = False, True

    def ps(self, model: str) -> list[dict[str, Any]]:
        return [{"name": model, "model": model, "size": SIZE, "size_vram": int(SIZE * self.vram_fraction),
                 "expires_at": "2318-11-26T00:00:00Z"}] if self.loaded else []


def ollama_api(path: str, body: dict[str, Any], model: str, bad: bool, sim: Sim | None = None) -> dict[str, Any] | None:
    """Rehearsal stand-in for Ollama's identity endpoints, shaped like a real 0.40.22 response."""
    base_digest = ("0" * 64) if bad else "aaee06c39dcf2437cde036998d960e1fc1494b8191be7cc9657d01e509097813"
    details = {"parent_model": "", "format": "gguf", "family": "qwen35", "parameter_size": "27.3B",
               "quantization_level": "Q8_0" if bad else "Q4_K_M"}
    if path == "/api/version":
        return {"version": "0.40.22"}
    if path == "/api/tags":
        return {"models": [{"name": "qwen3.8:27b", "digest": base_digest, "size": 17741872154},
                           {"name": model, "digest": "3f17b7a79bba71c75ea0404e9160304103e7cef8bfd503fc86d8c4d3af47c843",
                            "size": 17741872134}]}
    if path == "/api/ps":
        return {"models": sim.ps(model) if sim else []}
    if path == "/api/show":
        alias = body.get("model") == model
        mf = " ".join(f"FROM /root/.ollama/models/blobs/{b}" for b in (WEIGHTS, PROJECTOR))
        return {"modelfile": mf, "details": {**details, "parent_model": "qwen3.8:27b" if alias else "qwen3.8:27b-q4_K_M"},
                "parameters": "num_ctx                        16384" if alias else "top_k                          20"}
    return None


def make_server(port: int, log: Path, *, model: str = "qwen3.8:27b-16k", bad_identity: bool = False,
                sim: Sim | None = None) -> ThreadingHTTPServer:
    lock = threading.Lock()
    sim = sim or Sim()

    def note(rec: dict[str, Any]) -> None:
        with lock, open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), **rec}, ensure_ascii=False) + "\n")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            return

        def _json(self, obj: dict[str, Any]) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _fail(self, msg: str) -> None:
            try:
                self.send_error(500, msg)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            res = ollama_api(self.path, {}, model, bad_identity, sim)
            if res is None:
                self.send_error(404)
            else:
                self._json(res)

        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if self.path == "/api/generate" and not body.get("prompt"):
                note({"path": self.path, "model": body.get("model"), "keep_alive": body.get("keep_alive"),
                      "options": body.get("options")})
                if not sim.load(inline=False):
                    return self._fail("load failed")
                return self._json({"model": body.get("model"), "done": True, "done_reason": "load"})
            if self.path.startswith("/api/"):
                res = ollama_api(self.path, body, model, bad_identity, sim)
                return self._json(res) if res is not None else self.send_error(404)
            user = next((m.get("content") or "" for m in body.get("messages", []) if m.get("role") == "user"), "")
            slow = bool(body.get("tools")) and SLOW_MARKER in user
            note({"path": self.path, "model": body.get("model"), "reasoning_effort": body.get("reasoning_effort", "<absent>"),
                  "has_tools": bool(body.get("tools")), "response_format": body.get("response_format"),
                  "messages": len(body.get("messages", [])), "slow": slow, "loaded_before": sim.loaded})
            if not sim.load(inline=True):
                return self._fail("model not loaded (load aborted or refused)")
            if body.get("tools") and sim.slow_s:
                time.sleep(sim.slow_s)  # deliberate: a model too slow for the 12 s limit
            if slow:
                time.sleep(SLOW_S)  # deliberate: this is the server being slow, not a test wait
            data = json.dumps(answer(body), ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass  # the client already gave up (12 s limit)
            sim.chat_done()

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=18080)
    p.add_argument("--log", required=True)
    p.add_argument("--model", default="qwen3.8:27b-16k")
    p.add_argument("--bad-identity", action="store_true", help="rehearse the identity stop rule")
    p.add_argument("--load-s", type=float, default=0.5, help="seconds to load the model into VRAM")
    p.add_argument("--vram-fraction", type=float, default=1.0, help="share of the model /api/ps reports on GPU")
    p.add_argument("--slow-s", type=float, default=0.0, help="extra seconds per tool call when loaded (too slow model)")
    p.add_argument("--evict-after", type=int, default=0, help="unload after this many chat calls (0 = never)")
    p.add_argument("--no-reload", action="store_true", help="loads fail after the first eviction")
    a = p.parse_args()
    sim = Sim(load_s=a.load_s, vram_fraction=a.vram_fraction, slow_s=a.slow_s, evict_after=a.evict_after,
              no_reload=a.no_reload)
    make_server(a.port, Path(a.log), model=a.model, bad_identity=a.bad_identity, sim=sim).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
