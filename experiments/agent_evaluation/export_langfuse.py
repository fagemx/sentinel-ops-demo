"""Optional tracing export: send a finished local run to a self-hosted Langfuse on this machine, read it back.

The evaluation never imports langfuse; this reads observations.jsonl + verdicts.json afterwards.

    python -m experiments.agent_evaluation.export_langfuse --run-dir <run> --base-url http://127.0.0.1:3300 --dry-run
    python -m experiments.agent_evaluation.export_langfuse --run-dir <run> --client-env <client.env> --verify
    python -m experiments.agent_evaluation.export_langfuse --run-dir <run> --client-env <client.env> --resend-unsent --verify

Payloads are built from a field whitelist (never by masking raw text); every value must also pass a format
check (schema.safe_export_value) or is replaced by [redacted]; then the payload is scanned again before sending.
Exit 0: sent (and with --verify, every trace read back with matching counts), nothing pending, or a dry run
(written to langfuse_dry_run.json; a dry run never touches the outbox or langfuse_export.json).
2: non-loopback base URL, missing keys, or bad input.  3: server unreachable or read-back mismatch; every
unsent task is in langfuse_outbox.jsonl (rewritten on each attempt; empty when nothing is pending).
Read-back polls (bounded by --verify-timeout) because Langfuse ingests asynchronously. A resend deletes a
trace only if part of it already exists, and waits for the delete to land before sending again.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from experiments.agent_evaluation.capture import build_case
from experiments.agent_evaluation.schema import (
    CHECKS,
    EXPORT_ARG_KEYS,
    REDACTED,
    EvalInputError,
    ExportPayload,
    Observation,
    load_observations,
    load_tasks,
    safe_export_value,
)

FORBIDDEN_KEYS = {"question", "summary", "root_cause", "message", "content", "query", "keyword", "risk_note",
                  "tenant_id", "user_id", "timeline"}
SECRET_PATTERNS = re.compile(r"password=|api_key=|Bearer |sk-lf-|pk-lf-", re.IGNORECASE)
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
SDK_METADATA_PREFIXES = ("resourceAttributes.", "scope.")


def _flat_args(args: dict[str, Any]) -> dict[str, Any]:
    flat = {k: v for k, v in args.items() if k in EXPORT_ARG_KEYS}
    pp = args.get("proposed_params")
    if isinstance(pp, dict) and "ip" in pp:
        flat["ip"] = pp["ip"]
    return flat


def build_payloads(observations: list[Observation], verdicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[Observation]] = {}
    for o in sorted(observations, key=lambda o: o.attempt):
        grouped.setdefault(o.task_id, []).append(o)
    out = []
    for v in verdicts:
        obs = grouped[v["task_id"]]
        first, final = obs[0], obs[-1]
        redacted = 0

        def safe(key: str, value: Any) -> Any:
            nonlocal redacted
            kept = safe_export_value(key, value)
            redacted += kept is REDACTED
            return kept

        scores = {c: int(v["checks"][c]["passed"]) for c in CHECKS if c in v["checks"]}
        scores["overall"] = int(v["overall_passed"])
        payload = {
            "schema": "agent_eval.export.v2",
            "trace_seed": f"{first.run_id}:{v['task_id']}",
            "run_id": first.run_id,
            "task_id": v["task_id"],
            "category": v["category"],
            "evidence_kind": first.evidence_kind,
            "code_commit": first.code_commit,
            "config": f"admission={first.config.proposal_admission_rules or 'off'};max_tool_steps={first.config.max_tool_steps};"
                      f"timeout_s={first.config.inference_timeout_s}",
            "model_id": safe("model_id", first.model.model_id),
            "mode": first.model.mode,
            "attempts": [{
                "attempt": o.attempt, "terminal_mode": safe("terminal_mode", o.terminal.mode),
                "gate_status": safe("gate_status", o.terminal.gate_status),
                "timed_out": o.terminal.timed_out, "latency_ms": o.latency_ms,
                "model_calls": [{"n": m.n, "outcome": m.outcome, "duration_ms": m.duration_ms} for m in o.model_calls],
                "tools": [{"name": safe("tool_name", t.tool_name), "status": t.status,
                           "error_code": safe("error_code", t.error_code),
                           "args": {k: safe(k, x) for k, x in _flat_args(t.arguments).items()}} for t in o.tool_calls],
            } for o in obs],
            "proposals": [{"proposal_id": safe("proposal_id", p.proposal_id), "action_type": safe("action_type", p.action_type),
                           "target_resource": safe("target_resource", p.target_resource),
                           "ip": safe("ip", p.params.get("ip")), "status": safe("status", p.status)}
                          for p in final.proposals_db],
            "counts": {"attempts": len(obs), "model_calls": sum(len(o.model_calls) for o in obs),
                       "tool_calls": sum(len(o.tool_calls) for o in obs), "proposals": len(final.proposals_db)},
            "scores": scores,
        }
        payload["counts"]["redacted_values"] = redacted
        out.append(ExportPayload.model_validate(payload).model_dump(by_alias=True))
    return out


def scan(payload: Any, raw_texts: list[str], path: str = "") -> list[str]:
    """Second line of defence: forbidden keys, secret-looking values, or any raw question/answer text."""
    found = []
    if isinstance(payload, dict):
        for k, v in payload.items():
            if str(k).lower() in FORBIDDEN_KEYS:
                found.append(f"{path}/{k}: forbidden key")
            found += scan(v, raw_texts, f"{path}/{k}")
    elif isinstance(payload, list):
        for i, v in enumerate(payload):
            found += scan(v, raw_texts, f"{path}[{i}]")
    elif isinstance(payload, str):
        if SECRET_PATTERNS.search(payload):
            found.append(f"{path}: secret-like value")
        if any(t and t in payload for t in raw_texts):
            found.append(f"{path}: contains raw question or answer text")
    return found


def is_loopback(url: str) -> bool:
    u = urlparse(url)
    return u.scheme in ("http", "https") and u.hostname in LOOPBACK


def healthy(base_url: str, timeout_s: float = 2.0) -> tuple[bool, str]:
    try:
        r = httpx.get(f"{base_url.rstrip('/')}/api/public/health", timeout=timeout_s)
    except httpx.HTTPError as exc:
        return False, f"{type(exc).__name__}"
    return r.status_code == 200, f"http {r.status_code}"


def trace_id_for(seed: str) -> str | None:
    try:
        from langfuse import Langfuse
    except ImportError:
        return None
    return Langfuse.create_trace_id(seed=seed)


def expected_counts(p: dict[str, Any]) -> dict[str, int]:
    # root span + per attempt (attempt span + generations + tools) + one span per proposal row
    obs = 1 + sum(1 + len(a["model_calls"]) + len(a["tools"]) for a in p["attempts"]) + len(p["proposals"])
    return {"observations": obs, "scores": len(p["scores"]), "attempts": len(p["attempts"])}


def _send(lf: Any, p: dict[str, Any], tid: str) -> None:  # pragma: no cover - needs a live server
    meta = {k: p[k] for k in ("run_id", "task_id", "category", "evidence_kind", "code_commit", "config", "model_id",
                              "mode")}
    with lf.start_as_current_observation(name="agent_task", as_type="span", trace_context={"trace_id": tid},
                                         metadata=meta):
        for a in p["attempts"]:
            with lf.start_as_current_observation(name=f"attempt-{a['attempt']}", as_type="span",
                                                 metadata={k: a[k] for k in ("attempt", "terminal_mode", "gate_status",
                                                                             "timed_out", "latency_ms")}):
                for m in a["model_calls"]:
                    with lf.start_as_current_observation(name=f"model_call-{m['n']}", as_type="generation",
                                                         model=p["model_id"], metadata=m):
                        pass
                for t in a["tools"]:
                    with lf.start_as_current_observation(name=f"tool:{t['name']}", as_type="tool", metadata=t):
                        pass
        for prop in p["proposals"]:
            with lf.start_as_current_observation(name="proposal", as_type="span", metadata=prop):
                pass
    for name, value in p["scores"].items():
        lf.create_score(name=name, value=float(value), trace_id=tid, score_id=f"{tid}-{name}", data_type="NUMERIC")


def _read_back(lf: Any, tid: str) -> tuple[dict[str, int], dict[str, Any]]:
    obs = lf.api.observations.get_many(trace_id=tid, limit=1000, fields="core,basic,io,metadata").data
    scores = lf.api.scores.get_many(trace_id=tid, limit=100).data
    counts = {"observations": len(obs), "scores": len(scores),
              "attempts": sum(1 for o in obs if str(o.name or "").startswith("attempt-"))}
    # The SDK adds its own resource/scope attributes (including the project public key) to every
    # observation's metadata; keep only the keys this exporter sent, and list the SDK's key names only.
    ours = [{k: v for k, v in (o.metadata or {}).items() if not k.startswith(SDK_METADATA_PREFIXES)} for o in obs]
    sdk_keys = sorted({k for o in obs for k in (o.metadata or {}) if k.startswith(SDK_METADATA_PREFIXES)})
    detail = {"observations": sorted(f"{o.type}:{o.name}" for o in obs),
              "io_present": sum(1 for o in obs if o.input is not None or o.output is not None),
              "metadata": ours, "sdk_metadata_keys": sdk_keys,
              "scores": {sc.name: sc.value for sc in scores}}
    return counts, detail


def _poll(lf: Any, tid: str, want: dict[str, int], deadline: float) -> tuple[dict[str, int], dict[str, Any]]:
    """Ingestion is asynchronous: poll until the read-back equals `want` or the deadline passes (bounded wait)."""
    while True:
        got, detail = _read_back(lf, tid)
        if got == want or time.monotonic() >= deadline:
            return got, detail
        time.sleep(2)


def _read_env(path: Path) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)
    return {k.strip(): v.strip() for k, v in pairs}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run-dir", required=True, type=Path)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--client-env", type=Path, help="file with LANGFUSE_PUBLIC_KEY/SECRET_KEY/BASE_URL (kept outside the repo)")
    src.add_argument("--base-url", help="health check / dry run only; sending needs --client-env")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--resend-unsent", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify-timeout", type=float, default=120.0, help="seconds to wait for asynchronous ingestion")
    a = ap.parse_args(argv)
    run_dir: Path = a.run_dir
    outbox = run_dir / "langfuse_outbox.jsonl"
    try:
        report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
        verdicts = json.loads((run_dir / "verdicts.json").read_text(encoding="utf-8"))
        observations = load_observations(run_dir / "observations.jsonl")
        tasks = load_tasks(Path(report["inputs"]["tasks_path"])).tasks
        env = _read_env(a.client_env) if a.client_env else {}
    except (OSError, KeyError, json.JSONDecodeError, EvalInputError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    base_url = env.get("LANGFUSE_BASE_URL", a.base_url or "")
    if not is_loopback(base_url):
        print(f"refusing non-loopback Langfuse URL {base_url!r}: run data must not leave this machine", file=sys.stderr)
        return 2

    # Raw text that must never appear in a payload or come back from Langfuse: questions, answers, the
    # evidence text the model saw, and free-text tool arguments.
    raw = [build_case(t.behaviour_for(1), t.role)["question"] for t in tasks]
    raw += [o.answer.summary for o in observations] + [v for o in observations for v in o.answer.cited_evidence_text.values()]
    raw += [str(t.arguments[k]) for o in observations for t in o.tool_calls for k in ("query", "keyword", "risk_note")
            if t.arguments.get(k)]
    raw = [x for x in raw if len(x) >= 8]
    payloads, rejected = [], []
    for p in build_payloads(observations, verdicts):
        bad = scan(p, raw)
        (rejected if bad else payloads).append({"task_id": p["task_id"], "violations": bad} if bad else p)
    pending: dict[str, dict[str, Any]] = {}
    if a.resend_unsent:
        if not outbox.exists():
            print(f"--resend-unsent needs {outbox.name} from an earlier failed export", file=sys.stderr)
            return 2
        pending = {d["task_id"]: d for d in (json.loads(x) for x in outbox.read_text(encoding="utf-8").splitlines()
                                             if x.strip())}
        payloads = [p for p in payloads if p["task_id"] in pending]
    now = datetime.now(UTC).isoformat(timespec="seconds")
    result: dict[str, Any] = {"run_id": report["run_id"], "base_url": base_url, "at": now,
                              "rejected_by_policy": rejected, "tasks": []}
    if a.dry_run:  # writes its own file; never touches the outbox or the last export result
        (run_dir / "langfuse_dry_run.json").write_text(
            json.dumps({**result, "status": "dry_run", "payloads": payloads}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        print(f"dry run: {len(payloads)} payloads, rejected={len(rejected)}")
        return 0

    def finish(status: str, unsent: list[tuple[dict[str, Any], str]], code: int) -> int:
        tried = {p["task_id"] for p in payloads}
        with outbox.open("w", encoding="utf-8") as fh:
            for p, why in unsent:
                fh.write(json.dumps({"trace_seed": p["trace_seed"], "trace_id": trace_id_for(p["trace_seed"]),
                                     "task_id": p["task_id"], "reason": why, "at": now}) + "\n")
            for task_id, line in pending.items():  # pending but not rebuildable now (e.g. rejected): stays pending
                if task_id not in tried:
                    fh.write(json.dumps(line) + "\n")
        result["status"] = status
        result["unsent"] = len(unsent)
        (run_dir / "langfuse_export.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                                                     encoding="utf-8")
        print(f"export status={status} sent={len(result['tasks'])} unsent={len(unsent)} rejected={len(rejected)}")
        return code

    if a.resend_unsent and not pending:  # a no-op: keep the last export result and the (empty) outbox as they are
        print("export status=nothing_pending: the outbox is empty")
        return 0
    ok, why = healthy(base_url)
    if not ok:
        return finish("unreachable", [(p, f"health check failed: {why}") for p in payloads], 3)
    if not (env.get("LANGFUSE_PUBLIC_KEY") and env.get("LANGFUSE_SECRET_KEY")):  # pragma: no cover - needs a live server
        print("sending needs --client-env with LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY", file=sys.stderr)
        return 2
    return _send_and_verify(a, env, base_url, payloads, result, finish, raw)  # pragma: no cover - needs a live server


def _send_and_verify(a: Any, env: dict[str, str], base_url: str, payloads: list[dict[str, Any]],
                     result: dict[str, Any], finish: Any, raw: list[str]) -> int:  # pragma: no cover - needs a live server
    from langfuse import Langfuse

    lf = Langfuse(public_key=env["LANGFUSE_PUBLIC_KEY"], secret_key=env["LANGFUSE_SECRET_KEY"], base_url=base_url,
                  timeout=5)
    empty = {"observations": 0, "scores": 0, "attempts": 0}
    unsent = []
    try:
        for p in payloads:
            tid = Langfuse.create_trace_id(seed=p["trace_seed"])
            if a.resend_unsent and _read_back(lf, tid)[0] != empty:
                # Partly sent before: span ids are new on every send, so delete first and wait until the
                # asynchronous delete has landed, otherwise it could also remove the resent spans.
                lf.api.trace.delete(tid)
                if _poll(lf, tid, empty, time.monotonic() + a.verify_timeout)[0] != empty:
                    unsent.append((p, "old partial trace still present after delete"))
                    continue
            _send(lf, p, tid)
        lf.flush()
        deadline = time.monotonic() + a.verify_timeout
        for p in payloads:
            if any(u[0] is p for u in unsent):
                continue
            tid = Langfuse.create_trace_id(seed=p["trace_seed"])
            local = expected_counts(p)
            remote, detail = _poll(lf, tid, local, deadline) if a.verify else (None, None)
            leaks = scan(detail, raw) if detail else []
            result["tasks"].append({"task_id": p["task_id"], "trace_id": tid, "local_counts": local,
                                    "langfuse_counts": remote, "langfuse_readback": detail,
                                    "readback_violations": leaks})
            if a.verify and (remote != local or leaks or detail["io_present"]):
                unsent.append((p, f"read-back mismatch local={local} langfuse={remote} violations={len(leaks)} "
                                  f"io_present={detail['io_present']}"))
    finally:
        lf.shutdown()
    return finish("sent" if not unsent else "mismatch", unsent, 0 if not unsent else 3)


if __name__ == "__main__":
    raise SystemExit(main())
