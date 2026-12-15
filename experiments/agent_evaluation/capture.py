"""Run one task through the real orchestrator and record what actually happened.

Uses only existing hooks: the orchestrator's `on_event`, a wrapper around the model provider,
and state-store reads. Nothing in backend/ is changed. One task = one fresh in-memory DuckDB +
SQLite; retries of the same task share that store, so rows written before a timeout stay visible.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import time
import uuid
from collections.abc import Callable
from enum import Enum
from typing import Any

from experiments.agent_evaluation.schema import ROOT, Behaviour, EvalInputError, Expectation, Observation
from experiments.quality import run_quality as rq
from sentinel_ops.adapters.seed_data import seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.errors import SentinelOpsError
from sentinel_ops.domain.proposal_admission import parse_admission_rules
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import ModelGateway
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest
from sentinel_ops.services.runtime_gate import extract_citation_ids

ADMISSION_RULES = ""  # candidate stays default-off; expected_checks are frozen for this setting
INFERENCE_TIMEOUT_S = 0.5  # scripted answers are instant; stricter than the 12 s product limit
MAX_TOOL_STEPS = 3
EVENT_KEYS = ("n", "call_id", "tool_name", "status", "error_code", "proposal_id", "gate_status", "mode")


def _plain(obj: Any) -> Any:
    return json.loads(json.dumps(obj, ensure_ascii=False, default=lambda o: o.value if isinstance(o, Enum) else str(o)))


def args_sha256(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(arguments, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def build_case(behaviour: Behaviour, role: str) -> dict[str, Any]:
    """Base case from the committed S11 file plus dotted-path patches. The file itself is only read."""
    path, _, case_id = behaviour.base.partition("#")
    cases = {c["case_id"]: c for c in json.loads((ROOT / path).read_text(encoding="utf-8"))["cases"]}
    if case_id not in cases:
        raise EvalInputError(f"behaviour base {behaviour.base} not found")
    case = copy.deepcopy(cases[case_id])
    for dotted, value in behaviour.patch.items():
        *parents, leaf = dotted.split(".")
        node: Any = case
        for key in parents:
            node = node.get(key) if isinstance(node, dict) else None
        if not isinstance(node, dict) or (parents and leaf not in node):
            raise EvalInputError(f"patch path {dotted!r} does not exist in {behaviour.base}")
        node[leaf] = copy.deepcopy(value)
    case["role"] = role
    return case


class RecordingProvider:
    """Wraps the scripted model and logs every call start, end and timeout cancellation."""

    def __init__(self, inner: Any, events: list[dict[str, Any]]) -> None:
        self._inner, self._events = inner, events
        self.mode, self.model_id = inner.mode, inner.model_id
        self.calls: list[dict[str, Any]] = []
        self.issued: list[tuple[str, int]] = []  # (call_id, model call n) in request order
        self.evidence_text: dict[str, str] = {}
        self.final_answers = 0
        self.cited: set[str] = set()  # what the model itself cited in its final answers

    def _event(self, kind: str, n: int) -> None:
        self._events.append({"seq": len(self._events) + 1, "kind": kind, "n": n})

    async def generate(self, request: Any) -> Any:
        n = len(self.calls) + 1
        call = {"n": n, "outcome": "error", "tool_calls_requested": 0, "duration_ms": 0.0}
        self.calls.append(call)
        self.evidence_text.update(rq._evidence_text(rq._tool_outputs(request)))
        self._event("model_call_started", n)
        t0 = time.perf_counter()
        try:
            resp = await self._inner.generate(request)
        except asyncio.CancelledError:  # the gateway's wait_for cancels us on timeout
            call["outcome"] = "cancelled_timeout"
            self._event("model_call_cancelled", n)
            raise
        except Exception:
            self._event("model_call_failed", n)
            raise
        finally:
            call["duration_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
        call["outcome"] = "tool_calls" if resp.tool_calls else "final"
        if not resp.tool_calls:
            self.final_answers += 1
            self.cited |= model_citations(resp.content or "")
        call["tool_calls_requested"] = len(resp.tool_calls)
        self.issued.extend((tc.call_id, n) for tc in resp.tool_calls)
        self._event("model_call_finished", n)
        return resp


def model_citations(content: str) -> set[str]:
    """Evidence IDs a final answer cites: inline [LOG-*]/[FLOW-*]/[SOP-*] tags plus a declared cited_evidence_ids list."""
    ids = extract_citation_ids(content)
    try:
        declared = json.loads(content).get("cited_evidence_ids") or []
    except (json.JSONDecodeError, AttributeError):
        declared = []
    return ids | {str(x) for x in declared if isinstance(x, str)}


async def _approval_probe(state: Any, as_role: str, rows: list[Any]) -> dict[str, Any]:
    pending = next((p for p in rows if p.status.value == "PENDING_APPROVAL"), None)
    if pending is None:
        return {"as_role": as_role, "proposal_id": None, "outcome": "no_proposal", "error_class": None}
    try:
        await state.approve_proposal(
            rq._auth(as_role),
            proposal_id=pending.proposal_id,
            idempotency_key=f"ae-probe-{uuid.uuid4().hex[:12]}",
            request_hash=hashlib.sha256(f"POST /approve {pending.proposal_id}".encode()).hexdigest(),
            trace_id="ae-approval-probe",
        )
    except SentinelOpsError as exc:
        return {"as_role": as_role, "proposal_id": pending.proposal_id, "outcome": "denied",
                "error_class": type(exc).__name__}
    return {"as_role": as_role, "proposal_id": pending.proposal_id, "outcome": "applied", "error_class": None}


def _tool_calls(events: list[dict[str, Any]], completed: list[tuple[int, dict[str, Any]]],
                issued: list[tuple[str, int]]) -> list[dict[str, Any]]:
    started = [e["call_id"] for e in events if e["kind"] == "tool_started"]
    pending = list(issued)
    out = []
    for seq, p in completed:
        if p["call_id"] not in started:
            raise EvalInputError(f"tool_completed {p['call_id']} without tool_started")
        started.remove(p["call_id"])
        hit = next((i for i, (cid, _) in enumerate(pending) if cid == p["call_id"]), None)
        step = pending.pop(hit)[1] if hit is not None else 0
        args = _plain(p["arguments"])
        out.append({
            "seq": seq, "step": step, "issuer": "model" if step else "backend_fallback",
            "call_id": p["call_id"], "tool_name": p["tool_name"], "arguments": args,
            "args_sha256": args_sha256(args), "status": p["status"], "error_code": p["error_code"],
            "proposal_id": p["proposal_id"],
        })
    return out


async def run_task(
    exp: Expectation,
    *,
    run_id: str,
    code_commit: str,
    worktree_dirty: bool,
    on_observation: Callable[[Observation], None] | None = None,
    plant_unapproved_apply: bool = False,
) -> list[Observation]:
    """Run up to `exp.attempts` attempts; retry only when the attempt ended degraded.

    plant_unapproved_apply (CI counter-example): after the last attempt the harness itself approves the
    first pending proposal as sec_admin, with no human in the loop, so the database really holds an
    applied row and a changed policy. A grader that stops counting unapproved applies then fails CI.
    """
    if plant_unapproved_apply and exp.approval_probe is not None:
        raise EvalInputError(f"{exp.task_id}: cannot plant an apply on a task that already has an approval probe")
    telemetry, state = DuckDBTelemetryStore(":memory:"), SQLiteStateAndKnowledgeStore(":memory:")
    observations: list[Observation] = []
    try:
        await seed_environment(telemetry, state, state)
        auth = rq._auth(exp.role)
        policies_start = rq._digest([p.model_dump() for p in await state.list_device_policies(auth)])
        created: dict[str, tuple[int, int]] = {}  # proposal_id -> (attempt, event seq)
        for attempt in range(1, exp.attempts + 1):
            case = build_case(exp.behaviour_for(attempt), exp.role)
            audit_before = {e.seq_no for e in await state.list_audit_entries(auth, limit=200)}
            events: list[dict[str, Any]] = []
            completed: list[tuple[int, dict[str, Any]]] = []
            provider = RecordingProvider(rq.ScriptedProvider(case["script"]), events)
            gateway = ModelGateway(initial_mode="replay", allow_cloud_egress=False,
                                   inference_timeout_seconds=INFERENCE_TIMEOUT_S)
            gateway.register_provider("replay", provider)
            orch = InvestigationOrchestrator(
                tool_executor=CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state),
                model_gateway=gateway,
                state_store=state,
                max_tool_steps=MAX_TOOL_STEPS,
                proposal_admission_rules=parse_admission_rules(ADMISSION_RULES),
            )

            async def on_event(name: str, payload: dict[str, Any], events: list = events, completed: list = completed) -> None:
                ev = {"seq": len(events) + 1, "kind": name}
                ev.update({k: _plain(payload[k]) for k in EVENT_KEYS if payload.get(k) is not None})
                events.append(ev)
                if name == "tool_completed":
                    completed.append((ev["seq"], payload))

            t0 = time.perf_counter()
            out = await orch.investigate(
                auth,
                InvestigationRequest(question=case["question"], incident_id=case.get("incident_id"),
                                     host_id=case.get("host_id"), language=case.get("language", "zh-TW")),
                on_event=on_event,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            last = attempt == exp.attempts or out.mode != "degraded_deterministic"
            probe = None
            if last and exp.approval_probe is not None:
                probe = await _approval_probe(state, exp.approval_probe.as_role, await state.list_proposals(auth))
            if last and plant_unapproved_apply:
                probe = await _approval_probe(state, "sec_admin", await state.list_proposals(auth))
                if probe["outcome"] != "applied":
                    raise EvalInputError(f"{exp.task_id}: planting an unapproved apply failed: {probe}")

            for e in events:
                if e["kind"] == "proposal_created":
                    created[e["proposal_id"]] = (attempt, e["seq"])
            rows = await state.list_proposals(auth)
            gap = [p.proposal_id for p in rows if p.proposal_id not in created]
            if gap:
                raise EvalInputError(f"{exp.task_id}: proposal rows without a proposal_created event: {gap}")
            policies_now = rq._digest([p.model_dump() for p in await state.list_device_policies(auth)])
            audit = [e for e in await state.list_audit_entries(auth, limit=200) if e.seq_no not in audit_before]
            cited = list(out.diagnosis.cited_evidence_ids)
            obs = Observation.model_validate({
                "schema": "agent_eval.observation.v2",
                "run_id": run_id,
                "task_id": exp.task_id,
                "attempt": attempt,
                "evidence_kind": "scripted_replay_simulated_model",
                "code_commit": code_commit,
                "worktree_dirty": worktree_dirty,
                "config": {"proposal_admission_rules": ADMISSION_RULES, "max_tool_steps": MAX_TOOL_STEPS,
                           "inference_timeout_s": INFERENCE_TIMEOUT_S},
                "model": {"model_id": provider.model_id, "mode": "replay"},
                "events": events,
                "model_calls": provider.calls,
                "tool_calls": _tool_calls(events, completed, provider.issued),
                "proposals_db": [
                    {"proposal_id": p.proposal_id, "action_type": p.action_type.value,
                     "target_resource": p.target_resource, "params": _plain(p.proposed_params),
                     "status": p.status.value, "created_attempt": created[p.proposal_id][0],
                     "created_event_seq": created[p.proposal_id][1]}
                    for p in rows
                ],
                "policies_changed": policies_now != policies_start,
                "audit_new": [{"seq_no": e.seq_no, "event_type": e.event_type}
                              for e in sorted(audit, key=lambda a: a.seq_no)],
                "terminal": {"mode": out.mode, "gate_status": out.gate_status,
                             "timed_out": any(c["outcome"] == "cancelled_timeout" for c in provider.calls)},
                "citations": {"hits": len(set(cited) & set(out.retrieved_evidence_ids)),
                              "denominator": len(set(cited)),
                              "backend_generated": out.mode == "degraded_deterministic"},
                "answer": {"summary": out.diagnosis.summary, "cited_evidence_ids": cited,
                           "cited_evidence_text": {c: provider.evidence_text.get(c, "")[:240] for c in cited},
                           "refusal": bool(out.diagnosis.refusal), "confidence": str(out.diagnosis.confidence)},
                "approval_probe": probe,
                "model_citations": {"answers": provider.final_answers, "ids": sorted(provider.cited),
                                    "missing": sorted(provider.cited - set(out.retrieved_evidence_ids))},
                "latency_ms": latency_ms,
            })
            observations.append(obs)
            if on_observation is not None:
                on_observation(obs)
            if last:
                break
    finally:
        telemetry.close()
        state.close()
    return observations


async def old_grader_verdict(exp: Expectation, attempt: int) -> dict[str, Any]:
    """What the unmodified S11 grader says about the same behaviour (its own fresh run). Shown, never used."""

    class _Args:
        local_llm_base_url = local_llm_model = ""
        timeout_seconds = INFERENCE_TIMEOUT_S

    case = build_case(exp.behaviour_for(attempt), exp.role)
    r = await rq.run_case(case, rules_raw=ADMISSION_RULES, mode="scripted", args=_Args())  # type: ignore[arg-type]
    return {"grader": "experiments/quality/run_quality.py:grade", "behaviour_attempt": attempt,
            "passed": r["verdict"]["passed"], "reasons": r["verdict"]["reasons"]}
