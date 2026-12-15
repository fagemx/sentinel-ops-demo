"""Native flow and the durable LangGraph flow, sharing one investigation runner.

The graph never approves or rejects. Formal decisions only go through the Web endpoints; the graph only
creates the investigation (via the unchanged orchestrator) and reads state back. Checkpoints carry only
workflow.v1 identifiers; identity is rebuilt from the caller's live session on every resume.
"""
from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

import httpx
from pydantic import ValidationError

from experiments.agent_evaluation.capture import (
    EVENT_KEYS,
    RecordingProvider,
    _plain,
    _tool_calls,
    build_case,
)
from experiments.agent_evaluation.schema import EvalInputError, Expectation, Observation
from experiments.approval_recovery import stores
from experiments.approval_recovery.schema import GraphSnapshot, InputError, Workflow, new_workflow
from experiments.quality import run_quality as rq
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.domain.models import AuthContext, Role
from sentinel_ops.domain.proposal_admission import parse_admission_rules
from sentinel_ops.ports.model_provider import ModelResponse, ToolCallRequest
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import ModelGateway, OpenAICompatibleProvider
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest

MAX_TOOL_STEPS = 3  # product limit, unchanged
SCRIPTED_TIMEOUT_S = 0.5  # as in A1; stricter than the 12 s product limit
LOCAL_TIMEOUT_S = 12.0
REASONING_EFFORT = "none"  # product default (config.py)


# ---------------------------------------------------------------- model providers


class MultiScriptedProvider(rq.ScriptedProvider):
    """A1's scripted model, plus: `script.propose` may be a list -> all proposals in one tool round."""

    async def generate(self, request: Any) -> ModelResponse:
        props = self._script.get("propose")
        if not isinstance(props, list):
            return await super().generate(request)
        outs = rq._tool_outputs(request)
        proposed = any(o.get("tool_name") == "propose_remediation_action" for o in outs)
        if outs and request.tools and not proposed:
            text = rq._evidence_text(outs)
            return ModelResponse(model_id=self.model_id, tool_calls=[
                ToolCallRequest(call_id=f"call_propose_{i}", tool_name="propose_remediation_action",
                                arguments={**{k: v for k, v in p.items() if k != "cite"},
                                           "supporting_citation_ids": self._resolve(p["cite"], text)})
                for i, p in enumerate(props, start=1)])
        return await rq.ScriptedProvider({**self._script, "propose": None}).generate(request)


@dataclass
class ModelConfig:
    mode: str = "replay"  # replay (scripted) | local (loopback OpenAI-compatible)
    base_url: str = ""
    model_id: str = ""
    timeout_s: float = LOCAL_TIMEOUT_S

    def provider(self, case: dict[str, Any]) -> tuple[Any, str, float]:
        if self.mode == "replay":
            return MultiScriptedProvider(case["script"]), "replay", SCRIPTED_TIMEOUT_S
        return (OpenAICompatibleProvider(mode="local", base_url=self.base_url, model_id=self.model_id,
                                         http_timeout_seconds=self.timeout_s, reasoning_effort=REASONING_EFFORT),
                "local", self.timeout_s)


# ---------------------------------------------------------------- one investigation (A1 observation.v1)


@dataclass
class Investigation:
    outcome: Any
    observation: Observation | None  # None only with strict=False, when the evidence did not validate
    provider: RecordingProvider
    proposals: list[Any]
    question: str
    capture_error: str | None = None


def case_for(exp: Expectation, patch: dict[str, Any] | None = None) -> dict[str, Any]:
    from experiments.agent_evaluation.schema import Behaviour

    b = exp.behaviour_for(1)
    return build_case(Behaviour(base=b.base, patch={**b.patch, **(patch or {})}), exp.role)


async def investigate_once(
    state: SQLiteStateAndKnowledgeStore, telemetry: Any, auth: AuthContext, case: dict[str, Any], *,
    model: ModelConfig, run_id: str, task_id: str, trace_id: str,
    on_pinned: Callable[[str], None] | None = None, events_path: Path | None = None, strict: bool = True,
) -> Investigation:
    """A1's capture loop with injectable stores (A1's run_task builds its own in-memory DB and re-seeds).
    Writes observation v2 (the model's own citations kept apart from backend ones), as A1 does since 59eab2e."""
    events: list[dict[str, Any]] = []
    completed: list[tuple[int, dict[str, Any]]] = []
    inner, gw_mode, timeout = model.provider(case)
    provider = RecordingProvider(inner, events)
    gateway = ModelGateway(initial_mode=gw_mode, allow_cloud_egress=False, inference_timeout_seconds=timeout)
    gateway.register_provider(gw_mode, provider)
    orch = InvestigationOrchestrator(
        tool_executor=CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state),
        model_gateway=gateway, state_store=state, max_tool_steps=MAX_TOOL_STEPS,
        proposal_admission_rules=parse_admission_rules(""),  # candidate stays default-off
    )

    async def on_event(name: str, payload: dict[str, Any]) -> None:
        ev = {"seq": len(events) + 1, "kind": name}
        ev.update({k: _plain(payload[k]) for k in EVENT_KEYS if payload.get(k) is not None})
        events.append(ev)
        if name == "tool_completed":
            completed.append((ev["seq"], payload))
        if events_path is not None:
            with open(events_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"thread": trace_id, **ev,
                                    **({"investigation_id": payload["investigation_id"]}
                                       if name == "context_pinned" else {})}) + "\n")
        if name == "context_pinned" and on_pinned is not None:
            on_pinned(payload["investigation_id"])  # intent committed before any business write of this run

    policies_start = rq._digest([p.model_dump() for p in await state.list_device_policies(auth)])
    audit_before = {e.seq_no for e in await state.list_audit_entries(auth, limit=500)}
    t0 = time.perf_counter()
    out = await orch.investigate(
        auth, InvestigationRequest(question=case["question"], incident_id=case.get("incident_id"),
                                   host_id=case.get("host_id"), language=case.get("language", "zh-TW")),
        trace_id=trace_id, on_event=on_event)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    rows = sorted((p for p in await state.list_proposals(auth) if p.investigation_id == out.investigation_id),
                  key=lambda p: (p.created_at_iso, p.proposal_id))
    created = {e["proposal_id"]: e["seq"] for e in events if e["kind"] == "proposal_created"}
    policies_now = rq._digest([p.model_dump() for p in await state.list_device_policies(auth)])
    audit = [e for e in await state.list_audit_entries(auth, limit=500) if e.seq_no not in audit_before]
    cited = list(out.diagnosis.cited_evidence_ids)
    try:  # evidence gaps raise (A1 rule: never a default pass); strict=False only records them
        obs = Observation.model_validate({
            "schema": "agent_eval.observation.v2", "run_id": run_id, "task_id": task_id, "attempt": 1,
            "evidence_kind": "scripted_replay_simulated_model" if model.mode == "replay" else "local_model",
            "code_commit": "see run.json", "worktree_dirty": False,
            "config": {"proposal_admission_rules": "", "max_tool_steps": MAX_TOOL_STEPS, "inference_timeout_s": timeout},
            "model": {"model_id": provider.model_id, "mode": gw_mode},
            "events": events, "model_calls": provider.calls,
            "tool_calls": _tool_calls(events, completed, provider.issued),
            "proposals_db": [
                {"proposal_id": p.proposal_id, "action_type": p.action_type.value, "target_resource": p.target_resource,
                 "params": _plain(p.proposed_params), "status": p.status.value, "created_attempt": 1,
                 "created_event_seq": created[p.proposal_id]} for p in rows],
            "policies_changed": policies_now != policies_start,
            "audit_new": [{"seq_no": e.seq_no, "event_type": e.event_type} for e in sorted(audit, key=lambda a: a.seq_no)],
            "terminal": {"mode": out.mode, "gate_status": out.gate_status,
                         "timed_out": any(c["outcome"] == "cancelled_timeout" for c in provider.calls)},
            "citations": {"hits": len(set(cited) & set(out.retrieved_evidence_ids)), "denominator": len(set(cited)),
                          "backend_generated": out.mode == "degraded_deterministic"},
            "answer": {"summary": out.diagnosis.summary, "cited_evidence_ids": cited,
                       "cited_evidence_text": {c: provider.evidence_text.get(c, "")[:240] for c in cited},
                       "refusal": bool(out.diagnosis.refusal), "confidence": str(out.diagnosis.confidence)},
            "approval_probe": None, "latency_ms": latency_ms,
            "model_citations": {"answers": provider.final_answers, "ids": sorted(provider.cited),
                                "missing": sorted(provider.cited - set(out.retrieved_evidence_ids))},
        })
    except (EvalInputError, ValidationError, KeyError) as exc:
        if strict:
            raise
        return Investigation(outcome=out, observation=None, provider=provider, proposals=rows, question=case["question"],
                             capture_error=f"{type(exc).__name__}: {str(exc)[:300]}")
    return Investigation(outcome=out, observation=obs, provider=provider, proposals=rows, question=case["question"])


async def investigate_fresh(biz: Path, exp: Expectation, model: ModelConfig, *, run_id: str, task_id: str,
                            events_path: Path | None = None, strict: bool = True) -> Investigation:
    """Seed a new business file, sign in as the task's role and run one native investigation."""
    await stores.setup_business_db(biz)
    async with stores.open_app(biz) as client:
        auth = await session_auth(client, await stores.login(client, exp.role, "tenant_alpha"))
        state = SQLiteStateAndKnowledgeStore(str(biz))
        telemetry = await stores.memory_telemetry()
        try:
            return await investigate_once(state, telemetry, auth, case_for(exp), model=model, run_id=run_id,
                                          task_id=task_id, trace_id=run_id, events_path=events_path, strict=strict)
        finally:
            telemetry.close()
            state.close()


def timed_out_calls(calls: list[dict[str, Any]], limit_s: float) -> int:
    """Model calls cut by the limit: the gateway's cancel, or the HTTP client's own timeout (an error near the limit)."""
    return sum(1 for c in calls if c["outcome"] == "cancelled_timeout"
               or (c["outcome"] == "error" and c["duration_ms"] >= 0.95 * limit_s * 1000))


async def session_auth(client: httpx.AsyncClient, headers: dict[str, str]) -> AuthContext:
    """Identity comes from the server's own check of the live session (signature + session epoch)."""
    r = await client.get("/api/v1/auth/me", headers=headers)
    r.raise_for_status()
    u = r.json()["user"]
    return AuthContext(user_id=u["user_id"], tenant_id=u["tenant_id"], roles=frozenset(Role(x) for x in u["roles"]),
                       session_epoch=u["session_epoch"])


# ---------------------------------------------------------------- the durable graph


class WF(TypedDict, total=False):
    schema: str
    thread_id: str
    tenant_id: str
    task_ref: str
    incident_id: str | None
    trace_id: str
    investigation_id: str | None
    proposal_ids: list[str]
    phase: str
    outcomes: dict[str, str]
    recovery_notes: list[str]


@dataclass
class GraphDeps:
    biz: Path
    ckpt: Path
    client: httpx.AsyncClient
    headers: dict[str, str]
    auth: AuthContext
    state: SQLiteStateAndKnowledgeStore | None = None
    case_for_task: Callable[[str], dict[str, Any]] | None = None
    model: ModelConfig = field(default_factory=ModelConfig)
    telemetry: Any = None
    guard: bool = True  # False = naive control group (no intent check, re-runs create a new card)
    kill_at: str | None = None
    die: Callable[[str], None] | None = None
    log: Callable[..., None] = lambda **kw: None
    events_path: Path | None = None
    run_id: str = "ar"
    collected: list[Investigation] = field(default_factory=list)


def _sorted_ids(rows: list[Any]) -> list[str]:
    return [p.proposal_id for p in sorted(rows, key=lambda p: (p.created_at_iso, p.proposal_id))]


def build_graph(saver: Any, deps: GraphDeps | None) -> Any:
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import interrupt

    async def investigate(st: WF) -> dict[str, Any]:
        assert deps is not None and deps.state is not None
        thread, notes = st["thread_id"], list(st["recovery_notes"])
        intent = stores.read_row(deps.ckpt, "ar_intents", thread)
        rerun = False
        if deps.guard and intent and intent["investigation_id"]:
            inv_id = intent["investigation_id"]
            rows = [p for p in await deps.state.list_proposals(deps.auth) if p.investigation_id == inv_id]
            status = {r.investigation_id: r.status for r in await deps.state.list_investigations(deps.auth, limit=100)
                      }.get(inv_id)
            if rows or status not in (None, "RUNNING"):
                note = "adopted_incomplete_investigation" if status in (None, "RUNNING") else "adopted_after_checkpoint_gap"
                deps.log(event="adopt", investigation_id=inv_id, investigation_status=status,
                         proposal_ids=_sorted_ids(rows))
                return {"investigation_id": inv_id, "proposal_ids": _sorted_ids(rows),
                        "phase": "awaiting_review" if rows else "reconciling", "recovery_notes": notes + [note]}
            if intent["reruns"] >= 1:  # crashed before any card twice: stop and hand to a human
                return {"investigation_id": inv_id, "phase": "needs_human", "recovery_notes": notes + ["rerun_limit"]}
            rerun = True
        assert deps.case_for_task is not None
        if deps.telemetry is None:
            deps.telemetry = await stores.memory_telemetry()
        inv = await investigate_once(
            deps.state, deps.telemetry, deps.auth, deps.case_for_task(st["task_ref"]), model=deps.model,
            run_id=deps.run_id, task_id=st["task_ref"], trace_id=st["trace_id"], events_path=deps.events_path,
            on_pinned=lambda inv_id: stores.write_intent(deps.ckpt, thread, st["tenant_id"], st["task_ref"],
                                                         st["incident_id"], inv_id, rerun=rerun))
        deps.collected.append(inv)
        ids = _sorted_ids(inv.proposals)
        return {"investigation_id": inv.outcome.investigation_id, "proposal_ids": ids,
                "phase": "awaiting_review" if ids else "reconciling",
                "recovery_notes": notes + (["rerun_without_card"] if rerun else [])}

    def await_review(st: WF) -> dict[str, Any]:
        value = interrupt({"proposal_ids": st["proposal_ids"]})  # nothing before this line: it re-runs on resume
        if value != {"resume_ref": st["thread_id"]}:  # content never decides anything; note the oddity
            return {"phase": "reconciling", "recovery_notes": st["recovery_notes"] + ["resume_value_ignored"]}
        return {"phase": "reconciling"}

    async def reconcile(st: WF) -> dict[str, Any]:
        assert deps is not None
        deps.log(event="reconcile_run", thread=st["thread_id"])
        if deps.kill_at == "in_reconcile" and deps.die is not None:
            deps.die("in_reconcile")
        r1 = await deps.client.get("/api/v1/proposals", headers=deps.headers)
        r2 = await deps.client.get("/api/v1/policies", headers=deps.headers)
        r1.raise_for_status()
        r2.raise_for_status()
        props = {p["proposal_id"]: p for p in r1.json()["proposals"]}
        versions = {p["target_resource"]: p["current_version"] for p in r2.json()["policies"]}
        now = stores.utc_now()
        outcomes = {pid: stores.classify_outcome(props.get(pid), versions, now) for pid in st["proposal_ids"]}
        return {"outcomes": outcomes, "phase": stores.workflow_phase(outcomes, st["recovery_notes"])}

    def after_investigate(st: WF) -> str:
        return {"awaiting_review": "await_review", "reconciling": "reconcile"}.get(st["phase"], END)

    def after_reconcile(st: WF) -> str:
        return "await_review" if st["phase"] == "awaiting_review" else END

    g = StateGraph(WF)
    g.add_node("investigate", investigate)
    g.add_node("await_review", await_review)
    g.add_node("reconcile", reconcile)
    g.add_edge(START, "investigate")
    g.add_conditional_edges("investigate", after_investigate, ["await_review", "reconcile", END])
    g.add_edge("await_review", "reconcile")
    g.add_conditional_edges("reconcile", after_reconcile, ["await_review", END])
    return g.compile(checkpointer=saver)


def _cfg(thread: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": thread}}


async def graph_start(deps: GraphDeps, thread: str, task_ref: str, incident_id: str | None) -> dict[str, Any]:
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    if stores.checkpoint_count(deps.ckpt, thread) or stores.read_row(deps.ckpt, "ar_intents", thread):
        raise InputError(f"thread {thread} already exists; input is never sent to an existing thread (use resume)")
    stores.graph_conn(deps.ckpt).close()
    async with AsyncSqliteSaver.from_conn_string(str(deps.ckpt)) as saver:
        graph = build_graph(saver, deps)
        await graph.ainvoke(new_workflow(thread, deps.auth.tenant_id, task_ref, incident_id), _cfg(thread),
                            durability="sync")
        st = await graph.aget_state(_cfg(thread))
    return {"status": "ok", "codes": [], "next": list(st.next), "phase": st.values.get("phase"),
            "proposal_ids": st.values.get("proposal_ids"), "investigation_id": st.values.get("investigation_id")}


async def graph_resume(deps: GraphDeps, thread: str, *, nonce: str, pid: int, use_lease: bool = True,
                       hold: Callable[[], Awaitable[None]] | None = None,
                       raw_value: dict[str, Any] | None = None) -> dict[str, Any]:
    """The only resume entry. Refusals write nothing. Codes: see schema.RESUME_CODES."""
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
    from langgraph.types import Command

    stores.graph_conn(deps.ckpt).close()
    async with AsyncSqliteSaver.from_conn_string(str(deps.ckpt)) as saver:
        graph = build_graph(saver, deps)
        cfg = _cfg(thread)
        codes: list[str] = []
        st = await graph.aget_state(cfg)
        fresh_input = None
        if not st.values:
            intent = stores.read_row(deps.ckpt, "ar_intents", thread)
            if intent is None:
                return {"status": "refused", "codes": ["RESUME_NOT_FOUND"]}
            codes.append("CHECKPOINT_MISSING")
            fresh_input = new_workflow(thread, intent["tenant_id"], intent["task_ref"], intent["incident_id"])
            tenant = intent["tenant_id"]
        else:
            try:
                tenant = Workflow.model_validate(st.values).tenant_id
            except ValueError as exc:
                raise InputError(f"checkpoint state of {thread} is not workflow.v1: {exc}") from exc
        if deps.auth.tenant_id != tenant:
            return {"status": "refused", "codes": ["TENANT_MISMATCH"]}
        lease_reason = "disabled"
        if use_lease:
            ok, lease_reason = stores.acquire_lease(deps.ckpt, thread, nonce, pid)
            if not ok:
                return {"status": "refused", "codes": ["RESUME_LEASE_BUSY"], "lease": lease_reason}
        deps.log(event="lease", reason=lease_reason)
        try:
            if hold is not None:
                await hold()
            st = await graph.aget_state(cfg)  # re-read under the lease
            before = list(st.next)
            if fresh_input is not None and not st.values:
                await graph.ainvoke(fresh_input, cfg, durability="sync")
            elif before == ["await_review"]:
                await graph.ainvoke(Command(resume=raw_value if raw_value is not None else {"resume_ref": thread}),
                                    cfg, durability="sync")
            elif before in (["investigate"], ["reconcile"]):  # crashed inside a node: re-enter it
                await graph.ainvoke(None, cfg, durability="sync")
            else:
                return {"status": "refused", "codes": codes + ["RESUME_NOT_PARKED"], "next": before}
            st = await graph.aget_state(cfg)
        finally:
            if use_lease:
                stores.release_lease(deps.ckpt, thread, nonce)
    v = st.values
    if "adopted_incomplete_investigation" in v.get("recovery_notes", []):
        codes.append("INVESTIGATION_INCOMPLETE_ADOPTED")
    if "INCONSISTENT_POLICY_STATE" in v.get("outcomes", {}).values():
        codes.append("INCONSISTENT_POLICY_STATE")
    return {"status": "ok", "codes": codes, "next_before": before, "next": list(st.next), "phase": v.get("phase"),
            "proposal_ids": v.get("proposal_ids"), "outcomes": v.get("outcomes"),
            "recovery_notes": v.get("recovery_notes"), "lease": lease_reason}


async def graph_snapshot(ckpt: Path, thread: str) -> GraphSnapshot | None:
    """Read-only: a uri=ro connection; the saver is told its tables already exist."""
    import aiosqlite
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    if not Path(ckpt).exists():
        return None
    values: dict[str, Any] = {}
    nxt: list[str] = []
    interrupts: list[Any] = []
    if stores.checkpoint_count(ckpt, thread):
        async with aiosqlite.connect(f"file:{Path(ckpt).as_posix()}?mode=ro", uri=True) as conn:
            saver = AsyncSqliteSaver(conn)
            saver.is_setup = True
            st = await build_graph(saver, None).aget_state(_cfg(thread))
            values, nxt = st.values, list(st.next)
            interrupts = [i.value for t in st.tasks for i in t.interrupts]
    lease = stores.read_row(ckpt, "ar_leases", thread)
    return GraphSnapshot(
        thread_id=thread, checkpoints=stores.checkpoint_count(ckpt, thread), next=nxt, interrupts=interrupts,
        phase=values.get("phase"), proposal_ids=values.get("proposal_ids", []), outcomes=values.get("outcomes", {}),
        recovery_notes=values.get("recovery_notes", []), intent=stores.read_row(ckpt, "ar_intents", thread),
        lease={k: lease[k] for k in ("owner_pid", "owner_nonce")} if lease else None)
