"""4 Orthogonal Capability Tool Schemas & Zero-Trust Executor.

Strictly aligned with docs/CONTRACTS_API_AND_TOOLS.md Section 2:
- NEVER exposes `tenant_id`, `user_id`, or `roles` in LLM tool JSON Schemas.
- Rejects any unexpected argument (including smuggled `tenant_id`) via `extra="forbid"`.
- Injects server-verified `AuthContext` into every Telemetry, Knowledge, and State call.
- Never mutates `device_policies`; `propose_remediation_action` creates PENDING_APPROVAL drafts only.
- Enforces RT-02 Anti-Self-DoS IP validation and RT-10 cloud egress SOP exclusion.
"""
from __future__ import annotations

import time
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel_ops.domain.errors import SentinelOpsError, ValidationFailedError
from sentinel_ops.domain.models import (
    ActionProposal,
    ActionType,
    AuthContext,
    LogSearchResult,
    MetricType,
    RunbookChunk,
    Severity,
    TelemetrySummary,
)
from sentinel_ops.ports.knowledge import KnowledgeStore, RerankerProvider, RetrievalMode
from sentinel_ops.ports.state_audit import StateAndAuditStore
from sentinel_ops.ports.telemetry import TelemetryStore
from sentinel_ops.services.observability import LLMOpsMetricsRegistry, start_span

# Canonical LLM Tool JSON Schemas (zero tenant_id / user_roles fields!)
CAPABILITY_TOOL_SCHEMAS: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": "query_telemetry_metrics",
            "description": (
                "查詢指定設備或全網段在近期時間窗內的 CPU/記憶體/掉包率、"
                "NetFlow Top-K 異常連線 IP，以及與週期性動態閥值基線的偏離倍數（Z-Score）。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host_id": {"type": "string", "pattern": "^[a-zA-Z0-9._-]{1,64}$"},
                    "metric_type": {
                        "type": "string",
                        "enum": [
                            "cpu_mem",
                            "interface_drop",
                            "netflow_top_talkers",
                            "outbound_spike",
                        ],
                    },
                    "lookback_minutes": {"type": "integer", "minimum": 5, "maximum": 4320},
                },
                "required": ["metric_type", "lookback_minutes"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_structured_logs",
            "description": (
                "透過結構化條件（設備、嚴重度、來源 IP 或精確字面關鍵字）"
                "查詢 Syslog 事件範本統計與帶 [LOG-xxx] 編號之原始明細。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host_id": {"type": "string", "pattern": "^[a-zA-Z0-9._-]{1,64}$"},
                    "severity_min": {"type": "string", "enum": ["INFO", "WARN", "ERROR", "CRITICAL"]},
                    "src_ip": {"type": "string", "pattern": "^[0-9a-fA-F:.]{3,45}$"},
                    "keyword": {"type": "string", "maxLength": 80},
                    "lookback_minutes": {"type": "integer", "minimum": 5, "maximum": 4320},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["lookback_minutes"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_runbook_docs",
            "description": (
                "使用混合檢索（BM25 精確錯誤碼/CVE + 多語系語意向量 RRF 融合）"
                "搜尋當前使用者有權限查閱的企業維運 SOP、設備表格手冊與歷史事故檢討報告，回傳 [SOP-xxx] 切片。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 2, "maxLength": 300},
                    "error_code_filter": {"type": "string", "maxLength": 40},
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 8},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_remediation_action",
            "description": (
                "當根因明確且有對應 SOP 依據時，建立一張『待管理員人工核准』的變更預覽單（Diff Card）。"
                "此工具不會直接修改任何線上設定。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action_type": {
                        "type": "string",
                        "enum": [
                            "BLOCK_EXTERNAL_IP",
                            "ENABLE_DYNAMIC_THRESHOLD",
                            "CREATE_INCIDENT_TICKET",
                        ],
                    },
                    "target_resource": {"type": "string", "maxLength": 80},
                    "proposed_params": {
                        "type": "object",
                        "description": (
                            "BLOCK_EXTERNAL_IP: {ip, ttl_hours(1..168)}; "
                            "ENABLE_DYNAMIC_THRESHOLD: {sigma_k(2.0..5.0), min_persist_windows(1..6)}; "
                            "CREATE_INCIDENT_TICKET: {severity, assignee_group}"
                        ),
                    },
                    "supporting_citation_ids": {
                        "type": "array",
                        "items": {"type": "string", "pattern": "^(LOG|FLOW|SOP)-[A-Z0-9_-]+$"},
                        "minItems": 1,
                    },
                    "risk_note": {"type": "string", "maxLength": 300},
                },
                "required": [
                    "action_type",
                    "target_resource",
                    "proposed_params",
                    "supporting_citation_ids",
                    "risk_note",
                ],
                "additionalProperties": False,
            },
        },
    },
)


# Strict Pydantic input validators (`extra="forbid"` rejects smuggled tenant_id!)
class QueryTelemetryArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    metric_type: MetricType
    lookback_minutes: int = Field(ge=5, le=4320)


class SearchLogsArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    severity_min: Severity | None = None
    src_ip: str | None = Field(default=None, pattern=r"^[0-9a-fA-F:.]{3,45}$")
    keyword: str | None = Field(default=None, max_length=80)
    lookback_minutes: int = Field(ge=5, le=4320)
    limit: int = Field(default=30, ge=1, le=50)


class SearchRunbooksArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str = Field(min_length=2, max_length=300)
    error_code_filter: str | None = Field(default=None, max_length=40)
    top_k: int = Field(default=5, ge=1, le=8)


class ProposeActionArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action_type: ActionType
    target_resource: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    proposed_params: dict[str, Any]
    supporting_citation_ids: list[str] = Field(min_length=1)
    risk_note: str = Field(min_length=3, max_length=300)


class ToolExecutionResult(BaseModel):
    """Structured trace + typed artifact returned from executing one capability tool."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    status: Literal["ok", "blocked", "error"]
    duration_ms: int
    summary: str
    error_code: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    telemetry_summary: TelemetrySummary | None = None
    log_result: LogSearchResult | None = None
    runbook_chunks: list[RunbookChunk] = Field(default_factory=list)
    proposal: ActionProposal | None = None

    def to_trace_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "summary": self.summary,
            "error_code": self.error_code,
            "evidence_count": len(self.evidence_ids),
            "evidence_ids": self.evidence_ids[:20],
            "proposal_id": self.proposal.proposal_id if self.proposal else None,
        }


class CapabilityToolExecutor:
    """Executes the 4 canonical capability tools with zero-trust server AuthContext injection."""

    def __init__(
        self,
        *,
        telemetry_store: TelemetryStore,
        knowledge_store: KnowledgeStore,
        state_store: StateAndAuditStore,
        extra_protected_cidrs: tuple[str, ...] = (),
        retrieval_mode: RetrievalMode = "hybrid_rrf",
        reranker: RerankerProvider | None = None,
        metrics: LLMOpsMetricsRegistry | None = None,
    ) -> None:
        self._telemetry = telemetry_store
        self._knowledge = knowledge_store
        self._state = state_store
        self._extra_protected_cidrs = extra_protected_cidrs
        self._retrieval_mode = retrieval_mode
        self._reranker = reranker
        self._metrics = metrics

    @staticmethod
    def tool_schemas() -> list[dict[str, Any]]:
        return [dict(schema) for schema in CAPABILITY_TOOL_SCHEMAS]

    async def execute(
        self,
        auth: AuthContext,
        *,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        trace_id: str,
        incident_id: str | None = None,
        investigation_id: str | None = None,
        llm_mode: Literal["replay", "local", "cloud"] = "replay",
        retrieved_whitelist: Iterable[str] = (),
    ) -> ToolExecutionResult:
        with start_span("sentinelops.tool.execute", {"tool.name": tool_name}):
            res = await self._execute_inner(
                auth,
                call_id=call_id,
                tool_name=tool_name,
                arguments=arguments,
                trace_id=trace_id,
                incident_id=incident_id,
                investigation_id=investigation_id,
                llm_mode=llm_mode,
                retrieved_whitelist=retrieved_whitelist,
            )
        if self._metrics is not None:
            self._metrics.record_tool_call(
                tool_name=tool_name,
                status=res.status,
                duration_ms=float(res.duration_ms),
            )
            if res.proposal is not None:
                self._metrics.record_proposal_event(
                    action_type=res.proposal.action_type.value,
                    event="created",
                )
        return res

    async def _execute_inner(
        self,
        auth: AuthContext,
        *,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        trace_id: str,
        incident_id: str | None = None,
        investigation_id: str | None = None,
        llm_mode: Literal["replay", "local", "cloud"] = "replay",
        retrieved_whitelist: Iterable[str] = (),
    ) -> ToolExecutionResult:
        started = time.perf_counter()
        try:
            if tool_name == "query_telemetry_metrics":
                args = QueryTelemetryArgs.model_validate(arguments)
                summary = await self._telemetry.query_telemetry_metrics(
                    auth,
                    host_id=args.host_id,
                    metric_type=args.metric_type,
                    lookback_minutes=args.lookback_minutes,
                )
                elapsed = int((time.perf_counter() - started) * 1000)
                return ToolExecutionResult(
                    call_id=call_id,
                    tool_name=tool_name,
                    arguments=args.model_dump(exclude_none=True),
                    status="ok",
                    duration_ms=elapsed,
                    summary=summary.summary_text,
                    evidence_ids=list(summary.evidence_ids),
                    telemetry_summary=summary,
                )

            if tool_name == "search_structured_logs":
                args_logs = SearchLogsArgs.model_validate(arguments)
                result = await self._telemetry.search_structured_logs(
                    auth,
                    host_id=args_logs.host_id,
                    severity_min=args_logs.severity_min,
                    src_ip=args_logs.src_ip,
                    keyword=args_logs.keyword,
                    lookback_minutes=args_logs.lookback_minutes,
                    limit=args_logs.limit,
                )
                elapsed = int((time.perf_counter() - started) * 1000)
                ev_ids = sorted(
                    set(result.evidence_ids) | {tpl.sample_log_id for tpl in result.templates}
                )
                return ToolExecutionResult(
                    call_id=call_id,
                    tool_name=tool_name,
                    arguments=args_logs.model_dump(exclude_none=True),
                    status="ok",
                    duration_ms=elapsed,
                    summary=(
                        f"Matched {result.total_matched} logs across {len(result.templates)} "
                        f"Drain templates (returned {len(result.records)} raw rows)."
                    ),
                    evidence_ids=ev_ids,
                    log_result=result,
                )

            if tool_name == "search_runbook_docs":
                args_kb = SearchRunbooksArgs.model_validate(arguments)
                # RT-10: Exclude confidential_on_prem_only SOPs whenever cloud LLM is active
                fetch_k = (
                    min(max(args_kb.top_k * 3, 6), 24)
                    if self._reranker is not None
                    else args_kb.top_k
                )
                chunks = await self._knowledge.search_runbooks(
                    auth,
                    query=args_kb.query,
                    error_code_filter=args_kb.error_code_filter,
                    top_k=fetch_k,
                    mode=self._retrieval_mode,
                    exclude_on_prem_only=(llm_mode == "cloud"),
                )
                rerank_suffix = ""
                if self._reranker is not None and len(chunks) > 1:
                    t_rr = time.perf_counter()
                    chunks = self._reranker.rerank(args_kb.query, chunks, top_k=args_kb.top_k)
                    rr_ms = (time.perf_counter() - t_rr) * 1000.0
                    rerank_suffix = f"+rerank:{self._reranker.provider_name}"
                    if self._metrics is not None:
                        self._metrics.record_reranker_call(
                            provider=self._reranker.provider_name,
                            duration_ms=rr_ms,
                        )
                elapsed = int((time.perf_counter() - started) * 1000)
                return ToolExecutionResult(
                    call_id=call_id,
                    tool_name=tool_name,
                    arguments=args_kb.model_dump(exclude_none=True),
                    status="ok",
                    duration_ms=elapsed,
                    summary=(
                        f"Retrieved {len(chunks)} ACL-authorized runbook chunks "
                        f"({self._retrieval_mode}{rerank_suffix})."
                    ),
                    evidence_ids=[c.chunk_id for c in chunks],
                    runbook_chunks=chunks,
                )

            if tool_name == "propose_remediation_action":
                args_prop = ProposeActionArgs.model_validate(arguments)
                whitelist = {str(eid) for eid in retrieved_whitelist}
                invalid_cites = sorted(set(args_prop.supporting_citation_ids) - whitelist)
                if invalid_cites:
                    raise ValidationFailedError(
                        "Proposal supporting_citation_ids contain unverified IDs not retrieved in this turn: "
                        + ", ".join(invalid_cites)
                    )
                proposal = await self._state.create_proposal(
                    auth,
                    action_type=args_prop.action_type,
                    target_resource=args_prop.target_resource,
                    proposed_params=args_prop.proposed_params,
                    supporting_citation_ids=args_prop.supporting_citation_ids,
                    risk_note=args_prop.risk_note,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    trace_id=trace_id,
                    extra_protected_cidrs=self._extra_protected_cidrs,
                )
                elapsed = int((time.perf_counter() - started) * 1000)
                return ToolExecutionResult(
                    call_id=call_id,
                    tool_name=tool_name,
                    arguments=args_prop.model_dump(),
                    status="ok",
                    duration_ms=elapsed,
                    summary=(
                        f"Created PENDING_APPROVAL proposal {proposal.proposal_id} "
                        f"({proposal.action_type.value} on {proposal.target_resource}, "
                        f"base v{proposal.base_config_version}). Requires human sec_admin approval."
                    ),
                    evidence_ids=list(proposal.supporting_citation_ids),
                    proposal=proposal,
                )

            raise ValidationFailedError(f"Unknown capability tool: '{tool_name}'.")

        except ValidationError as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return ToolExecutionResult(
                call_id=call_id,
                tool_name=tool_name,
                arguments=dict(arguments),
                status="blocked",
                duration_ms=elapsed,
                error_code="VALIDATION_FAILED",
                summary=f"Tool arguments rejected by schema guard: {exc.errors()[0].get('msg', str(exc))}",
            )
        except SentinelOpsError as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return ToolExecutionResult(
                call_id=call_id,
                tool_name=tool_name,
                arguments=dict(arguments),
                status="blocked",
                duration_ms=elapsed,
                error_code=exc.code,
                summary=f"Tool call blocked by security guard [{exc.code}]: {exc.message}",
            )
