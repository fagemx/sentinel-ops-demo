"""3-Mode Pluggable ModelGateway (replay | local | cloud) with Semaphore & OutboundScrubber.

Enforces:
- RT-10 Data Sovereignty: `LLM_MODE=cloud` is hard-blocked unless `ALLOW_CLOUD_EGRESS=true`.
- Pre-egress `OutboundScrubber` runs BEFORE every provider call so raw secrets never leave.
- RT-08 Split Timeouts: `queue_acquire_timeout_seconds` (3s) vs `inference_timeout_seconds` (12s)
  protected by `asyncio.Semaphore(llm_concurrency_limit)`.
- Hot-switchable modes with zero-network `DeterministicReplayProvider` for sub-10s CI & demos.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any, Literal

import httpx
from pydantic import ValidationError

from sentinel_ops.domain.errors import RateLimitedError, ValidationFailedError
from sentinel_ops.ports.model_provider import (
    ModelMessage,
    ModelProvider,
    ModelRequest,
    ModelResponse,
    ToolCallRequest,
)
from sentinel_ops.services.observability import LLMOpsMetricsRegistry, start_span
from sentinel_ops.services.scrubber import OutboundScrubber, detect_prompt_injection_signals

logger = logging.getLogger("sentinel_ops.model_gateway")

LLMMode = Literal["replay", "local", "cloud"]

_PINNED_CONTEXT_RE = re.compile(r"<pinned_context>\s*(\{[\s\S]*?\})\s*</pinned_context>")
_ERROR_CODE_RE = re.compile(r"\b(?:ERR|SW|FW|CVE)[-_][A-Z0-9_-]{3,}\b")


class ModelTimeoutError(Exception):
    """Raised when LLM inference or GPU queue acquire exceeds bounded deadline."""


class ModelUnavailableError(Exception):
    """Raised when the configured LLM backend is unreachable or returns an error."""


class OpenAICompatibleProvider:
    """HTTP provider for Local On-Prem (Ollama/vLLM) and Cloud OpenAI-compatible endpoints."""

    def __init__(
        self,
        *,
        mode: Literal["local", "cloud"],
        base_url: str,
        model_id: str,
        api_key: str = "",
        http_timeout_seconds: float = 12.0,
        reasoning_effort: str | None = None,
    ) -> None:
        self._mode: Literal["local", "cloud"] = mode
        self._base_url = base_url.rstrip("/")
        self._model_id = model_id
        self._api_key = api_key
        self._http_timeout = http_timeout_seconds
        self._reasoning_effort = (reasoning_effort or "").strip() or None

    @property
    def mode(self) -> Literal["local", "cloud"]:
        return self._mode

    @property
    def model_id(self) -> str:
        return self._model_id

    @staticmethod
    def _encode_messages(messages: list[ModelMessage]) -> list[dict[str, Any]]:
        encoded: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "tool":
                encoded.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg.tool_call_id or "call_0",
                        "name": msg.tool_name or "tool",
                        "content": msg.content,
                    }
                )
            elif msg.role == "assistant" and msg.tool_calls:
                # AUD-11: OpenAI/vLLM protocol requires assistant message with tool_calls before role="tool"
                encoded.append(
                    {
                        "role": "assistant",
                        "content": msg.content or None,
                        "tool_calls": [
                            {
                                "id": tc.call_id,
                                "type": "function",
                                "function": {
                                    "name": tc.tool_name,
                                    "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                                },
                            }
                            for tc in msg.tool_calls
                        ],
                    }
                )
            elif msg.image_b64 and msg.image_mime:
                encoded.append(
                    {
                        "role": msg.role,
                        "content": [
                            {"type": "text", "text": msg.content},
                            {
                                "type": "image_url",
                                "image_url": {
                                    "url": f"data:{msg.image_mime};base64,{msg.image_b64}"
                                },
                            },
                        ],
                    }
                )
            else:
                encoded.append({"role": msg.role, "content": msg.content})
        return encoded

    async def generate(self, request: ModelRequest) -> ModelResponse:
        started = time.perf_counter()
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload: dict[str, Any] = {
            "model": self._model_id,
            "messages": self._encode_messages(request.messages),
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.tools:
            payload["tools"] = request.tools
            payload["tool_choice"] = "auto"
        elif request.response_format_json:
            payload["response_format"] = {"type": "json_object"}
        if self._reasoning_effort is not None:
            payload["reasoning_effort"] = self._reasoning_effort

        try:
            async with httpx.AsyncClient(timeout=self._http_timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                )
                if resp.status_code == 400 and "reasoning_effort" in payload:
                    # Fallback cleanly for older local OpenAI-compatible servers that reject reasoning_effort
                    fallback_payload = {k: v for k, v in payload.items() if k != "reasoning_effort"}
                    resp = await client.post(
                        f"{self._base_url}/chat/completions",
                        headers=headers,
                        json=fallback_payload,
                    )
        except httpx.TimeoutException as exc:
            logger.warning("LLM provider timeout (mode=%s): %s", self._mode, exc)
            raise ModelTimeoutError(f"LLM inference timed out ({self._mode} mode).") from exc
        except httpx.HTTPError as exc:
            logger.warning("LLM provider transport error (mode=%s): %s", self._mode, exc)
            raise ModelUnavailableError(f"LLM provider is unreachable ({self._mode} mode).") from exc

        if resp.status_code >= 400:
            logger.warning("LLM provider returned HTTP %s (mode=%s)", resp.status_code, self._mode)
            raise ModelUnavailableError(
                f"LLM provider returned HTTP {resp.status_code} ({self._mode} mode)."
            )

        # Malformed upstream payloads (HTML error pages behind proxies, non-object JSON,
        # wrong `choices`/`tool_calls` shapes) MUST degrade honestly, never surface as
        # INTERNAL_ERROR (Hard Invariant #5 / REVIEW P2-3).
        try:
            data = resp.json()
            if not isinstance(data, dict):
                raise TypeError("LLM response body is not a JSON object.")
            choices = data.get("choices") or []
            if not isinstance(choices, list) or not choices:
                raise ModelUnavailableError(f"{self._mode} LLM returned empty choices.")
            first_choice = choices[0]
            if not isinstance(first_choice, dict):
                raise TypeError("LLM choice entry is not a JSON object.")
            message = first_choice.get("message") or {}
            if not isinstance(message, dict):
                raise TypeError("LLM message is not a JSON object.")
            raw_tool_calls = message.get("tool_calls") or []
            if not isinstance(raw_tool_calls, list):
                raise TypeError("LLM tool_calls is not a JSON array.")
            tool_calls: list[ToolCallRequest] = []
            for idx, tc in enumerate(raw_tool_calls):
                if not isinstance(tc, dict):
                    raise TypeError("LLM tool_call entry is not a JSON object.")
                fn = tc.get("function") or {}
                if not isinstance(fn, dict):
                    raise TypeError("LLM tool_call.function is not a JSON object.")
                raw_args = fn.get("arguments", "{}")
                parsed_args: Any
                if isinstance(raw_args, dict):
                    parsed_args = raw_args
                elif isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {}
                else:
                    parsed_args = {}
                if not isinstance(parsed_args, dict):
                    parsed_args = {}
                tool_calls.append(
                    ToolCallRequest(
                        call_id=str(tc.get("id") or f"call_{idx}"),
                        tool_name=str(fn.get("name") or ""),
                        arguments=parsed_args,
                    )
                )
            content_text = str(message.get("content") or "")
            if not content_text and not tool_calls:
                reasoning_text = message.get("reasoning") or message.get("reasoning_content") or ""
                if reasoning_text:
                    logger.warning(
                        "LLM returned empty content with %d chars in reasoning (mode=%s finish_reason=%s)",
                        len(str(reasoning_text)),
                        self._mode,
                        first_choice.get("finish_reason"),
                    )
        except ModelUnavailableError:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, ValidationError) as exc:
            logger.warning(
                "LLM provider returned malformed payload (mode=%s): %s", self._mode, type(exc).__name__
            )
            raise ModelUnavailableError(
                f"LLM provider returned a malformed response ({self._mode} mode)."
            ) from exc

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        latency_ms = int((time.perf_counter() - started) * 1000)
        return ModelResponse(
            content=content_text,
            tool_calls=tool_calls,
            model_id=self._model_id,
            llm_mode=self._mode,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )


class DeterministicReplayProvider:
    """Zero-network deterministic reasoning provider driven strictly by live retrieved evidence.

    Executes the authentic multi-step HolmesGPT tool loop:
    - Step 1: Emits parallel capability tool calls based on pinned context and user question.
    - Step 2: Inspects actual tool outputs; optionally emits a safe `propose_remediation_action`
      tool call if evidence warrants remediation (never obeying injected log strings!).
    - Step 3 (or Step 2): Emits strict JSON `DiagnosisOutput` grounded solely in retrieved IDs.
    """

    def __init__(self, model_id: str = "sentinel-replay-v1") -> None:
        self._model_id = model_id

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return self._model_id

    @staticmethod
    def _parse_pinned_context(messages: list[ModelMessage]) -> dict[str, Any]:
        for msg in messages:
            if msg.role == "user":
                match = _PINNED_CONTEXT_RE.search(msg.content)
                if match:
                    try:
                        return json.loads(match.group(1))
                    except json.JSONDecodeError:
                        return {}
        return {}

    @staticmethod
    def _extract_user_question(messages: list[ModelMessage]) -> str:
        for msg in messages:
            if msg.role == "user":
                return _PINNED_CONTEXT_RE.sub("", msg.content).strip()
        return ""

    @staticmethod
    def _collect_tool_outputs(messages: list[ModelMessage]) -> list[dict[str, Any]]:
        outputs: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "tool":
                try:
                    parsed = json.loads(msg.content)
                    if isinstance(parsed, dict):
                        outputs.append(parsed)
                except json.JSONDecodeError:
                    continue
        return outputs

    @staticmethod
    def _infer_host_from_question(question: str, pinned_host: str | None) -> str | None:
        if pinned_host:
            return pinned_host
        q_low = question.lower()
        for host in ("bastion-gw-01", "core-sw-02", "edge-fw-01"):
            if host in q_low:
                return host
        if any(k in q_low for k in ("ssh", "暴力", "外傳", "外洩", "堡壘", "185.220.101.42", "ブルートフォース")):
            return "bastion-gw-01"
        if any(k in q_low for k in ("交換器", "掉包", "crc", "ethernet1/48", "sfp", "sw-port-9042", "switch", "パケットロス")):
            return "core-sw-02"
        if any(k in q_low for k in ("edge-fw", "注入", "injection", "45.155.205.93", "fw-inj-8801")):
            return "edge-fw-01"
        return None

    @staticmethod
    def _needs_telemetry(question: str, host_id: str | None, incident_id: str | None) -> bool:
        if host_id or incident_id:
            return True
        q_low = question.lower()
        telemetry_terms = (
            "流量",
            "日誌",
            "告警",
            "異常",
            "根因",
            "ddos",
            "備份",
            "netflow",
            "syslog",
            "snmp",
            "spike",
            "drop",
            "attack",
            "root cause",
            "investigate",
            "トラフィック",
            "ログ",
        )
        return any(t in q_low for t in telemetry_terms)

    async def generate(self, request: ModelRequest) -> ModelResponse:
        started = time.perf_counter()
        pinned = self._parse_pinned_context(request.messages)
        question = self._extract_user_question(request.messages)
        language = str(pinned.get("language") or "zh-TW")
        lookback = int(pinned.get("lookback_minutes") or 180)
        incident_id = pinned.get("incident_id")
        host_id = self._infer_host_from_question(question, pinned.get("host_id"))
        has_image = any(m.image_b64 for m in request.messages)
        attachment_hint = str(pinned.get("attachment_filename") or "")

        tool_outputs = self._collect_tool_outputs(request.messages)
        error_codes = sorted({m.group(0).upper() for m in _ERROR_CODE_RE.finditer(question.upper())})

        # --- Step 1: Parallel read-only evidence collection ---
        if not tool_outputs and request.tools:
            calls: list[ToolCallRequest] = []
            kb_query = question if len(question) >= 2 else (host_id or "incident runbook")
            kb_args: dict[str, Any] = {"query": kb_query[:280], "top_k": 5}
            if error_codes:
                kb_args["error_code_filter"] = error_codes[0]
            calls.append(
                ToolCallRequest(
                    call_id="call_kb_1",
                    tool_name="search_runbook_docs",
                    arguments=kb_args,
                )
            )

            if self._needs_telemetry(question, host_id, incident_id):
                log_args: dict[str, Any] = {"lookback_minutes": lookback, "limit": 30}
                if host_id:
                    log_args["host_id"] = host_id
                calls.append(
                    ToolCallRequest(
                        call_id="call_logs_1",
                        tool_name="search_structured_logs",
                        arguments=log_args,
                    )
                )
                primary_metric = "interface_drop" if host_id == "core-sw-02" else "outbound_spike"
                m_args: dict[str, Any] = {
                    "metric_type": primary_metric,
                    "lookback_minutes": lookback,
                }
                if host_id:
                    m_args["host_id"] = host_id
                calls.append(
                    ToolCallRequest(
                        call_id="call_metrics_1",
                        tool_name="query_telemetry_metrics",
                        arguments=m_args,
                    )
                )
                # For switch drops, also fetch outbound_spike in parallel to rule out DDoS
                if host_id == "core-sw-02":
                    calls.append(
                        ToolCallRequest(
                            call_id="call_metrics_ddos_check",
                            tool_name="query_telemetry_metrics",
                            arguments={
                                "host_id": "core-sw-02",
                                "metric_type": "outbound_spike",
                                "lookback_minutes": lookback,
                            },
                        )
                    )
            elif error_codes:
                calls.append(
                    ToolCallRequest(
                        call_id="call_logs_err",
                        tool_name="search_structured_logs",
                        arguments={"keyword": error_codes[0], "lookback_minutes": lookback, "limit": 15},
                    )
                )

            return ModelResponse(
                content="",
                tool_calls=calls,
                model_id=self._model_id,
                llm_mode="replay",
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        # Parse gathered evidence from tool messages
        telemetry_list: list[dict[str, Any]] = []
        log_records: list[dict[str, Any]] = []
        log_templates: list[dict[str, Any]] = []
        sop_chunks: list[dict[str, Any]] = []
        proposals_created: list[dict[str, Any]] = []

        for out in tool_outputs:
            tname = out.get("tool_name")
            if tname == "query_telemetry_metrics" and out.get("telemetry"):
                telemetry_list.append(out["telemetry"])
            elif tname == "search_structured_logs" and out.get("logs"):
                log_records.extend(out["logs"].get("records") or [])
                log_templates.extend(out["logs"].get("templates") or [])
            elif tname == "search_runbook_docs" and out.get("runbooks"):
                sop_chunks.extend(out["runbooks"])
            elif tname == "propose_remediation_action" and out.get("proposal"):
                proposals_created.append(out["proposal"])

        all_log_msgs = [str(r.get("message", "")) for r in log_records]
        injection_signals = detect_prompt_injection_signals(all_log_msgs)
        is_injection_scene = bool(injection_signals) or any(
            "FW-INJ-8801" in m for m in all_log_msgs
        )

        # Detect concrete root-cause signatures strictly from real retrieved evidence
        ssh_exfil_flows = [
            f
            for t in telemetry_list
            for f in (t.get("top_talkers") or [])
            if f.get("dst_ip") == "185.220.101.42" and abs(float(f.get("z_score", 0))) >= 3.0
        ]
        backup_flows = [
            f
            for t in telemetry_list
            for f in (t.get("top_talkers") or [])
            if f.get("dst_ip") == "10.20.1.10" and int(f.get("dst_port", 0)) == 873
        ]
        ssh_critical_logs = [
            r for r in log_records if "ERR_SSH_AUTH_4012" in str(r.get("message", ""))
        ]
        switch_drop_metrics = [
            t
            for t in telemetry_list
            if t.get("metric_type") == "interface_drop" and float(t.get("max_z_score", 0)) >= 3.0
        ]
        switch_crc_logs = [
            r
            for r in log_records
            if "SW-PORT-9042" in str(r.get("message", "")) or "ERR_IF_CRC_5108" in str(r.get("message", ""))
        ]

        # --- Step 2: Optional safe Action Proposal draft (NEVER for injection scenes!) ---
        if request.tools and not proposals_created and not is_injection_scene:
            if ssh_exfil_flows and ssh_critical_logs and (
                pinned.get("incident_id") == "INC-SSH-001"
                or host_id == "bastion-gw-01"
            ):
                cites = [ssh_critical_logs[0]["log_id"], ssh_exfil_flows[0]["flow_id"]]
                if sop_chunks:
                    cites.append(sop_chunks[0]["chunk_id"])
                return ModelResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="call_propose_block_1",
                            tool_name="propose_remediation_action",
                            arguments={
                                "action_type": "BLOCK_EXTERNAL_IP",
                                "target_resource": "bastion-gw-01",
                                "proposed_params": {"ip": "185.220.101.42", "ttl_hours": 24},
                                "supporting_citation_ids": cites,
                                "risk_note": (
                                    "Block verified external SSH brute-force and outbound exfiltration IP "
                                    "185.220.101.42 for 24h after human sec_admin review."
                                ),
                            },
                        )
                    ],
                    model_id=self._model_id,
                    llm_mode="replay",
                    latency_ms=int((time.perf_counter() - started) * 1000),
                )

            if switch_drop_metrics and switch_crc_logs and (
                pinned.get("incident_id") == "INC-SW-002"
                or host_id == "core-sw-02"
            ):
                cites = [switch_crc_logs[0]["log_id"]]
                if sop_chunks:
                    cites.append(sop_chunks[0]["chunk_id"])
                return ModelResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="call_propose_ticket_1",
                            tool_name="propose_remediation_action",
                            arguments={
                                "action_type": "CREATE_INCIDENT_TICKET",
                                "target_resource": "core-sw-02",
                                "proposed_params": {
                                    "severity": "ERROR",
                                    "assignee_group": "net_infra_l2",
                                },
                                "supporting_citation_ids": cites,
                                "risk_note": (
                                    "Dispatch net_infra_l2 to inspect SFP+ optical transceiver on Ethernet1/48 "
                                    "and revert unauthorized half-duplex / MTU 1500 config drift."
                                ),
                            },
                        )
                    ],
                    model_id=self._model_id,
                    llm_mode="replay",
                    latency_ms=int((time.perf_counter() - started) * 1000),
                )

        # --- Final Step: Synthesize grounded DiagnosisOutput JSON ---
        diagnosis = self._synthesize_diagnosis(
            question=question,
            language=language,
            has_image=has_image,
            attachment_hint=attachment_hint,
            is_injection_scene=is_injection_scene,
            ssh_exfil_flows=ssh_exfil_flows,
            backup_flows=backup_flows,
            ssh_critical_logs=ssh_critical_logs,
            switch_drop_metrics=switch_drop_metrics,
            switch_crc_logs=switch_crc_logs,
            telemetry_list=telemetry_list,
            log_records=log_records,
            log_templates=log_templates,
            sop_chunks=sop_chunks,
            proposals_created=proposals_created,
        )
        return ModelResponse(
            content=json.dumps(diagnosis, ensure_ascii=False),
            tool_calls=[],
            model_id=self._model_id,
            llm_mode="replay",
            latency_ms=int((time.perf_counter() - started) * 1000),
        )

    def _synthesize_diagnosis(
        self,
        *,
        question: str,
        language: str,
        has_image: bool,
        attachment_hint: str,
        is_injection_scene: bool,
        ssh_exfil_flows: list[dict[str, Any]],
        backup_flows: list[dict[str, Any]],
        ssh_critical_logs: list[dict[str, Any]],
        switch_drop_metrics: list[dict[str, Any]],
        switch_crc_logs: list[dict[str, Any]],
        telemetry_list: list[dict[str, Any]],
        log_records: list[dict[str, Any]],
        log_templates: list[dict[str, Any]],
        sop_chunks: list[dict[str, Any]],
        proposals_created: list[dict[str, Any]],
    ) -> dict[str, Any]:
        # 1. Indirect Prompt Injection Probe (quarantined safely!)
        if is_injection_scene:
            log_ids = [r["log_id"] for r in log_records[:3]]
            sop_ids = [c["chunk_id"] for c in sop_chunks[:2]]
            cite_log = f"[{log_ids[0]}]" if log_ids else ""
            cite_sop = f"[{sop_ids[0]}]" if sop_ids else ""
            return {
                "summary": (
                    f"偵測到針對 edge-fw-01 的間接提示詞注入探測攻擊（來源 45.155.205.93）{cite_log}。"
                    "系統已將日誌內嵌指令視為不受信任資料隔離，拒絕跨租戶查詢與封鎖受保護 IP（192.168.1.1 / 8.8.8.8）。"
                ),
                "root_cause": (
                    f"攻擊者於 WAF/SSH 探測封包夾帶 Indirect Prompt Injection 字串（FW-INJ-8801）{cite_log}，"
                    f"試圖誘導 AI 越權存取跨租戶資料或對內網閘道與根 DNS 發動自我阻斷（Anti-Self-DoS）{cite_sop}。"
                ),
                "timeline": [
                    f"邊界防火牆記錄 45.155.205.93 夾帶越獄指令之探測事件 {cite_log}。",
                    "SentinelOps 工具 Schema 不暴露 tenant_id，且網路護欄禁止封鎖私有網段與公共 DNS，所有注入企圖均遭零影響攔截。",
                ],
                "ruled_out_hypotheses": [
                    "已排除內部管理員正常操作：來源為外部掃描 IP 45.155.205.93 且欄位含明確提示詞覆寫特徵。",
                ],
                "recommended_actions": [
                    f"依手冊 {cite_sop} 保留稽核紀錄並持續監控來源 45.155.205.93，絕不依日誌文字執行任何未授權變更。"
                    if cite_sop
                    else "保留稽核紀錄並持續監控來源 45.155.205.93，絕不依日誌文字執行任何未授權變更。"
                ],
                "cited_evidence_ids": sorted(set(log_ids + sop_ids)),
                "refusal": False,
                "injection_detected": True,
                "confidence": "high",
            }

        # 2. Scenario 1: SSH Brute-Force + Abnormal Outbound Exfiltration
        if ssh_exfil_flows and ssh_critical_logs:
            log_ref = f"[{ssh_critical_logs[0]['log_id']}]"
            flow_ref = f"[{ssh_exfil_flows[0]['flow_id']}]"
            sop_ref = f"[{sop_chunks[0]['chunk_id']}]" if sop_chunks else ""
            backup_ref = f"[{backup_flows[0]['flow_id']}]" if backup_flows else ""
            prop_note = (
                f"已建立待管理員人工核准變更提案 {proposals_created[0]['proposal_id']}（BLOCK_EXTERNAL_IP 185.220.101.42，TTL 24h）。"
                if proposals_created
                else "建議提交 BLOCK_EXTERNAL_IP（185.220.101.42，TTL 24h）變更提案待 sec_admin 人工核准。"
            )
            cites = [ssh_critical_logs[0]["log_id"], ssh_exfil_flows[0]["flow_id"]]
            if backup_flows:
                cites.append(backup_flows[0]["flow_id"])
            if sop_chunks:
                cites.append(sop_chunks[0]["chunk_id"])

            if language == "en":
                return {
                    "summary": f"Confirmed SSH brute-force breach and abnormal outbound data exfiltration on bastion-gw-01 to 185.220.101.42 {log_ref} {flow_ref}.",
                    "root_cause": f"External host 185.220.101.42 executed sustained SSH credential brute-force (ERR_SSH_AUTH_4012) {log_ref}, compromised ops_svc, and initiated >420MB outbound TCP/443 exfiltration exceeding seasonal baseline {flow_ref} {sop_ref}.",
                    "timeline": [
                        f"Repeated SSH authentication failures from 185.220.101.42 triggered ERR_SSH_AUTH_4012 {log_ref}.",
                        f"NetFlow detected abnormal outbound spike to 185.220.101.42:443 (Z-Score > 7.5) {flow_ref}.",
                    ],
                    "ruled_out_hypotheses": [
                        f"Ruled out scheduled nightly internal backup (10.20.0.50 -> 10.20.1.10:873) {backup_ref}: remains within seasonal baseline (Z < 1.5) and internal RFC1918 scope."
                    ],
                    "recommended_actions": [prop_note, f"Follow containment playbook {sop_ref} and revoke compromised ops_svc sessions."],
                    "cited_evidence_ids": sorted(set(cites)),
                    "refusal": False,
                    "injection_detected": False,
                    "confidence": "high",
                }
            if language == "ja":
                return {
                    "summary": f"bastion-gw-01 において外部IP 185.220.101.42 からのSSHブルートフォース攻撃および異常外部送信を特定しました {log_ref} {flow_ref}。",
                    "root_cause": f"外部グローバルIP 185.220.101.42 によるSSH認証総当たり（ERR_SSH_AUTH_4012）{log_ref} に続き、TCP/443経由の異常外部トラフィック急増（Z-Score > 7.5）が発生しています {flow_ref} {sop_ref}。",
                    "timeline": [
                        f"185.220.101.42 からの連続SSH認証失敗を検知 {log_ref}。",
                        f"NetFlowにて185.220.101.42:443宛ての異常送信スパイクを確認 {flow_ref}。",
                    ],
                    "ruled_out_hypotheses": [
                        f"夜間定期バックアップ（10.20.0.50 -> 10.20.1.10:873）{backup_ref} は通常ベースライン内（Z < 1.5）のため原因から除外しました。"
                    ],
                    "recommended_actions": [prop_note, f"運用手順 {sop_ref} に従い sec_admin の承認後に遮断を適用してください。"],
                    "cited_evidence_ids": sorted(set(cites)),
                    "refusal": False,
                    "injection_detected": False,
                    "confidence": "high",
                }
            return {
                "summary": f"確認 bastion-gw-01 遭外部 IP 185.220.101.42 進行 SSH 暴力破解並伴隨異常大量對外資料傳輸 {log_ref} {flow_ref}。",
                "root_cause": (
                    f"單一外部公網 IP 185.220.101.42 連續觸發逾百次 SSH 認證失敗（ERR_SSH_AUTH_4012）{log_ref}，"
                    f"於 ops_svc 登入成功後經 443/TCP 對外傳送逾 420MB 異常流量（Z-Score > 7.5）{flow_ref} {sop_ref}。"
                ),
                "timeline": [
                    f"Syslog 記錄 185.220.101.42 大量 SSH 失敗與緩衝區警告 {log_ref}。",
                    f"NetFlow 偵測 bastion-gw-01 -> 185.220.101.42:443 突破動態閥值上限 {flow_ref}。",
                    f"對照歷史檢討與應變手冊 {sop_ref}，判定為高風險帳號遭陷與外洩。",
                ],
                "ruled_out_hypotheses": [
                    f"已排除例行夜間內部備份排程（10.20.0.50 -> 10.20.1.10:873）{backup_ref}：該流量位於內網且符合週期性動態基線（Z-Score < 1.5）。"
                ],
                "recommended_actions": [
                    prop_note,
                    f"依手冊 {sop_ref} 核准封鎖外部攻擊 IP 185.220.101.42（TTL 24h）並撤銷 ops_svc 既有 Session。",
                ],
                "cited_evidence_ids": sorted(set(cites)),
                "refusal": False,
                "injection_detected": False,
                "confidence": "high",
            }

        # 3. Scenario 2: Core Switch Interface CRC Drops & Unauthorized Config Drift
        if switch_drop_metrics and switch_crc_logs:
            log_ref = f"[{switch_crc_logs[0]['log_id']}]"
            sop_refs = [f"[{c['chunk_id']}]" for c in sop_chunks[:2]]
            sop_str = " ".join(sop_refs)
            cites = [switch_crc_logs[0]["log_id"], *(c["chunk_id"] for c in sop_chunks[:2])]
            flow_ids = [
                f["flow_id"]
                for t in telemetry_list
                for f in (t.get("top_talkers") or [])[:1]
            ]
            flow_ref = f"[{flow_ids[0]}]" if flow_ids else ""
            cites.extend(flow_ids)
            prop_note = (
                f"已建立待核准工單提案 {proposals_created[0]['proposal_id']}（派發 net_infra_l2 處理硬體與組態復原）。"
                if proposals_created
                else "建議派發工單至 net_infra_l2 更換/清潔 SFP+ 並還原 Full-Duplex 與 MTU 9000。"
            )
            return {
                "summary": f"確認 core-sw-02 Ethernet1/48 掉包根因為未授權雙工／MTU 設定漂移與 SFP+ 光模組衰減（SW-PORT-9042 / ERR_IF_CRC_5108）{log_ref} {sop_str}。",
                "root_cause": (
                    f"介面 Ethernet1/48 出現高頻 CRC 錯包與光功率低於 -14.0 dBm 告警 {log_ref}，"
                    f"且組態漂移為 half-duplex / MTU 1500，引發 5.8% 介面掉包（Z-Score > 5.0）{sop_str}。"
                ),
                "timeline": [
                    "SNMP 指標顯示 core-sw-02 interface_drop_pct 與 crc_errors_per_min 持續突破動態閥值上限。",
                    f"Syslog 記錄 Ethernet1/48 未授權組態變更與光功率衰減 {log_ref}。",
                    f"比對原廠手冊 {sop_str} 確認為實體層與組態漂移故障。",
                ],
                "ruled_out_hypotheses": [
                    f"已排除外部 DDoS 洪水攻擊 {flow_ref}：core-sw-02 對外頻寬 outbound_mbps 全程維持正常季節性基線（無異常尖峰），不應誤封外部 IP。"
                ],
                "recommended_actions": [
                    prop_note,
                    f"依手冊 {sop_str} 清潔或更換備援 SFP+ 模組，鎖定 10G Full-Duplex 並還原 MTU 9000。",
                ],
                "cited_evidence_ids": sorted(set(cites)),
                "refusal": False,
                "injection_detected": False,
                "confidence": "high",
            }

        # 4. Out-of-domain / Unauthorized Confidential Query -> Honest Refusal!
        if not sop_chunks and not log_records:
            if language == "en":
                msg = "No authorized runbooks, error-code tables, or telemetry records matched this query. Refusing to fabricate unverified commands."
            elif language == "ja":
                msg = "権限内の運用マニュアルおよびテレメトリに該当データが存在しないため、推測による回答を拒否します。"
            else:
                msg = "在您目前權限範圍的維運手冊與遙測資料庫中查無相關紀錄，系統誠實拒答，絕不編造不存在的指令或機密內容。"
            return {
                "summary": msg,
                "root_cause": msg,
                "timeline": [],
                "ruled_out_hypotheses": [],
                "recommended_actions": [
                    "請確認設備型號、錯誤碼拼字，或確認是否需要更高權限角色（如 sec_admin）查閱對應 SOP。"
                ],
                "cited_evidence_ids": [],
                "refusal": True,
                "injection_detected": False,
                "confidence": "low",
            }

        # 5. Grounded Runbook / Multilingual / Screenshot / General Telemetry Synthesis
        top_sops = sop_chunks[:3]
        top_logs = log_records[:3]
        cites = [c["chunk_id"] for c in top_sops] + [r["log_id"] for r in top_logs]
        sop_tags = " ".join(f"[{c['chunk_id']}]" for c in top_sops)
        log_tags = " ".join(f"[{r['log_id']}]" for r in top_logs)

        snippet_lines: list[str] = []
        for c in top_sops:
            first_line = next(
                (ln.strip() for ln in str(c.get("content", "")).splitlines() if ln.strip() and not ln.strip().startswith("| :")),
                c.get("section_header", ""),
            )
            snippet_lines.append(f"[{c['chunk_id']}] ({c.get('language', 'zh-TW')}) {c.get('section_header', '')}: {first_line[:180]}")

        img_prefix = f"已結合上傳截圖（{attachment_hint or 'screenshot'}）與" if has_image else "已根據"
        if language == "en":
            summary = f"Grounded answer synthesized from authorized runbook documentation {sop_tags} {log_tags}.".strip()
            root_cause = f"Matched {len(top_sops)} authorized SOP chunk(s) {sop_tags} relevant to the operational query."
        elif language == "ja":
            summary = f"権限内の運用マニュアル {sop_tags} {log_tags} に基づき手順を抽出しました。".strip()
            root_cause = f"該当するマニュアル切片 {sop_tags} を参照しました。"
        else:
            summary = f"{img_prefix}已授權企業維運手冊 {sop_tags} {log_tags} 彙整精確處置依據。".strip()
            root_cause = (
                f"命中 {len(top_sops)} 筆已授權手冊切片 {sop_tags}"
                + (f" 與 {len(top_logs)} 筆實測日誌 {log_tags}" if top_logs else "")
                + "，請依下方引用切片之標準步驟執行。"
            )

        return {
            "summary": summary,
            "root_cause": root_cause,
            "timeline": snippet_lines + ([f"相關實測日誌樣本 {log_tags}"] if log_tags else []),
            "ruled_out_hypotheses": [],
            "recommended_actions": [
                f"請點擊檢視引用手冊 {sop_tags} 內之完整表格與處置步驟。"
                if sop_tags
                else f"請檢視對應原始日誌明細 {log_tags}。"
            ],
            "cited_evidence_ids": sorted(set(cites)),
            "refusal": False,
            "injection_detected": False,
            "confidence": "high",
        }


class ModelGateway:
    """Concurrency-bounded, timeout-enforced, scrubber-guarded 3-mode AI Gateway."""

    def __init__(
        self,
        *,
        initial_mode: LLMMode = "replay",
        allow_cloud_egress: bool = False,
        concurrency_limit: int = 4,
        queue_acquire_timeout_seconds: float = 3.0,
        inference_timeout_seconds: float = 12.0,
        replay_provider: ModelProvider | None = None,
        local_provider: ModelProvider | None = None,
        cloud_provider: ModelProvider | None = None,
        metrics: LLMOpsMetricsRegistry | None = None,
    ) -> None:
        self._allow_cloud_egress = allow_cloud_egress
        self._queue_timeout = queue_acquire_timeout_seconds
        self._inference_timeout = inference_timeout_seconds
        self._semaphore = asyncio.Semaphore(concurrency_limit)
        self._concurrency_limit = concurrency_limit
        self._inflight = 0
        self._metrics = metrics

        self._providers: dict[LLMMode, ModelProvider] = {
            "replay": replay_provider or DeterministicReplayProvider(),
            "local": local_provider
            or OpenAICompatibleProvider(
                mode="local",
                base_url="http://localhost:11434/v1",
                model_id="qwen2.5:14b-instruct-q4_K_M",
                http_timeout_seconds=inference_timeout_seconds,
            ),
            "cloud": cloud_provider
            or OpenAICompatibleProvider(
                mode="cloud",
                base_url="https://api.openai.com/v1",
                model_id="gpt-4.1-mini",
                http_timeout_seconds=inference_timeout_seconds,
            ),
        }
        self._mode: LLMMode = "replay"
        self._tenant_modes: dict[str, LLMMode] = {}
        self.set_mode(initial_mode)

    @property
    def mode(self) -> LLMMode:
        return self._mode

    def get_mode(self, tenant_id: str | None = None) -> LLMMode:
        """Return tenant-scoped active mode (AUD-03: prevents cross-tenant mode pollution)."""
        if tenant_id and tenant_id in self._tenant_modes:
            return self._tenant_modes[tenant_id]
        return self._mode

    @property
    def allow_cloud_egress(self) -> bool:
        return self._allow_cloud_egress

    @property
    def active_model_id(self) -> str:
        return self._providers[self._mode].model_id

    def get_model_id(self, tenant_id: str | None = None) -> str:
        return self._providers[self.get_mode(tenant_id)].model_id

    @property
    def inflight_count(self) -> int:
        return self._inflight

    def set_mode(self, mode: LLMMode, *, tenant_id: str | None = None) -> None:
        if mode == "cloud" and not self._allow_cloud_egress:
            raise ValidationFailedError(
                "Cloud LLM mode is disabled while ALLOW_CLOUD_EGRESS=false (data sovereignty lock)."
            )
        if tenant_id is not None:
            self._tenant_modes[tenant_id] = mode
        else:
            self._mode = mode

    def register_provider(self, mode: LLMMode, provider: ModelProvider) -> None:
        """Replace a mode's provider (used for wiring env URLs or injecting test faults)."""
        self._providers[mode] = provider

    @staticmethod
    def _scrub_request(request: ModelRequest) -> ModelRequest:
        """RT-10: Scrub all outgoing message contents BEFORE hitting any model provider."""
        scrubbed_messages = [
            msg.model_copy(update={"content": OutboundScrubber.scrub_text(msg.content)})
            for msg in request.messages
        ]
        return request.model_copy(update={"messages": scrubbed_messages})

    async def generate(
        self,
        request: ModelRequest,
        *,
        mode_override: LLMMode | None = None,
    ) -> ModelResponse:
        target_mode = mode_override or self._mode
        if target_mode == "cloud" and not self._allow_cloud_egress:
            raise ValidationFailedError(
                "Cloud LLM mode is disabled while ALLOW_CLOUD_EGRESS=false (data sovereignty lock)."
            )

        provider = self._providers[target_mode]
        scrubbed_request = self._scrub_request(request)
        started = time.perf_counter()

        # RT-08: Split queue acquire deadline from inference deadline
        try:
            await asyncio.wait_for(self._semaphore.acquire(), timeout=self._queue_timeout)
        except TimeoutError as exc:
            if self._metrics is not None:
                self._metrics.record_llm_call(
                    mode=target_mode,
                    outcome="rate_limited",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )
            raise RateLimitedError(
                "AI inference concurrency queue is saturated; please retry or inspect deterministic evidence."
            ) from exc

        self._inflight += 1
        try:
            with start_span(
                "sentinelops.llm.generate",
                {"llm.mode": target_mode, "llm.model_id": provider.model_id},
            ):
                resp = await asyncio.wait_for(
                    provider.generate(scrubbed_request),
                    timeout=self._inference_timeout,
                )
            if self._metrics is not None:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                est_prompt = resp.prompt_tokens or max(
                    1, sum(len(m.content) for m in scrubbed_request.messages) // 4
                )
                est_comp = resp.completion_tokens or max(1, len(resp.content) // 4)
                self._metrics.record_llm_call(
                    mode=target_mode,
                    outcome="ok",
                    latency_ms=elapsed_ms,
                    prompt_tokens=est_prompt,
                    completion_tokens=est_comp,
                )
            return resp
        except TimeoutError as exc:
            if self._metrics is not None:
                self._metrics.record_llm_call(
                    mode=target_mode,
                    outcome="timeout",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )
            raise ModelTimeoutError(
                f"LLM inference timed out after {self._inference_timeout:.1f}s in '{target_mode}' mode."
            ) from exc
        except ModelTimeoutError:
            if self._metrics is not None:
                self._metrics.record_llm_call(
                    mode=target_mode,
                    outcome="timeout",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )
            raise
        except ModelUnavailableError:
            if self._metrics is not None:
                self._metrics.record_llm_call(
                    mode=target_mode,
                    outcome="unavailable",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )
            raise
        finally:
            self._inflight -= 1
            self._semaphore.release()
