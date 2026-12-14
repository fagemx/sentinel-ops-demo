"""Tests for LLMOps Prometheus /metrics, /api/v1/observability/summary, and Two-Stage Reranker."""
from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel_ops.adapters.reranker import HttpCrossEncoderReranker, LexicalCrossEncoderReranker
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.models import RunbookChunk


def _make_chunk(
    chunk_id: str,
    *,
    title: str,
    section: str,
    content: str,
    error_codes: list[str] | None = None,
    table_header: str | None = None,
) -> RunbookChunk:
    return RunbookChunk(
        chunk_id=chunk_id,
        doc_id=f"DOC-{chunk_id}",
        tenant_id="tenant_alpha",
        doc_title=title,
        section_header=section,
        table_header=table_header,
        language="zh-TW",
        error_codes=error_codes or [],
        allowed_roles=["l1_ops", "sec_admin"],
        content=content,
    )


def test_lexical_cross_encoder_reranker_promotes_exact_error_code_and_table_header() -> None:
    reranker = LexicalCrossEncoderReranker()
    distractor = _make_chunk(
        "SOP-DIST-01",
        title="General Network Operations",
        section="Overview",
        content="Routine maintenance guidelines for campus routers and weekly backup windows.",
    )
    target = _make_chunk(
        "SOP-TBL-02",
        title="Switch Hardware Matrix",
        section="Error Codes Page 2",
        table_header="| Error Code | Symptom | Action |",
        error_codes=["ERR_IF_CRC_5108"],
        content="| ERR_IF_CRC_5108 | Optical Rx drop & CRC errors | Check SFP transceiver and duplex |",
    )

    ranked = reranker.rerank("ERR_IF_CRC_5108 SFP transceiver CRC", [distractor, target], top_k=1)
    assert [c.chunk_id for c in ranked] == ["SOP-TBL-02"]


def test_http_reranker_fails_open_when_endpoint_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*args: object, **kwargs: object) -> object:
        raise httpx.ConnectError("reranker offline")

    monkeypatch.setattr(httpx.Client, "post", _boom)
    reranker = HttpCrossEncoderReranker(base_url="http://127.0.0.1:19999", timeout_seconds=0.5)
    c1 = _make_chunk("SOP-1", title="Doc 1", section="S1", content="First Stage-1 RRF chunk")
    c2 = _make_chunk("SOP-2", title="Doc 2", section="S2", content="Second Stage-1 RRF chunk")

    # Fail-open must preserve Stage-1 Hybrid RRF order without raising
    ranked = reranker.rerank("firewall block", [c1, c2], top_k=2)
    assert [c.chunk_id for c in ranked] == ["SOP-1", "SOP-2"]


def test_prometheus_metrics_and_observability_summary_with_reranker() -> None:
    settings = Settings(
        app_env="test",
        storage_profile="embedded",
        llm_mode="replay",
        reranker_provider="local_cross_scorer",
    )
    app = create_app(settings=settings, seed_on_startup=True)

    with TestClient(app) as client:
        # 1. Authenticate as sec_admin
        login = client.post("/api/v1/auth/persona", json={"persona": "sec_admin", "tenant_id": "tenant_alpha"})
        assert login.status_code == 200
        token = login.json()["access_token"]
        csrf = login.json()["csrf_token"]
        headers = {
            "Authorization": f"Bearer {token}",
            "X-CSRF-Token": csrf,
            "Origin": "http://localhost:5173",
        }

        # 2. Run an SSE investigation to trigger LLM, Tools, Reranker, Runtime Gate & Proposal creation
        sse = client.post(
            "/api/v1/copilot/investigate",
            headers=headers,
            json={
                "question": "bastion-gw-01 遭外部 185.220.101.42 攻擊後應如何依 SOP 建立封鎖提案？",
                "incident_id": "INC-SSH-001",
                "host_id": "bastion-gw-01",
                "language": "zh-TW",
            },
        )
        assert sse.status_code == 200
        assert "event: final_diagnosis" in sse.text

        # 3. Verify Prometheus /metrics exposition format and zero tenant PII leakage
        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "text/plain" in prom.headers["content-type"]
        body = prom.text
        assert "sentinelops_llm_requests_total" in body
        assert "sentinelops_llm_latency_ms_bucket" in body
        assert "sentinelops_tool_calls_total" in body
        assert "sentinelops_runtime_gate_outcomes_total" in body
        assert 'sentinelops_reranker_calls_total{provider="local_cross_scorer"}' in body
        assert "tenant_alpha" not in body
        assert "CANARY_SEC_TOKEN" not in body

        # 4. Verify authenticated JSON /api/v1/observability/summary
        summary_resp = client.get("/api/v1/observability/summary", headers=headers)
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert summary["reranker_provider"] == "local_cross_scorer"
        assert summary["llm"]["latency"]["count"] >= 1
        assert summary["runtime_gate"]["total_investigations"] >= 1
        assert summary["runtime_gate"]["degradation_rate"] == 0.0
        assert summary["reranker"]["calls"]["local_cross_scorer"] >= 1
