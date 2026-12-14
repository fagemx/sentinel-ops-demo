"""Tests for DuckDB OLAP telemetry, Docling cross-page tables, Hybrid RRF, and RT-09 guards."""
from __future__ import annotations

import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.errors import ValidationFailedError
from sentinel_ops.domain.models import AuthContext, MetricType, Role, Severity


def _alpha_l1() -> AuthContext:
    return AuthContext(
        user_id="l1-ops-01",
        tenant_id=TENANT_ALPHA,
        roles=frozenset({Role.L1_OPS}),
        session_epoch=1,
    )


@pytest.mark.asyncio
async def test_seed_scenarios_dynamic_thresholds_and_drain_templates() -> None:
    """Seed populates 300+ logs across 3 scenarios with dynamic Z-Score breaches and Drain aggregation."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        summary = await seed_environment(telemetry, state, state)
        assert summary.logs_ingested >= 310
        assert summary.incidents_seeded == 4
        assert summary.runbook_chunks_seeded >= 8

        l1 = _alpha_l1()
        # Scenario 1: bastion-gw-01 outbound exfiltration Z > 6.5
        s1_metrics = await telemetry.query_telemetry_metrics(
            l1, host_id="bastion-gw-01", metric_type=MetricType.OUTBOUND_SPIKE, lookback_minutes=180
        )
        assert s1_metrics.anomaly_count > 0
        assert s1_metrics.max_z_score >= 6.5
        assert any(f.dst_ip == "185.220.101.42" for f in s1_metrics.top_talkers)
        assert any(f.dst_ip == "10.20.1.10" and abs(f.z_score) < 2.0 for f in s1_metrics.top_talkers)

        # Scenario 1 Drain3 log template aggregation collapses 110 SSH brute-force events cleanly
        s1_logs = await telemetry.search_structured_logs(
            l1, host_id="bastion-gw-01", severity_min=Severity.WARN, lookback_minutes=180, limit=50
        )
        assert s1_logs.total_matched >= 110
        assert len(s1_logs.templates) <= 6
        assert s1_logs.templates[0].count >= 100
        assert "<USER>" in s1_logs.templates[0].pattern and "<IP>" in s1_logs.templates[0].pattern

        # Scenario 2: core-sw-02 high interface drops, normal outbound (not DDoS)
        s2_drop = await telemetry.query_telemetry_metrics(
            l1, host_id="core-sw-02", metric_type=MetricType.INTERFACE_DROP, lookback_minutes=180
        )
        s2_out = await telemetry.query_telemetry_metrics(
            l1, host_id="core-sw-02", metric_type=MetricType.OUTBOUND_SPIKE, lookback_minutes=180
        )
        assert s2_drop.max_z_score >= 5.0
        assert all(not p.is_anomaly for p in s2_out.points)
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_keyword_metacharacters_and_invalid_ip_never_500() -> None:
    """RT-09: Regex/LIKE metacharacters match literally; malformed IPs and over-bounds raise 422."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        l1 = _alpha_l1()

        # Metacharacters must NOT act as SQL LIKE wildcards or regex syntax errors
        for tricky_kw in ("%", "%%%", "%_%", "___", ".*", "[ERR_SSH_AUTH_4012]", "' OR 1=1 --", "(unclosed["):
            res = await telemetry.search_structured_logs(l1, keyword=tricky_kw, lookback_minutes=180)
            if tricky_kw == "[ERR_SSH_AUTH_4012]":
                assert res.total_matched >= 100
            else:
                assert res.total_matched == 0

        # Single literal "_" matches only messages that actually contain an underscore (not all logs)
        all_logs = await telemetry.search_structured_logs(l1, lookback_minutes=180)
        underscore_logs = await telemetry.search_structured_logs(l1, keyword="_", lookback_minutes=180)
        assert 0 < underscore_logs.total_matched < all_logs.total_matched

        # Invalid IP must fail cleanly with ValidationFailedError (422)
        with pytest.raises(ValidationFailedError):
            await telemetry.search_structured_logs(l1, src_ip="999.999.1.1", lookback_minutes=180)
        with pytest.raises(ValidationFailedError):
            await telemetry.search_structured_logs(l1, src_ip="not-an-ip", lookback_minutes=180)

        # Bounded resource caps (4320 mins = 72h, limit <= 200)
        with pytest.raises(ValidationFailedError):
            await telemetry.query_telemetry_metrics(
                l1, host_id="bastion-gw-01", metric_type=MetricType.CPU_MEM, lookback_minutes=5000
            )
        with pytest.raises(ValidationFailedError):
            await telemetry.search_structured_logs(l1, lookback_minutes=180, limit=250)
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_docling_cross_page_table_header_and_multilingual_hybrid_rrf() -> None:
    """Verify cross-page table header preservation, exact code BM25+RRF, cross-lingual retrieval, and honest miss."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        l1 = _alpha_l1()

        # 1. Exact error code on page 2 of cross-page table keeps its column header intact!
        crc_hits = await state.search_runbooks(
            l1, query="ERR_IF_CRC_5108 處理方式", error_code_filter="ERR_IF_CRC_5108", top_k=3
        )
        assert len(crc_hits) >= 1
        top_tbl = next(c for c in crc_hits if c.chunk_id.startswith("SOP-TBL-"))
        assert top_tbl.table_header is not None
        assert "| 錯誤碼 | 模組 | 嚴重度 |" in top_tbl.table_header
        assert "ERR_IF_CRC_5108" in top_tbl.content

        # 2. Exact code ERR_SYSLOG_BUF_4091 hits Rank 1 in hybrid_rrf
        buf_hits = await state.search_runbooks(l1, query="ERR_SYSLOG_BUF_4091", top_k=3, mode="hybrid_rrf")
        assert len(buf_hits) >= 1
        assert "ERR_SYSLOG_BUF_4091" in buf_hits[0].content

        # 3. Cross-page firewall port table (page 2 contains UDP 4739 IPFIX with header intact!)
        port_hits = await state.search_runbooks(l1, query="IPFIX 4739 防火牆埠號", top_k=4, mode="hybrid_rrf")
        port_tbl = next((c for c in port_hits if "4739" in c.content and c.table_header), None)
        assert port_tbl is not None
        assert "| 通訊埠 | 協定 | 服務名稱 |" in port_tbl.table_header

        # 4. Multilingual cross-lingual retrieval: Traditional Chinese query hits EN & JA vendor manuals!
        cross_hits = await state.search_runbooks(
            l1,
            query="交換器介面掉包光模組光功率異常與雙工設定漂移怎麼排除",
            top_k=6,
            mode="hybrid_rrf",
        )
        langs = {c.language for c in cross_hits}
        assert "en" in langs
        assert "ja" in langs

        # 5. Honest zero-hit on fictional out-of-domain hardware model
        miss_hits = await state.search_runbooks(
            l1,
            query="QuantumHyperDrive Z9999 photon warp calibration",
            top_k=5,
            mode="hybrid_rrf",
        )
        assert miss_hits == []
    finally:
        telemetry.close()
        state.close()
