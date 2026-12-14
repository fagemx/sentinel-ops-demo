"""S10 acceptance: cross-page provenance, 20+4 retrieval, tenant x role ACL matrix, resend / switch / failover.

Synthetic corpus is regenerated into a temp folder (zero network). OCR is exercised with
injected engines: a perfect replay of the text layer, targeted corruptions of it, and the
recorded CPU RapidOCR output committed under artifacts/S10 (replay, not a live OCR run).
"""
from __future__ import annotations

import inspect
import json
import logging
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from scripts.s10_make_corpus import DOCS, build_corpus, render_pdf, render_scan
from scripts.s10_rag import (
    acl_matrix,
    acl_rollback_drill,
    eval_retrieval,
    failover_drill,
    key_fields_report,
    make_index,
    principal,
)
from sentinel_ops.adapters.pdf_pages import DocBuild, build_document, extract_pages
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.versioned_index import (
    AclViolationError,
    Manifest,
    VersionedDocIndex,
    evidence_check,
)
from sentinel_ops.domain.models import Role, RunbookChunk

ROOT = Path(__file__).resolve().parents[2]
QUERIES = json.loads((ROOT / "artifacts" / "S10" / "labels" / "queries.json").read_text(encoding="utf-8"))["queries"]
RECORDED_OCR = ROOT / "artifacts" / "S10" / "runs" / "embedded" / "review" / "A-PRICE" / "v2" / "page_map.json"
GENERAL = [Role.L1_OPS, Role.SEC_ADMIN]


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("s10corpus")
    build_corpus(out)
    return out


def _fields(corpus: Path) -> list[dict[str, Any]]:
    return json.loads((corpus / "key_fields.json").read_text(encoding="utf-8"))


def _build(pdf: Path, ocr: Any = None) -> DocBuild:
    return build_document(pdf, doc_id="A-PRICE", version="v2", title="企業網路與資安服務價格表", language="zh-TW",
                          tenant_id="tenant_alpha", allowed_roles=GENERAL, ocr=ocr)


def _ocr_from_text_layer(text_pdf: Path, perturb: Any = None, dpi: int = 200) -> Any:
    """Fake OCR that returns the text layer's own spans as pixel boxes (optionally corrupted)."""
    s = dpi / 72.0
    queue = []
    for page in extract_pages(text_pdf, ocr=None):
        boxes = []
        for it in page.items:
            text, conf = perturb(it.text, 0.99) if perturb else (it.text, 0.99)
            if text is not None:
                quad = [[it.x0 * s, it.y0 * s], [it.x1 * s, it.y0 * s], [it.x1 * s, it.y1 * s], [it.x0 * s, it.y1 * s]]
                boxes.append((quad, text, conf))
        queue.append(boxes)
    return lambda png: queue.pop(0)


async def _rows(index: VersionedDocIndex) -> int:
    store = await index._store(index.registry()["active"])
    return sum(s["chunks"] for s in await store.knowledge_stats())


# ------------------------------------------------------------ 1. 12 cross-page key fields
def test_generator_is_deterministic() -> None:
    first, pages = render_pdf(DOCS["alpha_price_v2"], "A-PRICE v2")
    again, _ = render_pdf(DOCS["alpha_price_v2"], "A-PRICE v2")
    assert first == again and render_scan(first) == render_scan(again)
    assert max(pages.values()) == 3  # both tables really cross a page boundary


def test_twelve_cross_page_fields_keep_header_and_page(corpus: Path) -> None:
    fields = _fields(corpus)
    text = _build(corpus / "pdf" / "alpha_price_v2.pdf")
    report = key_fields_report(text, fields)
    assert len(report) == 12
    assert [r["status"] for r in report] == ["valid"] * 12
    for r in report:  # the value sits on a continuation page; its column header came from an earlier page
        assert r["table_header_page"] < r["pages"][0] == r["page"]
        assert r["column"] in r["header"] and r["chunk_key"] and r["doc_sha256"] == text.sha256

    perfect = _build(corpus / "pdf" / "alpha_price_v2_scan.pdf", ocr=_ocr_from_text_layer(corpus / "pdf" / "alpha_price_v2.pdf"))
    assert perfect.source_kinds == ["ocr"]
    assert [c.content for c in perfect.chunks] == [c.content for c in text.chunks]  # OCR layout path parity
    assert [r["status"] for r in key_fields_report(perfect, fields)] == ["valid"] * 12


@pytest.mark.parametrize(
    ("perturb", "kind"),
    [
        (lambda t, c: (t, 0.62) if t == "9,800" else (t, c), "low_confidence_number"),
        (lambda t, c: ("9,8OO", 0.99) if t == "9,800" else (t, c), "numeric_format_outlier"),
        (lambda t, c: (None, c) if t == "4,100" else (t, c), "table_shape_mismatch"),
    ],
    ids=["uncertain_digit", "confident_misread", "dropped_cell"],
)
def test_wrong_or_uncertain_values_are_blocked(corpus: Path, perturb: Any, kind: str) -> None:
    build = _build(corpus / "pdf" / "alpha_price_v2_scan.pdf", ocr=_ocr_from_text_layer(corpus / "pdf" / "alpha_price_v2.pdf", perturb))
    assert kind in {item["kind"] for item in build.review}
    assert build.chunks == [] and build.provenance == {}
    assert {r["status"] for r in key_fields_report(build, _fields(corpus))} == {"blocked_review"}


def test_empty_scan_without_ocr_and_recorded_cpu_ocr_are_blocked(corpus: Path) -> None:
    no_ocr = _build(corpus / "pdf" / "alpha_price_v2_scan.pdf")
    assert {item["kind"] for item in no_ocr.review} == {"empty_page"} and not no_ocr.chunks

    recorded = [pm["ocr_raw"] for pm in json.loads(RECORDED_OCR.read_text(encoding="utf-8"))]
    replay = _build(corpus / "pdf" / "alpha_price_v2_scan.pdf", ocr=lambda png: [tuple(b) for b in recorded.pop(0)])
    kinds = Counter(item["kind"] for item in replay.review)
    assert kinds["low_confidence_number"] > 0 and not replay.chunks
    assert {r["status"] for r in key_fields_report(replay, _fields(corpus))} == {"blocked_review"}


def _layout_pdf(path: Path, rows: list[list[str]]) -> Path:
    """A table layout the corpus generator never produces (verifier's probe): borderless, a newline wraps a cell."""
    import fitz

    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_font(fontname="cjk", fontbuffer=fitz.Font("cjk").buffer)
    page.insert_text((50, 70), "測試價格表", fontname="cjk", fontsize=20)
    y = 120
    for row in rows:
        for col, cell in enumerate(row):
            for i, part in enumerate(cell.split("\n")):
                page.insert_text((54 + 120 * col, y + 16 + 11 * i), part, fontname="cjk", fontsize=10)
        y += 30
    path.write_bytes(doc.tobytes())
    return path


_HDR = ["方案代碼", "頻寬", "月費(NT$)", "備註"]
_ROWS = [["AA-1", "50 Mbps", "2,400", "標準"], ["AA-2", "100 Mbps", "3,200", "企業"], ["AA-3", "200 Mbps", "5,600", "標準"]]


@pytest.mark.parametrize("wrapped_row", [0, 1, 2], ids=["first_row", "middle_row", "last_row"])
def test_wrapped_table_cell_goes_to_review_instead_of_silently_breaking(tmp_path: Path, wrapped_row: int) -> None:
    rows = [list(r) for r in _ROWS]
    rows[wrapped_row][3] = "含備援\n路由"
    build = _build(_layout_pdf(tmp_path / "wrapped.pdf", [_HDR, *rows]))
    assert build.review, build.md_pages[0]  # the table cannot be trusted: no chunks, previous version keeps serving
    assert build.chunks == []


def test_plain_two_row_table_is_still_accepted(tmp_path: Path) -> None:
    build = _build(_layout_pdf(tmp_path / "plain.pdf", [_HDR, _ROWS[0]]))
    assert build.review == [] and len(build.chunks) == 1 and build.chunks[0].table_header


# ------------------------------------------------------------ 2. 20 answerable + 4 unanswerable
async def test_retrieval_twenty_answerable_four_unanswerable(corpus: Path, tmp_path: Path) -> None:
    index = make_index(tmp_path / "idx")
    try:
        await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        result = await eval_retrieval(index, QUERIES)
    finally:
        await index.aclose()
    hybrid = result["modes"]["hybrid_rrf"]
    assert (hybrid["answerable_total"], hybrid["unanswerable_total"]) == (20, 4)
    assert hybrid["hits_at_2"] >= 18
    for mode in result["modes"].values():
        assert mode["unanswerable_abstained"] == 4
        assert mode["fabricated_citations_on_unanswerable"] == 0
    assert set(result["modes"]) == {"vector_only", "bm25_only", "hybrid_rrf", "hybrid_rrf_plus_reranker"}


def test_no_answer_gate_requires_chinese_term_coverage() -> None:
    """Verifier mutant M5b: with no code or number in the question, only the Chinese coverage rule can refuse."""
    hit = RunbookChunk(chunk_id="SOP-BSECIR-V1-03", tenant_id="tenant_beta", doc_id="B-SEC-IR@v1", doc_title="Beta 資安應變手冊",
                       section_header="鑑識保存", allowed_roles=frozenset({Role.SEC_ADMIN}),
                       content="鑑識資料保存 365 天，到期前一週通知法務確認是否延長。")
    no_answer, reason = evidence_check("員工停車位每月租金是多少？", [hit])
    assert no_answer and reason.startswith("low_term_coverage:")
    assert evidence_check("鑑識資料保存多久？", [hit]) == (False, "grounded")


async def test_search_log_records_ids_not_query_or_content(corpus: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Verifier mutant M11: the query log may carry chunk ids, never the question or authorized chunk text."""
    index = make_index(tmp_path / "idx")
    question = "鑑識資料要保存多久？"
    try:
        await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        caplog.clear()
        caplog.set_level(logging.DEBUG)
        answer = await index.search(principal("tenant_alpha:sec_admin"), question)
    finally:
        await index.aclose()
    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert answer["ranked"] and all(h["chunk_id"] in logged for h in answer["ranked"])
    assert question not in logged
    for h in answer["ranked"]:
        assert not [ln for ln in h["content"].splitlines() if len(ln.strip()) >= 4 and ln.strip() in logged]


# ------------------------------------------------------------ 3. two tenants x two roles x three restricted docs
async def test_acl_matrix_candidates_answers_and_logs(corpus: Path, tmp_path: Path) -> None:
    index = make_index(tmp_path / "idx")
    try:
        await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        result = await acl_matrix(index, json.loads((corpus / "acl.json").read_text(encoding="utf-8")))
    finally:
        await index.aclose()
    assert (result["passed"], result["total"]) == (12, 12)
    assert result["candidate_instrumented"] and all(c["candidate_rows_seen"] > 0 for c in result["cells"])
    assert sorted((c["principal"], c["doc_id"]) for c in result["cells"] if c["visible"]) == [
        ("tenant_alpha:sec_admin", "A-SEC-IR"),
        ("tenant_alpha:sec_admin", "A-SEC-VENDOR"),
        ("tenant_beta:sec_admin", "B-SEC-IR"),
    ]


async def test_identity_and_acl_only_from_server(corpus: Path, tmp_path: Path) -> None:
    assert not {"tenant_id", "tenant", "roles", "role"} & set(inspect.signature(VersionedDocIndex.search).parameters)
    with pytest.raises(ValidationError):  # a manifest cannot carry tenant / roles
        Manifest.model_validate({"documents": [{"doc_id": "A-PRICE", "version": "v2", "title": "t",
                                                "path": "pdf/alpha_price_v2.pdf", "tenant_id": "tenant_beta"}]})
    acl = json.loads((corpus / "acl.json").read_text(encoding="utf-8"))
    del acl["B-SEC-IR"]
    (tmp_path / "acl.json").write_text(json.dumps(acl), encoding="utf-8")
    (tmp_path / "syslog_sample.jsonl").write_text('{"host":"core-sw-02","msg":"CRC"}\n', encoding="utf-8")
    (tmp_path / "manifest.telemetry.json").write_text(json.dumps({"documents": [
        {"doc_id": "A-NETOPS", "version": "v9", "title": "logs", "path": "syslog_sample.jsonl"}]}), encoding="utf-8")
    index = make_index(tmp_path / "idx")
    try:
        with pytest.raises(ValueError, match="no server-side ACL"):
            await index.import_manifest(corpus / "manifest.v2.json", tmp_path / "acl.json")
        with pytest.raises(ValueError, match="only static PDF manuals"):  # dynamic telemetry never enters the index
            await index.import_manifest(tmp_path / "manifest.telemetry.json", corpus / "acl.json")
        assert index.registry()["active"] is None
    finally:
        await index.aclose()


async def test_acl_violation_stops_and_restores_previous_index(corpus: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = make_index(tmp_path / "idx")
    try:
        g1 = (await index.import_manifest(corpus / "manifest.v1.json", corpus / "acl.json"))["generation"]
        g2 = (await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json"))["generation"]
        real = SQLiteStateAndKnowledgeStore.search_runbooks

        async def leaky(self: Any, auth: Any, **kw: Any) -> Any:  # simulated bug: appends another tenant's rows
            rows = await real(self, auth, **kw)
            return rows + await real(self, principal("tenant_beta:sec_admin"), query="封鎖審批", top_k=2, mode="hybrid_rrf")

        store = await index._store(g2)  # corruption confined to the current generation's store
        store.search_runbooks = leaky.__get__(store)
        try:
            with pytest.raises(AclViolationError):
                await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
        finally:
            del store.search_runbooks
        assert index.registry()["active"] == g1
        assert index.registry()["events"][-1]["event"] == "rollback"

        # the same bug in every store: the rollback target fails its ACL probe, so serving stops
        assert (await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json"))["activated"]
        monkeypatch.setattr(SQLiteStateAndKnowledgeStore, "search_runbooks", leaky)
        with pytest.raises(AclViolationError):
            await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
        last = index.registry()["events"][-1]
        assert index.registry()["active"] is None and last["content_of"] == g1 and last["acl_probe_passed"] is False
    finally:
        await index.aclose()


async def test_rollback_restores_content_but_keeps_current_acl(corpus: Path, tmp_path: Path) -> None:
    """H1: tighten the ACL, roll back (manual and automatic): l1_ops must not regain the restricted manual."""
    index = make_index(tmp_path / "idx")
    try:
        drill = await acl_rollback_drill(index, corpus, tmp_path / "drill")
    finally:
        await index.aclose()
    manual_bad = [c for c in drill["manual"].get("cells", []) if not c["passed"]]
    assert manual_bad == [] and drill["manual"]["passed"] == 12, manual_bad
    assert drill["manual_price_versions"] == ["v1"]  # the content did roll back
    assert drill["auto_rollback_raised"]
    auto_bad = [c for c in drill["auto"].get("cells", []) if not c["passed"]]
    assert auto_bad == [] and drill["auto"]["passed"] == 12, auto_bad


# ------------------------------------------------------------ 4. resend, version switch, interrupted build
async def test_resend_switch_and_interrupted_build(corpus: Path, tmp_path: Path) -> None:
    index = make_index(tmp_path / "idx")
    alpha = principal("tenant_alpha:l1_ops")
    try:
        r1 = await index.import_manifest(corpus / "manifest.v1.json", corpus / "acl.json")
        g1 = r1["generation"]
        assert r1["validation"]["vector_dims"] == {"expected": 256, "found": [256], "passed": True}
        assert r1["validation"]["chunk_counts"]["passed"]
        old = await index.search(alpha, "BW-500-ENT 的月費是多少？")
        assert {h["version"] for h in old["ranked"]} == {"v1"} and any("13,500" in h["content"] for h in old["ranked"])

        scan = await index.import_manifest(corpus / "manifest.v2_scan.json", corpus / "acl.json")
        price = next(d for d in scan["documents"] if d["doc_id"] == "A-PRICE")
        assert price["status"] == "needs_review" and price["carried_forward"] == "v1"
        assert index.registry()["active"] == g1  # the unreviewable scan did not replace the last good version

        g2 = (await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json"))["generation"]
        assert g2 != g1 and index.registry()["active"] == g2
        rows = await _rows(index)
        again = await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        assert again["status"] == "unchanged" and await _rows(index) == rows
        for q in QUERIES:
            ranked = (await index.search(principal(q["principal"]), q["query"], top_k=8))["ranked"]
            assert all(h["version"] == "v2" for h in ranked if h["doc_id"] == "A-PRICE")

        assert await index.rollback(reason="test") == g1  # then write the same generation a second time
        back = await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        assert back["generation"] == g2 and back["activated"] and await _rows(index) == rows

        drill = await failover_drill(index, corpus, tmp_path / "drill")
        assert drill["passed"] and drill["active_after"] == g2 and drill["old_index_still_serves"]
    finally:
        await index.aclose()


async def test_failed_validation_never_switches_reads(corpus: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = make_index(tmp_path / "idx")
    try:
        g1 = (await index.import_manifest(corpus / "manifest.v1.json", corpus / "acl.json"))["generation"]
        real = SQLiteStateAndKnowledgeStore.knowledge_stats

        async def wrong_dims(self: Any) -> Any:
            return [dict(r, max_dims=1024) for r in await real(self)]

        monkeypatch.setattr(SQLiteStateAndKnowledgeStore, "knowledge_stats", wrong_dims)
        report = await index.import_manifest(corpus / "manifest.v2.json", corpus / "acl.json")
        assert report["status"] == "validation_failed" and not report["validation"]["vector_dims"]["passed"]
        assert index.registry()["active"] == g1
        with pytest.raises(ValueError, match="listed twice"):
            manifest = json.loads((corpus / "manifest.v2.json").read_text(encoding="utf-8"))
            manifest["documents"].append(dict(manifest["documents"][0], version="v1", path="pdf/alpha_price_v1.pdf"))
            (corpus / "manifest.mixed.json").write_text(json.dumps(manifest), encoding="utf-8")
            await index.import_manifest(corpus / "manifest.mixed.json", corpus / "acl.json")
    finally:
        await index.aclose()
