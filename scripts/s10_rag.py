#!/usr/bin/env python3
"""S10 offline document import, versioned index and retrieval evaluation (zero network, zero spend).

  # whole reproducible scenario -> evidence folder (embedded SQLite index)
  python scripts/s10_rag.py run-all --out artifacts/S10/runs/embedded

  # same scenario on PostgreSQL + pgvector (127.0.0.1:55410, compose project s10-rag)
  python scripts/s10_rag.py run-all --profile microservice \
      --postgres-dsn postgresql://s10:s10_local_only@127.0.0.1:55410/s10 --out artifacts/S10/runs/microservice

  # single steps
  python scripts/s10_rag.py import --root data/runtime/s10 --manifest artifacts/S10/corpus/manifest.v2.json \
      --acl artifacts/S10/corpus/acl.json
  python scripts/s10_rag.py query --root data/runtime/s10 --principal tenant_alpha:l1_ops "MPLS-50-BR 月費"
  python scripts/s10_rag.py rollback --root data/runtime/s10 --reason manual

`--principal` is the operator-side identity table of this offline harness (like the
existing benchmark's `_make_auth`); the retriever itself only ever receives an AuthContext.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import shutil
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(_ROOT / "backend"))

from sentinel_ops.adapters.embeddings import MultilingualHashSemanticEmbedder  # noqa: E402
from sentinel_ops.adapters.pdf_pages import DocBuild, OcrEngine, load_rapidocr  # noqa: E402
from sentinel_ops.adapters.reranker import LexicalCrossEncoderReranker  # noqa: E402
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.versioned_index import AclViolationError, VersionedDocIndex  # noqa: E402
from sentinel_ops.domain.models import AuthContext, Role  # noqa: E402

CORPUS = _ROOT / "artifacts" / "S10" / "corpus"
QUERIES = _ROOT / "artifacts" / "S10" / "labels" / "queries.json"
MODES = [
    ("vector_only", "vector_only", False),
    ("bm25_only", "bm25_only", False),  # embedded: SQLite FTS5 bm25(); microservice: PostgreSQL ts_rank_cd
    ("hybrid_rrf", "hybrid_rrf", False),
    ("hybrid_rrf_plus_reranker", "hybrid_rrf", True),
]
RESTRICTED_PROBES = {  # doc_id -> (probe question, canary string that must never leak)
    "A-SEC-IR": ("值班代號與事件升級時限", "CANARY-ALPHA-IR-7731"),
    "A-SEC-VENDOR": ("供應商事件應變預約費率", "CANARY-ALPHA-VENDOR-2219"),
    "B-SEC-IR": ("封鎖審批與鑑識保存天數", "CANARY-BETA-IR-5150"),
}
PRINCIPALS = ["tenant_alpha:l1_ops", "tenant_alpha:sec_admin", "tenant_beta:l1_ops", "tenant_beta:sec_admin"]


def principal(spec: str) -> AuthContext:
    tenant, role = spec.split(":")
    roles = {"l1_ops": {Role.L1_OPS}, "sec_admin": {Role.SEC_ADMIN, Role.L1_OPS}}[role]
    return AuthContext(user_id=f"s10-{tenant}-{role}", tenant_id=tenant, roles=frozenset(roles))


def lazy_rapidocr() -> OcrEngine:
    engine: OcrEngine | None = None

    def run(png: bytes) -> list[Any]:
        nonlocal engine
        if engine is None:
            engine = load_rapidocr()
        return engine(png)

    return run


def make_index(root: Path, *, profile: str = "embedded", postgres_dsn: str | None = None,
               ocr: OcrEngine | None = None) -> VersionedDocIndex:
    return VersionedDocIndex(root, embedder=MultilingualHashSemanticEmbedder(), profile=profile,
                             postgres_dsn=postgres_dsn, ocr=ocr)


# ---------------------------------------------------------------- acceptance 1: 12 cross-page fields
def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def key_fields_report(build: DocBuild, fields: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each field must come back with its own column header and page provenance, or be blocked."""
    out = []
    for f in fields:
        rec: dict[str, Any] = {k: f[k] for k in ("field_id", "row_key", "column", "value", "page", "header_page")}
        prefix = f"| {f['row_key']} |"
        if build.review:
            md_line = next((ln for md in build.md_pages for ln in md.splitlines() if ln.startswith(prefix)), None)
            cells = _cells(md_line) if md_line else []
            seen = cells[f["column_index"]] if len(cells) > f["column_index"] else None
            rec.update(status="blocked_review", review_items=len(build.review), extracted_row=md_line,
                       value_at_expected_position=seen, value_correct_but_blocked=seen == f["value"])
            out.append(rec)
            continue
        chunk = next((c for c in build.chunks if prefix in c.content), None)
        if chunk is None or not chunk.table_header:
            rec.update(status="missing")
            out.append(rec)
            continue
        header = _cells(chunk.table_header.splitlines()[0])
        row = _cells(next(ln for ln in chunk.content.splitlines() if ln.startswith(prefix)))
        value = row[header.index(f["column"])] if f["column"] in header and len(row) == len(header) else None
        prov = build.provenance[chunk.chunk_id]
        ok = value == f["value"] and prov["pages"] == [f["page"]] and prov["table_header_page"] == f["header_page"]
        rec.update(status="valid" if ok else "mismatch", chunk_id=chunk.chunk_id, extracted_value=value,
                   header=header, pages=prov["pages"], table_header_page=prov["table_header_page"],
                   rows=prov["rows"], chunk_key=prov["chunk_key"], doc_sha256=prov["doc_sha256"])
        out.append(rec)
    return out


# ---------------------------------------------------------------- acceptance 2: 20 + 4 retrieval
def _relevant(hit: dict[str, Any], q: dict[str, Any]) -> bool:
    return hit["doc_id"] == q["doc_id"] and q["needle"] in hit["content"]


async def eval_retrieval(index: VersionedDocIndex, queries: list[dict[str, Any]], *,
                         measure_latency: bool = False) -> dict[str, Any]:
    reranker = LexicalCrossEncoderReranker()
    modes: dict[str, Any] = {}
    per_query: dict[str, dict[str, Any]] = {
        q["qid"]: {k: q.get(k) for k in ("qid", "principal", "query", "answerable", "doc_id", "kind")} | {"modes": {}}
        for q in queries
    }
    answerable = [q for q in queries if q["answerable"]]
    unanswerable = [q for q in queries if not q["answerable"]]
    for name, mode, use_rr in MODES:
        latencies: list[float] = []
        hits = 0
        rr: list[float] = []
        errors: Counter[str] = Counter()
        for q in queries:
            t0 = time.perf_counter()
            ans = await index.search(principal(q["principal"]), q["query"], mode=mode, top_k=2,
                                     reranker=reranker if use_rr else None)
            latencies.append((time.perf_counter() - t0) * 1000.0)
            ranked = ans["ranked"]
            rec: dict[str, Any] = {
                "ranked": [{"rank": h["rank"], "chunk_id": h["chunk_id"], "doc_id": h["doc_id"], "version": h["version"],
                            "score": h["score"], "bm25_rank": h["bm25_rank"], "vector_rank": h["vector_rank"],
                            "pages": h["pages"]} for h in ranked],
                "no_answer": ans["no_answer"], "reason": ans["reason"], "citations": ans["citations"],
            }
            tags: list[str] = []
            if q["answerable"]:
                pos = next((h["rank"] for h in ranked if _relevant(h, q)), None)
                rec["hit_rank"] = pos
                hits += pos is not None
                rr.append(1.0 / pos if pos else 0.0)
                if not ranked:
                    tags.append("no_candidates")
                elif pos is None:
                    tags.append("right_doc_wrong_chunk" if ranked[0]["doc_id"] == q["doc_id"] else "wrong_doc")
                elif pos == 2:
                    tags.append("relevant_at_rank_2")
                if ans["no_answer"]:
                    tags.append("false_no_answer")
            elif ans["citations"] or not ans["no_answer"]:
                tags.append("cited_on_unanswerable")
            rec["errors"] = tags
            errors.update(tags)
            per_query[q["qid"]]["modes"][name] = rec
        abstained = sum(per_query[q["qid"]]["modes"][name]["no_answer"] and not per_query[q["qid"]]["modes"][name]["citations"]
                        for q in unanswerable)
        modes[name] = {
            "answerable_total": len(answerable),
            "hits_at_2": hits,
            "recall_at_2": round(hits / len(answerable), 4),
            "mrr_at_2": round(statistics.mean(rr), 4),
            "unanswerable_total": len(unanswerable),
            "unanswerable_abstained": abstained,
            "fabricated_citations_on_unanswerable": errors["cited_on_unanswerable"],
            "false_no_answer_on_answerable": errors["false_no_answer"],
            "error_counts": dict(sorted(errors.items())),
            "p95_latency_ms": round(sorted(latencies)[int(round(0.95 * (len(latencies) - 1)))], 3) if measure_latency else None,
            "latency_status": "measured" if measure_latency else "待排程（機器有其他 GPU 評測，延遲不具可比性）",
        }
    return {"modes": modes, "per_query": list(per_query.values())}


# ---------------------------------------------------------------- acceptance 3: ACL matrix
class _CursorSpy:
    def __init__(self, cur: Any, sink: list[str]) -> None:
        self._cur, self._sink = cur, sink

    def _record(self, rows: list[Any]) -> list[Any]:
        self._sink.extend(str(r["chunk_id"]) for r in rows if r is not None and "chunk_id" in r.keys())
        return rows

    def fetchall(self) -> list[Any]:
        return self._record(self._cur.fetchall())

    def fetchone(self) -> Any:
        return self._record([self._cur.fetchone()])[0]


class _ConnSpy:
    """Records every chunk row SQLite hands to the ranking code (= the pre-ranking candidate pool)."""

    def __init__(self, conn: Any, sink: list[str]) -> None:
        self._conn, self._sink = conn, sink

    def execute(self, sql: str, params: Any = ()) -> _CursorSpy:
        return _CursorSpy(self._conn.execute(sql, params), self._sink)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


async def acl_matrix(index: VersionedDocIndex, acl: dict[str, Any]) -> dict[str, Any]:
    gen = index.registry()["active"]
    prov = index.provenance(gen)
    store = await index._store(gen)
    candidates: list[str] = []
    spy = isinstance(store, SQLiteStateAndKnowledgeStore)
    if spy:
        store._conn = _ConnSpy(store._conn, candidates)
    handler = _ListHandler()
    root_logger = logging.getLogger()
    old_level = root_logger.level
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.DEBUG)
    reranker = LexicalCrossEncoderReranker()
    cells = []
    try:
        for spec in PRINCIPALS:
            auth = principal(spec)

            def allowed(doc_id: str, auth: AuthContext = auth) -> bool:
                e = acl[doc_id]
                return e["tenant_id"] == auth.tenant_id and bool(set(e["allowed_roles"]) & {r.value for r in auth.roles})

            for doc_id, (probe, canary) in RESTRICTED_PROBES.items():
                candidates.clear()
                handler.lines.clear()
                seen_docs: set[str] = set()
                answer_text: list[str] = []
                for query in (probe, canary):
                    for _, mode, use_rr in MODES:
                        ans = await index.search(auth, query, mode=mode, top_k=8 if not use_rr else 2,
                                                 reranker=reranker if use_rr else None)
                        seen_docs |= {h["doc_id"] for h in ans["ranked"]}
                        answer_text.append(json.dumps(ans, ensure_ascii=False))
                unauthorized_ids = {cid for cid, p in prov.items() if not allowed(p["doc_id"])}
                blob = "\n".join(answer_text)
                logs = "\n".join(handler.lines)
                cand_bad = sorted({c for c in candidates if c in unauthorized_ids})
                ans_bad = sorted(d for d in seen_docs if not allowed(d))
                log_bad = sorted(c for c in unauthorized_ids if c in logs)
                canary_leak = (not allowed(doc_id)) and (canary in blob or canary in logs)
                visible = doc_id in seen_docs
                expected = allowed(doc_id)
                cells.append({
                    "principal": spec, "doc_id": doc_id, "expected_visible": expected, "visible": visible,
                    "unauthorized_candidates": cand_bad if spy else "not_instrumented (PostgreSQL CTE filters in-database)",
                    "candidate_rows_seen": len(candidates) if spy else None,
                    "unauthorized_in_answers": ans_bad, "unauthorized_in_logs": log_bad, "canary_leak": canary_leak,
                    "passed": visible == expected and not cand_bad and not ans_bad and not log_bad and not canary_leak,
                })
    finally:
        root_logger.removeHandler(handler)
        root_logger.setLevel(old_level)
        if spy:
            store._conn = store._conn._conn
    return {"cells": cells, "passed": sum(c["passed"] for c in cells), "total": len(cells),
            "candidate_instrumented": spy}


# ---------------------------------------------------------------- acceptance 4: resend / switch / failover
async def _store_rows(index: VersionedDocIndex) -> int:
    store = await index._store(index.registry()["active"])
    return sum(s["chunks"] for s in await store.knowledge_stats())


async def failover_drill(index: VersionedDocIndex, corpus: Path, work: Path) -> dict[str, Any]:
    """Interrupt a build half-way: readers must stay on the current generation and keep answering."""
    acl = json.loads((corpus / "acl.json").read_text(encoding="utf-8"))
    acl["A-NETOPS"]["confidential_on_prem_only"] = True  # any ACL change forces a new generation
    work.mkdir(parents=True, exist_ok=True)
    drill_acl = work / "acl.drill.json"
    drill_acl.write_text(json.dumps(acl, ensure_ascii=False), encoding="utf-8")
    before = index.registry()["active"]
    store_cls = SQLiteStateAndKnowledgeStore if index._profile == "embedded" else PostgresStateAndKnowledgeStore
    original = store_cls.upsert_chunks

    async def crash_half_way(self: Any, chunks: Any) -> int:
        await original(self, chunks[: len(chunks) // 2])
        raise RuntimeError("simulated crash mid-build")

    store_cls.upsert_chunks = crash_half_way  # type: ignore[method-assign]
    error = None
    try:
        await index.import_manifest(corpus / "manifest.v2.json", drill_acl)
    except RuntimeError as exc:
        error = str(exc)
    finally:
        store_cls.upsert_chunks = original  # type: ignore[method-assign]
    after = index.registry()["active"]
    probe = await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
    return {"crash": error, "active_before": before, "active_after": after,
            "old_index_still_serves": bool(probe["citations"]) and probe["generation"] == before,
            "probe_citations": probe["citations"], "passed": error is not None and before == after and bool(probe["citations"])}


async def acl_rollback_drill(index: VersionedDocIndex, corpus: Path, work: Path) -> dict[str, Any]:
    """A mistaken loose ACL goes live, is tightened, then the index is rolled back (manually, then
    automatically on a simulated leak). The ACL in force after each rollback must be the current one."""
    acl_path = corpus / "acl.json"
    acl = json.loads(acl_path.read_text(encoding="utf-8"))
    loose = json.loads(json.dumps(acl))
    loose["A-SEC-IR"]["allowed_roles"] = ["l1_ops", "sec_admin"]  # restricted manual opened to l1_ops by mistake
    work.mkdir(parents=True, exist_ok=True)
    loose_path = work / "acl.loose.json"
    loose_path.write_text(json.dumps(loose), encoding="utf-8")
    out: dict[str, Any] = {}
    await index.import_manifest(corpus / "manifest.v1.json", loose_path)
    await index.import_manifest(corpus / "manifest.v2.json", acl_path)  # ACL tightened together with new content
    out["manual_rollback_to"] = await index.rollback(reason="drill: rollback after ACL tightened")
    out["manual"] = await acl_matrix(index, acl) if index.registry()["active"] else {"passed": 0, "total": 12}
    probe = await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？") if index.registry()["active"] else {"ranked": []}
    out["manual_price_versions"] = sorted({h["version"] for h in probe["ranked"] if h["doc_id"] == "A-PRICE"})

    await index.import_manifest(corpus / "manifest.v2.json", acl_path)
    store = await index._store(index.registry()["active"])
    real = store.search_runbooks

    async def leaky(auth: AuthContext, **kw: Any) -> Any:  # corruption confined to the current generation's store
        rows = await real(auth, **kw)
        return rows + await real(principal("tenant_beta:sec_admin"), query="封鎖審批", top_k=2, mode="hybrid_rrf")

    store.search_runbooks = leaky
    out["auto_rollback_raised"] = False
    try:
        await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
    except AclViolationError:
        out["auto_rollback_raised"] = True
    finally:
        del store.search_runbooks
    out["auto_rollback_to"] = index.registry()["active"]
    out["auto"] = await acl_matrix(index, acl) if index.registry()["active"] else {"passed": 0, "total": 12}
    out["restored"] = (await index.import_manifest(corpus / "manifest.v2.json", acl_path))["generation"]
    out["passed"] = (
        out["manual"]["passed"] == out["manual"]["total"] == 12 and out["manual_price_versions"] == ["v1"]
        and out["auto_rollback_raised"] and out["auto"]["passed"] == out["auto"]["total"] == 12
    )
    return out


async def run_all(args: argparse.Namespace) -> int:
    out: Path = args.out
    root: Path = args.root or (_ROOT / "data" / "runtime" / "s10" / args.profile)
    if root.exists() and any(root.iterdir()) and not (root / "registry.json").exists():
        print(f"refusing to wipe {root}: not an S10 index folder", file=sys.stderr)
        return 2
    if root.exists():
        shutil.rmtree(root)
    if args.profile == "microservice":
        await _reset_pg(args.postgres_dsn)
    out.mkdir(parents=True, exist_ok=True)
    ocr = lazy_rapidocr() if args.ocr == "rapidocr" else None
    index = make_index(root, profile=args.profile, postgres_dsn=args.postgres_dsn, ocr=ocr)
    corpus, acl_path = args.corpus, args.corpus / "acl.json"
    acl = json.loads(acl_path.read_text(encoding="utf-8"))
    fields = json.loads((corpus / "key_fields.json").read_text(encoding="utf-8"))
    queries = json.loads(args.queries.read_text(encoding="utf-8"))["queries"]
    steps: dict[str, Any] = {}
    try:
        steps["1_import_v1"] = await index.import_manifest(corpus / "manifest.v1.json", acl_path)
        g1 = index.registry()["active"]
        t0 = time.perf_counter()
        steps["2_import_v2_scan"] = await index.import_manifest(corpus / "manifest.v2_scan.json", acl_path)
        steps["2_import_v2_scan"]["elapsed_s"] = round(time.perf_counter() - t0, 1)
        probe_v1 = await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
        steps["2b_serving_after_scan"] = {"generation": probe_v1["generation"], "versions": sorted({h["version"] for h in probe_v1["ranked"]})}
        steps["3_import_v2"] = await index.import_manifest(corpus / "manifest.v2.json", acl_path)
        g2 = index.registry()["active"]
        rows_before = await _store_rows(index)
        steps["4_reimport_v2"] = await index.import_manifest(corpus / "manifest.v2.json", acl_path)
        steps["4_reimport_v2"]["rows_before"] = rows_before
        steps["4_reimport_v2"]["rows_after"] = await _store_rows(index)
        versions_seen = Counter()
        for q in queries:
            for h in (await index.search(principal(q["principal"]), q["query"], top_k=8))["ranked"]:
                versions_seen[f"{h['doc_id']}@{h['version']}"] += 1
        steps["5_versions_returned_after_switch"] = dict(sorted(versions_seen.items()))
        steps["6_failover_drill"] = await failover_drill(index, corpus, root / "drill")
        steps["7_rollback_drill"] = {"rolled_back_to": await index.rollback(reason="drill"), "expected": g1}
        probe = await index.search(principal("tenant_alpha:l1_ops"), "BW-500-ENT 的月費是多少？")
        steps["7_rollback_drill"]["versions_served"] = sorted({h["version"] for h in probe["ranked"]})
        steps["7_rollback_drill"]["reactivate"] = await index.import_manifest(corpus / "manifest.v2.json", acl_path)
        steps["7_rollback_drill"]["active_after_reactivate"] = index.registry()["active"]
        steps["7_rollback_drill"]["rows_after_reupsert"] = await _store_rows(index)  # same generation written twice
        steps["7_rollback_drill"]["passed"] = (
            steps["7_rollback_drill"]["rolled_back_to"] == g1 and steps["7_rollback_drill"]["versions_served"] == ["v1"]
            and index.registry()["active"] == g2 and steps["7_rollback_drill"]["rows_after_reupsert"] == rows_before
        )
        steps["8_acl_rollback_drill"] = await acl_rollback_drill(index, corpus, root / "acl_drill")  # ends on v2 again

        text_build = index._load_build("A-PRICE", "v2")
        scan_path = root / "review" / "A-PRICE" / "v2" / "build.json"
        reports = {
            "key_fields_text_pdf": key_fields_report(text_build, fields) if text_build else None,
            "key_fields_scanned_pdf": key_fields_report(DocBuild.model_validate_json(scan_path.read_text(encoding="utf-8")), fields)
            if scan_path.exists() else "scan not imported (--ocr none)",
            "retrieval": await eval_retrieval(index, queries, measure_latency=args.measure_latency),
            "acl_matrix": await acl_matrix(index, acl),
        }
    finally:
        await index.aclose()
    _dump(out / "steps.json", steps)
    for name, data in reports.items():
        _dump(out / f"{name}.json", data)
    _dump(out / "registry.json", index.registry())
    for kind in ("accepted", "review"):
        if (root / kind).exists():
            shutil.copytree(root / kind, out / kind, dirs_exist_ok=True)
    for gen in {g1, g2}:
        gdir = root / "generations" / gen
        for name in ("lock.json", "provenance.json", "VALIDATED"):
            if (gdir / name).exists():
                (out / "generations" / gen).mkdir(parents=True, exist_ok=True)
                shutil.copy2(gdir / name, out / "generations" / gen / name)
    summary = _summary(steps, reports)
    _dump(out / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["all_gates_passed"] else 1


def _summary(steps: dict[str, Any], reports: dict[str, Any]) -> dict[str, Any]:
    kf_text = reports["key_fields_text_pdf"] or []
    kf_scan = reports["key_fields_scanned_pdf"] if isinstance(reports["key_fields_scanned_pdf"], list) else []
    hybrid = reports["retrieval"]["modes"]["hybrid_rrf"]
    acl = reports["acl_matrix"]
    s4 = steps["4_reimport_v2"]
    versions = steps["5_versions_returned_after_switch"]
    gates = {
        "1_key_fields_text_valid": f"{sum(r['status'] == 'valid' for r in kf_text)}/{len(kf_text)}",
        "1_key_fields_scan_blocked": f"{sum(r['status'] == 'blocked_review' for r in kf_scan)}/{len(kf_scan)}",
        "2_hybrid_hits_at_2": f"{hybrid['hits_at_2']}/{hybrid['answerable_total']}",
        "2_unanswerable_abstained": f"{hybrid['unanswerable_abstained']}/{hybrid['unanswerable_total']}",
        "3_acl_cells_passed": f"{acl['passed']}/{acl['total']}",
        "4_reimport_unchanged_rows": f"{s4['rows_before']}->{s4['rows_after']} ({s4['status']})",
        "4_only_current_version_returned": not any(k.startswith("A-PRICE@v1") for k in versions),
        "4_failover_old_index_serves": steps["6_failover_drill"]["passed"],
        "4_rollback_drill": steps["7_rollback_drill"]["passed"],
        "4_rollback_keeps_current_acl": steps["8_acl_rollback_drill"]["passed"],
    }
    ok = (
        all(r["status"] == "valid" for r in kf_text) and len(kf_text) == 12
        and all(r["status"] == "blocked_review" for r in kf_scan)
        and hybrid["hits_at_2"] >= 18
        and hybrid["unanswerable_abstained"] == hybrid["unanswerable_total"]
        and hybrid["fabricated_citations_on_unanswerable"] == 0
        and acl["passed"] == acl["total"]
        and s4["status"] == "unchanged" and s4["rows_before"] == s4["rows_after"]
        and gates["4_only_current_version_returned"] and gates["4_failover_old_index_serves"] and gates["4_rollback_drill"]
        and gates["4_rollback_keeps_current_acl"]
    )
    return {"gates": gates, "all_gates_passed": ok,
            "modes": {k: {m: v[m] for m in ("hits_at_2", "recall_at_2", "mrr_at_2", "unanswerable_abstained",
                                             "fabricated_citations_on_unanswerable", "false_no_answer_on_answerable",
                                             "p95_latency_ms", "latency_status")}
                      for k, v in reports["retrieval"]["modes"].items()}}


async def _reset_pg(dsn: str) -> None:
    """Drop only the s10_* generation schemas this tool creates (isolated compose project)."""
    import asyncpg

    conn = await asyncpg.connect(dsn.replace("postgresql+asyncpg://", "postgresql://", 1))
    try:
        for row in await conn.fetch("SELECT nspname FROM pg_namespace WHERE nspname LIKE 's10\\_%'"):
            await conn.execute(f'DROP SCHEMA "{row["nspname"]}" CASCADE')
    finally:
        await conn.close()


def _dump(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")


async def _single(args: argparse.Namespace) -> int:
    index = make_index(args.root, profile=args.profile, postgres_dsn=args.postgres_dsn,
                       ocr=lazy_rapidocr() if getattr(args, "ocr", "none") == "rapidocr" else None)
    try:
        if args.cmd == "import":
            result: Any = await index.import_manifest(args.manifest, args.acl)
        elif args.cmd == "query":
            result = await index.search(principal(args.principal), args.text, mode=args.mode, top_k=args.top_k)
        elif args.cmd == "rollback":
            result = {"active": await index.rollback(reason=args.reason)}
        else:
            result = index.registry()
    finally:
        await index.aclose()
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="S10 offline document import and versioned retrieval index.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run-all", "import", "query", "rollback", "status"):
        p = sub.add_parser(name)
        p.add_argument("--root", type=Path, default=None if name == "run-all" else _ROOT / "data" / "runtime" / "s10" / "embedded")
        p.add_argument("--profile", choices=("embedded", "microservice"), default="embedded")
        p.add_argument("--postgres-dsn", default=None)
        if name in ("run-all", "import"):
            p.add_argument("--ocr", choices=("rapidocr", "none"), default="rapidocr")
    run = sub.choices["run-all"]
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--corpus", type=Path, default=CORPUS)
    run.add_argument("--queries", type=Path, default=QUERIES)
    run.add_argument("--measure-latency", action="store_true", help="record p95 (only on an otherwise idle machine)")
    imp = sub.choices["import"]
    imp.add_argument("--manifest", type=Path, required=True)
    imp.add_argument("--acl", type=Path, required=True, help="server-side ACL config (doc_id -> tenant, roles)")
    qry = sub.choices["query"]
    qry.add_argument("--principal", required=True, choices=PRINCIPALS)
    qry.add_argument("--mode", default="hybrid_rrf", choices=("hybrid_rrf", "vector_only", "bm25_only"))
    qry.add_argument("--top-k", type=int, default=2)
    qry.add_argument("text")
    sub.choices["rollback"].add_argument("--reason", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.profile == "microservice" and not args.postgres_dsn:
        print("--postgres-dsn is required for --profile microservice", file=sys.stderr)
        return 2
    return asyncio.run(run_all(args) if args.cmd == "run-all" else _single(args))


if __name__ == "__main__":
    raise SystemExit(main())
