"""Isolated, versioned S10 document index: build a generation, validate it, then switch reads.

Each generation is a complete, single-version-per-document copy of the corpus in its
own store (one SQLite file, or one PostgreSQL schema). Readers follow `registry.json`,
which only moves (atomic `os.replace`) after the new generation passes dimension,
chunk-count, provenance and exhaustive ACL probes, so a crashed or failing build never
changes what queries see and old/new chunks can never be mixed in one ranking.

Tenant and roles come only from the server `AuthContext` passed to `search`; document
ACLs come only from the server-side ACL file passed to `import_manifest`.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import re
import shutil
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ops.adapters.pdf_pages import DocBuild, OcrEngine, build_document
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.domain.audit_crypto import canonical_json_dumps, format_utc_iso, utc_now
from sentinel_ops.domain.errors import SentinelOpsError
from sentinel_ops.domain.models import AuthContext, Role, RunbookChunk
from sentinel_ops.ports.knowledge import EmbeddingProvider, RerankerProvider, RetrievalMode

IMPORTER_VERSION = "s10-1"
log = logging.getLogger("sentinel_ops.s10_index")


class ManifestDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a manifest cannot smuggle tenant_id / roles

    doc_id: str = Field(pattern=r"^[A-Z0-9-]{2,40}$")
    version: str = Field(pattern=r"^v[0-9]{1,4}$")
    title: str = Field(min_length=1, max_length=120)
    path: str
    language: str = "zh-TW"


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    documents: list[ManifestDoc] = Field(min_length=1)


class AclEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1, max_length=64)
    allowed_roles: list[Role] = Field(min_length=1)
    confidential_on_prem_only: bool = False


class IndexNotReadyError(SentinelOpsError):
    code = "INDEX_NOT_READY"
    status_code = 503


class AclViolationError(SentinelOpsError):
    code = "ACL_VIOLATION"
    status_code = 500


# ---------------------------------------------------------------- evidence gate
_Q_STOP = ("是多少", "是什麼", "多少", "什麼", "請問", "如何", "怎麼", "哪些", "哪個", "需要", "幾", "的", "是", "嗎", "呢", "和", "與", "及", "在", "有", "要")
_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.%-]*")
_CJK_RUN_RE = re.compile(r"[一-鿿]{2,}")


def evidence_check(query: str, hits: list[RunbookChunk], *, min_cjk_coverage: float = 0.6) -> tuple[bool, str]:
    """Return (no_answer, reason). The cited chunks must contain every code/number/ASCII term of
    the question and at least `min_cjk_coverage` of its Chinese bigrams; otherwise there is no
    sufficient basis and nothing may be cited."""
    if not hits:
        return True, "no_permitted_candidates"
    evidence = " ".join(f"{h.doc_title} {h.section_header} {h.table_header or ''} {h.content}" for h in hits).lower()
    anchors = {t.strip("._-").lower() for t in _ASCII_TOKEN_RE.findall(query)}
    missing = sorted(a for a in anchors if len(a) >= 2 and a not in evidence)
    if missing:
        return True, "anchor_not_in_evidence:" + ",".join(missing)
    cjk = _ASCII_TOKEN_RE.sub(" ", query)
    for stop in _Q_STOP:
        cjk = cjk.replace(stop, " ")
    bigrams = {run[i : i + 2] for run in _CJK_RUN_RE.findall(cjk) for i in range(len(run) - 1)}
    if bigrams:
        coverage = sum(b in evidence for b in bigrams) / len(bigrams)
        if coverage < min_cjk_coverage:
            return True, f"low_term_coverage:{coverage:.2f}"
    return False, "grounded"


def _principals(tenants: set[str]) -> list[AuthContext]:
    roles = {"l1_ops": frozenset({Role.L1_OPS}), "sec_admin": frozenset({Role.SEC_ADMIN, Role.L1_OPS})}
    return [
        AuthContext(user_id=f"s10-probe-{t}-{name}", tenant_id=t, roles=r)
        for t in sorted(tenants)
        for name, r in roles.items()
    ]


class VersionedDocIndex:
    def __init__(
        self,
        root: Path,
        *,
        embedder: EmbeddingProvider,
        profile: str = "embedded",
        postgres_dsn: str | None = None,
        ocr: OcrEngine | None = None,
        min_ocr_conf: float = 0.90,
    ) -> None:
        if profile not in ("embedded", "microservice"):
            raise ValueError("profile must be embedded or microservice")
        if profile == "microservice" and not postgres_dsn:
            raise ValueError("microservice profile requires postgres_dsn")
        self.root = root
        self._embedder = embedder
        self._profile = profile
        self._dsn = (postgres_dsn or "").replace("postgresql+asyncpg://", "postgresql://", 1)
        self._ocr = ocr
        self._min_ocr_conf = min_ocr_conf
        self._stores: dict[str, Any] = {}
        self._prov: dict[str, dict[str, dict[str, Any]]] = {}

    # ------------------------------------------------------------ registry
    def registry(self) -> dict[str, Any]:
        path = self.root / "registry.json"
        if not path.exists():
            return {"active": None, "history": [], "events": []}
        return json.loads(path.read_text(encoding="utf-8"))

    def _write_registry(self, reg: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / "registry.json.tmp"
        tmp.write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.root / "registry.json")  # readers see the old or the new pointer, never half

    def _event(self, reg: dict[str, Any], event: str, **fields: Any) -> None:
        reg["events"].append({"at": format_utc_iso(utc_now()), "event": event, **fields})

    async def rollback(self, *, reason: str) -> str | None:
        """Restore the previous generation's *content* under the ACL in force now (None = stop serving).

        ACLs are baked into a generation, so pointing back at an old generation would also bring back
        its old ACL. Instead the previous document versions are rebuilt (or reused, same hash) with the
        current server ACL, revoked documents are left out, and the result must pass the ACL probe."""
        reg = self.registry()
        current = reg["active"]
        if reg["history"] and reg["history"][-1] == current:
            reg["history"].pop()
        target = reg["history"].pop() if reg["history"] else None
        reg["active"] = None  # fail closed while the target is rebuilt
        self._write_registry(reg)
        restored: str | None = None
        passed: bool | None = None
        if target is not None and reg.get("acl"):
            acl = {k: AclEntry.model_validate(v) for k, v in reg["acl"].items()}
            builds = {d: self._load_build(d, m["version"]) for d, m in self._lock(target)["docs"].items() if d in acl}
            if builds and all(builds.values()):
                gen, spec, chunks, prov = self._compose(builds, acl)  # type: ignore[arg-type]
                passed = (await self._build(gen, spec, builds, chunks, prov, acl))["passed"]  # type: ignore[arg-type]
                restored = gen if passed else None
        if restored is not None:
            reg["history"].append(restored)
        reg["active"] = restored
        self._event(reg, "rollback", from_generation=current, content_of=target, to_generation=restored,
                    acl_probe_passed=passed, reason=reason)
        self._write_registry(reg)
        return restored

    # ------------------------------------------------------------ stores
    def _gen_dir(self, gen: str) -> Path:
        return self.root / "generations" / gen

    async def _store(self, gen: str) -> Any:
        if gen in self._stores:
            return self._stores[gen]
        self._gen_dir(gen).mkdir(parents=True, exist_ok=True)  # lock + provenance live here for both profiles
        if self._profile == "embedded":
            store: Any = SQLiteStateAndKnowledgeStore(str(self._gen_dir(gen) / "index.sqlite3"), embedder=self._embedder)
        else:
            import asyncpg

            conn = await asyncpg.connect(self._dsn)
            try:
                await conn.execute(f'CREATE EXTENSION IF NOT EXISTS vector SCHEMA public; CREATE SCHEMA IF NOT EXISTS "s10_{gen}"')
            finally:
                await conn.close()
            sep = "&" if "?" in self._dsn else "?"
            store = PostgresStateAndKnowledgeStore(f"{self._dsn}{sep}search_path=s10_{gen},public", embedder=self._embedder)
            await store.connect()
        self._stores[gen] = store
        return store

    async def _close(self, gen: str) -> None:
        store = self._stores.pop(gen, None)
        if store is not None:
            result = store.close()
            if inspect.isawaitable(result):
                await result

    async def aclose(self) -> None:
        for gen in list(self._stores):
            await self._close(gen)

    async def _drop(self, gen: str) -> None:
        """Remove a generation that never validated (e.g. a build interrupted mid-way)."""
        await self._close(gen)
        if self._profile == "microservice":
            import asyncpg

            conn = await asyncpg.connect(self._dsn)
            try:
                await conn.execute(f'DROP SCHEMA IF EXISTS "s10_{gen}" CASCADE')
            finally:
                await conn.close()
        shutil.rmtree(self._gen_dir(gen), ignore_errors=True)

    def provenance(self, gen: str) -> dict[str, dict[str, Any]]:
        if gen not in self._prov:
            self._prov[gen] = json.loads((self._gen_dir(gen) / "provenance.json").read_text(encoding="utf-8"))
        return self._prov[gen]

    # ------------------------------------------------------------ import
    def _doc_dir(self, kind: str, doc_id: str, version: str) -> Path:
        return self.root / kind / doc_id / version

    def _save_build(self, kind: str, build: DocBuild) -> None:
        d = self._doc_dir(kind, build.doc_id, build.version)
        d.mkdir(parents=True, exist_ok=True)
        for i, md in enumerate(build.md_pages, start=1):
            (d / f"page-{i:03d}.md").write_text(md + "\n", encoding="utf-8")
        (d / "page_map.json").write_text(json.dumps(build.page_map, ensure_ascii=False, indent=1), encoding="utf-8")
        (d / "review.json").write_text(json.dumps(build.review, ensure_ascii=False, indent=1), encoding="utf-8")
        (d / "build.json").write_text(build.model_dump_json(), encoding="utf-8")

    def _load_build(self, doc_id: str, version: str) -> DocBuild | None:
        path = self._doc_dir("accepted", doc_id, version) / "build.json"
        return DocBuild.model_validate_json(path.read_text(encoding="utf-8")) if path.exists() else None

    async def import_manifest(self, manifest_path: Path, acl_path: Path) -> dict[str, Any]:
        manifest = Manifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        acl = {k: AclEntry.model_validate(v) for k, v in json.loads(acl_path.read_text(encoding="utf-8")).items()}
        base = manifest_path.resolve().parent
        reg = self.registry()
        active_lock = self._lock(reg["active"]) if reg["active"] else {"docs": {}}
        selected: dict[str, DocBuild] = {}
        docs_report: list[dict[str, Any]] = []

        for doc in manifest.documents:
            if any(r["doc_id"] == doc.doc_id for r in docs_report):
                raise ValueError(f"{doc.doc_id} listed twice; one version per document per generation")
            entry = acl.get(doc.doc_id)
            if entry is None:
                raise ValueError(f"no server-side ACL entry for {doc.doc_id}; refusing to import")
            path = (base / doc.path).resolve()
            if not path.is_relative_to(base) or path.suffix.lower() != ".pdf" or not path.is_file():
                raise ValueError(f"{doc.path}: only static PDF manuals inside the manifest folder are importable")
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            status: dict[str, Any] = {"doc_id": doc.doc_id, "version": doc.version, "sha256": sha, "source": doc.path}
            cached = self._load_build(doc.doc_id, doc.version)
            if cached is not None and cached.sha256 == sha:
                selected[doc.doc_id] = cached
                status["status"] = "reused"
            elif cached is not None:
                status["status"] = "needs_review"
                status["review"] = [{"kind": "version_hash_conflict", "accepted_sha256": cached.sha256}]
            else:
                build = build_document(
                    path,
                    doc_id=doc.doc_id,
                    version=doc.version,
                    title=doc.title,
                    language=doc.language,  # type: ignore[arg-type]
                    tenant_id=entry.tenant_id,
                    allowed_roles=entry.allowed_roles,
                    confidential_on_prem_only=entry.confidential_on_prem_only,
                    ocr=self._ocr,
                    min_ocr_conf=self._min_ocr_conf,
                )
                status["source_kinds"] = build.source_kinds
                if build.review:
                    self._save_build("review", build)
                    status["status"] = "needs_review"
                    status["review_items"] = len(build.review)
                else:
                    self._save_build("accepted", build)
                    selected[doc.doc_id] = build
                    status["status"] = "accepted"
            if doc.doc_id not in selected and doc.doc_id in active_lock["docs"]:
                prev_version = active_lock["docs"][doc.doc_id]["version"]
                prev = self._load_build(doc.doc_id, prev_version)
                if prev is not None:
                    selected[doc.doc_id] = prev
                    status["carried_forward"] = prev_version  # last accepted version keeps serving
            docs_report.append(status)

        gen, spec, chunks, prov = self._compose(selected, acl)
        report: dict[str, Any] = {"generation": gen, "previous": reg["active"], "documents": docs_report}
        if not chunks:
            report.update(status="nothing_to_index", activated=False)
            return report
        if gen == reg["active"]:
            report.update(status="unchanged", activated=False, chunks=len(chunks))
            return report
        validation = await self._build(gen, spec, selected, chunks, prov, acl)
        report["validation"] = validation
        reg = self.registry()
        if not validation["passed"]:
            self._event(reg, "validation_failed", generation=gen)
            self._write_registry(reg)
            report.update(status="validation_failed", activated=False)
            return report
        reg["history"].append(gen)
        reg["active"] = gen
        reg["acl"] = {k: v.model_dump(mode="json") for k, v in acl.items()}  # the ACL in force from now on
        self._event(reg, "activate", generation=gen, previous=report["previous"], chunks=len(chunks))
        self._write_registry(reg)
        report.update(status="activated", activated=True, chunks=len(chunks))
        return report

    def _compose(
        self, selected: dict[str, DocBuild], acl: dict[str, AclEntry]
    ) -> tuple[str, dict[str, Any], list[RunbookChunk], dict[str, dict[str, Any]]]:
        chunks: list[RunbookChunk] = []
        prov: dict[str, dict[str, Any]] = {}
        for doc_id, build in sorted(selected.items()):
            entry = acl[doc_id]  # re-apply the current server ACL even to cached builds
            for c in build.chunks:
                chunks.append(c.model_copy(update={
                    "tenant_id": entry.tenant_id,
                    "allowed_roles": frozenset(entry.allowed_roles),
                    "confidential_on_prem_only": entry.confidential_on_prem_only,
                }))
            prov.update(build.provenance)
        spec = {
            "importer": IMPORTER_VERSION,
            "profile": self._profile,
            "embedder": type(self._embedder).__name__,
            "dims": self._embedder.dimensions,
            "docs": sorted([d, b.version, b.sha256, acl[d].model_dump(mode="json")] for d, b in selected.items()),
        }
        return hashlib.sha256(canonical_json_dumps(spec).encode()).hexdigest()[:16], spec, chunks, prov

    async def _build(
        self, gen: str, spec: dict[str, Any], selected: dict[str, DocBuild], chunks: list[RunbookChunk],
        prov: dict[str, dict[str, Any]], acl: dict[str, AclEntry],
    ) -> dict[str, Any]:
        """Write (or re-write) a generation and run every pre-switch check; never touches the registry."""
        gdir = self._gen_dir(gen)
        if gdir.exists() and not (gdir / "VALIDATED").exists():
            await self._drop(gen)  # leftover from an interrupted build
        store = await self._store(gen)
        await store.upsert_chunks(chunks)  # keyed by (tenant_id, chunk_id): re-runs never duplicate
        lock = {
            "generation": gen,
            "spec": spec,
            "docs": {d: {"version": b.version, "sha256": b.sha256, "chunks": len(b.chunks)} for d, b in selected.items()},
        }
        (gdir / "provenance.json").write_text(json.dumps(prov, ensure_ascii=False, indent=1), encoding="utf-8")
        (gdir / "lock.json").write_text(json.dumps(lock, ensure_ascii=False, indent=1), encoding="utf-8")
        validation = await self._validate(store, chunks, prov, acl)
        if validation["passed"]:
            (gdir / "VALIDATED").write_text(json.dumps(validation, ensure_ascii=False, indent=1), encoding="utf-8")
        return validation

    def _lock(self, gen: str) -> dict[str, Any]:
        return json.loads((self._gen_dir(gen) / "lock.json").read_text(encoding="utf-8"))

    async def _validate(
        self, store: Any, chunks: list[RunbookChunk], prov: dict[str, dict[str, Any]], acl: dict[str, AclEntry]
    ) -> dict[str, Any]:
        stats = await store.knowledge_stats()
        expected: dict[tuple[str, str], int] = {}
        for c in chunks:
            expected[(c.tenant_id, c.doc_id)] = expected.get((c.tenant_id, c.doc_id), 0) + 1
        got = {(s["tenant_id"], s["doc_id"]): s["chunks"] for s in stats}
        dims = {s["min_dims"] for s in stats} | {s["max_dims"] for s in stats}
        base_ids = [doc for _, doc in got]
        checks: dict[str, Any] = {
            "vector_dims": {"expected": self._embedder.dimensions, "found": sorted(dims),
                            "passed": dims == {self._embedder.dimensions}},
            "chunk_counts": {"expected": sum(expected.values()), "found": sum(got.values()), "passed": got == expected},
            "single_version_per_doc": {"passed": len({d.split("@")[0] for d in base_ids}) == len(base_ids)},
            "provenance_complete": {"passed": all(prov.get(c.chunk_id, {}).get("pages") for c in chunks)},
        }
        mismatches: list[str] = []
        principals = _principals({e.tenant_id for e in acl.values()})
        for auth in principals:
            for c in chunks:  # path 1: point lookup ACL for every chunk
                visible = await store.get_chunk_by_id(auth, c.chunk_id) is not None
                allowed = c.tenant_id == auth.tenant_id and bool(c.allowed_roles & auth.roles)
                if visible != allowed:
                    mismatches.append(f"get:{auth.user_id}:{c.chunk_id}")
            for title in sorted({c.doc_title for c in chunks}):  # path 2: ranked search ACL
                for mode in ("hybrid_rrf", "vector_only", "bm25_only"):
                    for hit in await store.search_runbooks(auth, query=title, top_k=8, mode=mode):
                        if hit.tenant_id != auth.tenant_id or not (hit.allowed_roles & auth.roles):
                            mismatches.append(f"search:{auth.user_id}:{hit.chunk_id}")
        checks["acl_probe"] = {"principals": len(principals), "chunks": len(chunks), "mismatches": mismatches,
                               "passed": not mismatches}
        checks["passed"] = all(v["passed"] for v in checks.values())
        return checks

    # ------------------------------------------------------------ query
    async def search(
        self,
        auth: AuthContext,
        query: str,
        *,
        mode: RetrievalMode = "hybrid_rrf",
        top_k: int = 2,
        reranker: RerankerProvider | None = None,
    ) -> dict[str, Any]:
        gen = self.registry()["active"]
        if gen is None:
            raise IndexNotReadyError("no validated S10 index generation is active")
        store = await self._store(gen)
        raw = await store.search_runbooks(auth, query=query, top_k=8 if reranker else top_k, mode=mode)
        leaked = [c for c in raw if c.tenant_id != auth.tenant_id or not (c.allowed_roles & auth.roles)]
        if leaked:  # defence in depth: stop, restore the previous generation, never return the rows
            restored = await self.rollback(reason=f"acl_violation:{gen}")
            log.critical("s10.acl_violation generation=%s restored=%s leaked=%d", gen, restored, len(leaked))
            raise AclViolationError("unauthorized chunk reached the S10 query path; index rolled back")
        ranked = reranker.rerank(query, raw, top_k=top_k) if reranker and len(raw) > 1 else raw[:top_k]
        no_answer, reason = evidence_check(query, ranked)
        prov = self.provenance(gen)
        hits = [
            {
                "rank": i,
                "chunk_id": c.chunk_id,
                "score": c.rrf_score,
                "bm25_rank": c.bm25_rank,
                "vector_rank": c.vector_rank,
                "section": c.section_header,
                "table_header": c.table_header,
                "content": c.content,
                **prov[c.chunk_id],
            }
            for i, c in enumerate(ranked, start=1)
        ]
        log.info(
            "s10.search generation=%s user=%s tenant=%s mode=%s hits=%s no_answer=%s",
            gen, auth.user_id, auth.tenant_id, mode, [h["chunk_id"] for h in hits], no_answer,
        )
        return {
            "generation": gen,
            "no_answer": no_answer,
            "reason": reason,
            "ranked": hits,
            "citations": [] if no_answer else [h["chunk_id"] for h in hits],
        }
