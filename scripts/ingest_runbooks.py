#!/usr/bin/env python3
"""Docling PDF / DOCX / Markdown Runbook Ingestion CLI for SentinelOps Hybrid RAG.

Converts enterprise PDF/DOCX manuals via IBM `Docling` (preserving cross-page table
headers with `<!-- page-break -->`), or reads Markdown/Text runbooks directly, chunks
them via `parse_docling_markdown`, and upserts them with RBAC ACL tags into either:
- `embedded` (SQLite FTS5 + vector)
- `microservice` (PostgreSQL 16 + pgvector + tsvector)

Examples:
  # Ingest a Markdown or PDF SOP into live Docker PostgreSQL/pgvector
  python scripts/ingest_runbooks.py ./sops/firewall_sop.pdf --profile microservice \
      --tenant tenant_alpha --roles l1_ops,sec_admin --language zh-TW

  # Ingest a confidential sec_admin-only PDF directory
  python scripts/ingest_runbooks.py ./sops/sec_ir/ --profile microservice \
      --tenant tenant_alpha --roles sec_admin --confidential-on-prem
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import re
import sys
from pathlib import Path
from typing import Literal

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(_ROOT / "backend"))

from sentinel_ops.adapters.docling_parser import parse_docling_markdown  # noqa: E402
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.api.container import build_embedding_provider  # noqa: E402
from sentinel_ops.domain.config import Settings  # noqa: E402
from sentinel_ops.domain.models import AuthContext, Role, RunbookChunk  # noqa: E402

_DOCLING_EXTS = frozenset({".pdf", ".docx", ".pptx", ".html"})
_TEXT_EXTS = frozenset({".md", ".markdown", ".txt"})
_PREFIX_SAFE_RE = re.compile(r"[^A-Z0-9]+")


def convert_file_to_docling_markdown(file_path: Path) -> str:
    """Convert PDF/DOCX via IBM Docling (with page-break markers) or read Markdown directly."""
    ext = file_path.suffix.lower()
    if ext in _TEXT_EXTS:
        return file_path.read_text(encoding="utf-8", errors="replace")
    if ext in _DOCLING_EXTS:
        try:
            from docling.document_converter import DocumentConverter
        except ImportError as exc:
            raise RuntimeError(
                f"Converting '{file_path.name}' requires IBM Docling. "
                'Install it with: uv pip install -e ".[docling]"'
            ) from exc
        converter = DocumentConverter()
        conv_result = converter.convert(str(file_path))
        return str(conv_result.document.export_to_markdown(page_break_placeholder="<!-- page-break -->"))
    raise ValueError(f"Unsupported runbook file extension '{ext}' for '{file_path.name}'.")


def _slug_prefix(file_path: Path) -> str:
    stem = _PREFIX_SAFE_RE.sub("-", file_path.stem.upper()).strip("-")[:14].rstrip("-")
    short_hash = hashlib.sha1(file_path.name.encode("utf-8"), usedforsecurity=False).hexdigest()[:4].upper()
    return f"SOP-{stem or 'DOC'}-{short_hash}"


def collect_runbook_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        allowed = _DOCLING_EXTS | _TEXT_EXTS
        return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in allowed)
    raise FileNotFoundError(f"Runbook path does not exist: {target}")


def build_chunks_from_paths(
    paths: list[Path],
    *,
    tenant_id: str,
    language: Literal["zh-TW", "en", "ja"],
    allowed_roles: frozenset[Role],
    confidential_on_prem_only: bool = False,
    max_table_rows_per_chunk: int = 4,
) -> list[RunbookChunk]:
    all_chunks: list[RunbookChunk] = []
    for path in paths:
        md = convert_file_to_docling_markdown(path)
        prefix = _slug_prefix(path)
        doc_id = f"DOC-{prefix[4:]}"
        title = path.stem.replace("_", " ").replace("-", " ").strip() or path.name
        chunks = parse_docling_markdown(
            markdown=md,
            tenant_id=tenant_id,
            doc_id=doc_id,
            doc_title=title,
            chunk_id_prefix=prefix,
            language=language,
            allowed_roles=allowed_roles,
            confidential_on_prem_only=confidential_on_prem_only,
            max_table_rows_per_chunk=max_table_rows_per_chunk,
        )
        all_chunks.extend(chunks)
    return all_chunks


async def ingest_paths(
    paths: list[Path],
    *,
    profile: Literal["embedded", "microservice"],
    tenant_id: str,
    language: Literal["zh-TW", "en", "ja"],
    allowed_roles: frozenset[Role],
    confidential_on_prem_only: bool,
    sqlite_path: Path,
    postgres_dsn: str | None = None,
    verify_query: str | None = None,
) -> tuple[int, list[str]]:
    chunks = build_chunks_from_paths(
        paths,
        tenant_id=tenant_id,
        language=language,
        allowed_roles=allowed_roles,
        confidential_on_prem_only=confidential_on_prem_only,
    )
    if not chunks:
        return 0, []

    settings = Settings()
    embedder = build_embedding_provider(settings)
    pg: PostgresStateAndKnowledgeStore | None = None
    sq: SQLiteStateAndKnowledgeStore | None = None

    if profile == "microservice":
        pg = PostgresStateAndKnowledgeStore(postgres_dsn or settings.postgres_dsn, embedder=embedder)
        await pg.connect()
        kb = pg
    else:
        sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        sq = SQLiteStateAndKnowledgeStore(str(sqlite_path), embedder=embedder)
        kb = sq

    try:
        count = await kb.upsert_chunks(chunks)
        sample_hits: list[str] = []
        if verify_query:
            auth = AuthContext(user_id="runbook-cli", tenant_id=tenant_id, roles=allowed_roles)
            hits = await kb.search_runbooks(auth, query=verify_query, top_k=5)
            sample_hits = [h.chunk_id for h in hits]
        return count, sample_hits
    finally:
        if pg is not None:
            await pg.close()
        if sq is not None:
            sq.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Ingest PDF/DOCX/Markdown runbooks into SentinelOps Hybrid RAG.")
    parser.add_argument("path", type=Path, help="Path to a .pdf/.docx/.md/.txt file or directory")
    parser.add_argument("--profile", choices=("embedded", "microservice"), default="embedded")
    parser.add_argument("--sqlite", type=Path, default=_ROOT / "data" / "runtime" / "live.sqlite3")
    parser.add_argument("--postgres-dsn", default=None)
    parser.add_argument("--tenant", default="tenant_alpha")
    parser.add_argument("--roles", default="l1_ops,sec_admin", help="Comma-separated allowed roles")
    parser.add_argument("--language", choices=("zh-TW", "en", "ja"), default="zh-TW")
    parser.add_argument("--confidential-on-prem", action="store_true")
    parser.add_argument("--verify-query", default=None, help="Optional Hybrid RRF smoke-test query after ingest")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    roles = frozenset(Role(r.strip()) for r in args.roles.split(",") if r.strip())
    if not roles:
        print("At least one valid role (l1_ops, sec_admin) is required.", file=sys.stderr)
        return 2
    paths = collect_runbook_files(args.path)
    if not paths:
        print(f"No supported runbook files found in {args.path}", file=sys.stderr)
        return 1
    count, hits = asyncio.run(
        ingest_paths(
            paths,
            profile=args.profile,
            tenant_id=args.tenant,
            language=args.language,
            allowed_roles=roles,
            confidential_on_prem_only=args.confidential_on_prem,
            sqlite_path=args.sqlite,
            postgres_dsn=args.postgres_dsn,
            verify_query=args.verify_query,
        )
    )
    print(f"Ingested {count} header-preserving runbook chunks from {len(paths)} file(s) ({args.profile}).")
    if args.verify_query:
        print(f"Verification query '{args.verify_query}' matched: {hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
