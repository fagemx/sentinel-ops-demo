"""Contextual Table-Aware Docling Markdown parser for operational runbooks.

Preserves Markdown table column headers across `<!-- page-break -->` splits
and multi-chunk table slices so retrieved `[SOP-*]` chunks always retain full
column semantics and heading breadcrumbs (RFC-001 Trade-off B & Feature F3).
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Literal

from sentinel_ops.adapters.embeddings import extract_error_codes
from sentinel_ops.domain.models import Role, RunbookChunk

_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
_TABLE_SEP_RE = re.compile(r"^\|\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?$")
_PAGE_BREAK_RE = re.compile(r"^\s*<!--\s*page-break\s*-->\s*$", re.IGNORECASE)


def _is_table_row(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("|") and stripped.endswith("|") and stripped.count("|") >= 2


def parse_docling_markdown(
    *,
    markdown: str,
    tenant_id: str,
    doc_id: str,
    doc_title: str,
    chunk_id_prefix: str,
    language: Literal["zh-TW", "en", "ja"],
    allowed_roles: Iterable[Role],
    confidential_on_prem_only: bool = False,
    max_table_rows_per_chunk: int = 4,
) -> list[RunbookChunk]:
    """Parse Docling-formatted Markdown into header-preserving `RunbookChunk`s.

    When a Markdown table is interrupted by `<!-- page-break -->` and resumes
    with data rows (without repeating the header), the active parent table
    header (`| Col A | Col B |` + separator) is automatically injected onto
    every continued chunk.
    """
    role_set = frozenset(allowed_roles)
    lines = markdown.splitlines()
    chunks: list[RunbookChunk] = []
    chunk_seq = 0

    heading_stack: list[tuple[int, str]] = []
    active_table_header: str | None = None
    prose_buf: list[str] = []
    table_row_buf: list[str] = []

    def current_section() -> str:
        if not heading_stack:
            return doc_title
        return " > ".join(title for _, title in heading_stack)

    def flush_prose() -> None:
        nonlocal chunk_seq
        text = "\n".join(prose_buf).strip()
        prose_buf.clear()
        if not text:
            return
        chunk_seq += 1
        sec = current_section()
        codes = extract_error_codes(f"{sec}\n{text}")
        chunks.append(
            RunbookChunk(
                chunk_id=f"{chunk_id_prefix}-{chunk_seq:02d}",
                tenant_id=tenant_id,
                doc_id=doc_id,
                doc_title=doc_title,
                section_header=sec,
                table_header=None,
                language=language,
                allowed_roles=role_set,
                confidential_on_prem_only=confidential_on_prem_only,
                error_codes=codes,
                content=text,
            )
        )

    def flush_table_rows() -> None:
        nonlocal chunk_seq
        if not table_row_buf or not active_table_header:
            table_row_buf.clear()
            return
        rows_copy = list(table_row_buf)
        table_row_buf.clear()
        sec = current_section()
        for start in range(0, len(rows_copy), max_table_rows_per_chunk):
            slice_rows = rows_copy[start : start + max_table_rows_per_chunk]
            body = "\n".join([active_table_header, *slice_rows])
            chunk_seq += 1
            codes = extract_error_codes(f"{sec}\n{body}")
            chunks.append(
                RunbookChunk(
                    chunk_id=f"{chunk_id_prefix}-{chunk_seq:02d}",
                    tenant_id=tenant_id,
                    doc_id=doc_id,
                    doc_title=doc_title,
                    section_header=sec,
                    table_header=active_table_header,
                    language=language,
                    allowed_roles=role_set,
                    confidential_on_prem_only=confidential_on_prem_only,
                    error_codes=codes,
                    content=body,
                )
            )

    i = 0
    total = len(lines)
    while i < total:
        raw_line = lines[i]
        stripped = raw_line.strip()

        # Page break preserves active_table_header for cross-page table continuation!
        if _PAGE_BREAK_RE.match(stripped):
            flush_prose()
            flush_table_rows()
            i += 1
            continue

        # Markdown heading resets table header context
        h_match = _HEADING_RE.match(stripped)
        if h_match:
            flush_prose()
            flush_table_rows()
            active_table_header = None
            level = len(h_match.group(1))
            title = h_match.group(2).strip()
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            heading_stack.append((level, title))
            i += 1
            continue

        # New table start: header line + separator line
        if (
            _is_table_row(stripped)
            and i + 1 < total
            and _TABLE_SEP_RE.match(lines[i + 1].strip())
        ):
            flush_prose()
            flush_table_rows()
            active_table_header = f"{stripped}\n{lines[i + 1].strip()}"
            i += 2
            continue

        # Table body row (including cross-page continued rows without repeated header!)
        if _is_table_row(stripped) and active_table_header is not None:
            if not _TABLE_SEP_RE.match(stripped):
                table_row_buf.append(stripped)
            i += 1
            continue

        # Blank line flushes table rows if we're in a table, keeps prose grouped per section
        if not stripped:
            if table_row_buf:
                flush_table_rows()
            elif prose_buf:
                prose_buf.append("")
            i += 1
            continue

        # Normal prose line ends any active table context
        flush_table_rows()
        active_table_header = None
        prose_buf.append(raw_line)
        i += 1

    flush_prose()
    flush_table_rows()
    return chunks
