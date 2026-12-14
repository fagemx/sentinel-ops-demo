"""Offline PDF -> per-page Markdown + page map -> header-preserving chunks with provenance (S10).

Text layer first (PyMuPDF spans); a page with no text goes to the injected local OCR
engine. Both paths feed one layout pass (lines -> headings / prose / table rows) whose
Markdown uses `<!-- page-break -->` so the existing `parse_docling_markdown` keeps the
page-1 table header on continuation rows. Empty pages, OCR numbers below the
confidence floor, table rows whose cell count disagrees with their header and
non-numbers inside a numeric column are review items: a document with any review item yields no chunks.
"""
from __future__ import annotations

import hashlib
import re
import statistics
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from sentinel_ops.adapters.docling_parser import parse_docling_markdown
from sentinel_ops.domain.models import Role, RunbookChunk

# OCR engine contract: PNG bytes -> [(quad in pixels, text, confidence)] (RapidOCR's shape).
OcrEngine = Callable[[bytes], list[tuple[Any, str, float]]]
PAGE_BREAK = "<!-- page-break -->"
_DIGIT_RE = re.compile(r"\d")
_NUMERIC_CELL_RE = re.compile(r"^\d[\d,.]*\s*%?$")
_FOOTER_BAND = 0.94  # items starting below 94% of page height are running footers


@dataclass(frozen=True)
class TextItem:
    x0: float
    y0: float
    x1: float
    y1: float
    text: str
    size: float
    conf: float | None = None  # None = text layer (exact glyphs)


@dataclass
class PageText:
    page: int
    source: Literal["text", "ocr", "empty"]
    height: float
    items: list[TextItem]
    ocr_raw: list[Any] | None = None


class DocBuild(BaseModel):
    doc_id: str
    version: str
    sha256: str
    source_kinds: list[str]
    md_pages: list[str]
    page_map: list[dict[str, Any]]
    review: list[dict[str, Any]]
    chunks: list[RunbookChunk]
    provenance: dict[str, dict[str, Any]]


def load_rapidocr() -> OcrEngine:
    """Local CPU OCR (RapidOCR / PP-OCR ONNX models bundled in the wheel; no network)."""
    from rapidocr_onnxruntime import RapidOCR

    engine = RapidOCR()

    def run(png: bytes) -> list[tuple[Any, str, float]]:
        result, _ = engine(png)
        return [(box, text, float(conf)) for box, text, conf in (result or [])]

    return run


def extract_pages(pdf_path: Path, *, ocr: OcrEngine | None, dpi: int = 200) -> list[PageText]:
    import fitz  # optional dependency: pymupdf

    pages: list[PageText] = []
    with fitz.open(pdf_path) as doc:
        for number, page in enumerate(doc, start=1):
            items = [
                TextItem(*span["bbox"], span["text"].strip(), span["size"])
                for block in page.get_text("dict")["blocks"]
                for line in block.get("lines", [])
                for span in line["spans"]
                if span["text"].strip()
            ]
            if items:
                pages.append(PageText(number, "text", page.rect.height, items))
                continue
            raw: list[Any] = []
            if ocr is not None:
                png = page.get_pixmap(dpi=dpi, colorspace=fitz.csGRAY).tobytes("png")
                raw = [[[[float(v) for v in pt] for pt in box], text, conf] for box, text, conf in ocr(png)]
                scale = 72.0 / dpi
                for box, text, conf in raw:
                    xs, ys = [p[0] * scale for p in box], [p[1] * scale for p in box]
                    if text.strip():
                        items.append(TextItem(min(xs), min(ys), max(xs), max(ys), text.strip(), max(ys) - min(ys), conf))
            pages.append(PageText(number, "ocr" if items else "empty", page.rect.height, items, raw if ocr else None))
    return pages


def _min_conf(*vals: float | None) -> float | None:
    known = [v for v in vals if v is not None]
    return min(known) if known else None


def _group_lines(items: list[TextItem], unit: float) -> list[list[TextItem]]:
    rows: list[tuple[float, list[TextItem]]] = []
    for it in sorted(items, key=lambda i: ((i.y0 + i.y1) / 2, i.x0)):
        yc = (it.y0 + it.y1) / 2
        if rows and abs(yc - rows[-1][0]) <= 0.5 * unit:
            rows[-1][1].append(it)
        else:
            rows.append((yc, [it]))
    lines: list[list[TextItem]] = []
    for _, its in rows:
        its.sort(key=lambda i: i.x0)
        merged = [its[0]]
        for it in its[1:]:
            prev = merged[-1]
            if it.x0 - prev.x1 < unit:  # same phrase split by the extractor or OCR
                sep = " " if prev.text[-1].isascii() and it.text[0].isascii() else ""
                merged[-1] = TextItem(
                    prev.x0, min(prev.y0, it.y0), it.x1, max(prev.y1, it.y1),
                    prev.text + sep + it.text, max(prev.size, it.size), _min_conf(prev.conf, it.conf),
                )
            else:
                merged.append(it)
        lines.append(merged)
    return lines


def _cell(text: str) -> str:
    return text.replace("|", "/").strip()


def pages_to_markdown(
    pages: list[PageText], *, min_ocr_conf: float = 0.90
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (markdown per page, page map, review items)."""
    all_items = [it for p in pages for it in p.items]
    body = statistics.median(it.size for it in all_items) if all_items else 1.0
    unit = statistics.median(it.y1 - it.y0 for it in all_items) if all_items else 1.0
    md_pages: list[str] = []
    page_map: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    carry: tuple[str, list[str]] | None = None  # (table id, header) open at the previous page end
    table_seq = 0
    row_seq: dict[str, int] = {}
    table_rows: dict[str, list[tuple[int, int, list[str]]]] = {}  # tid -> (page, row, cells) of well-shaped rows

    for page in pages:
        out: list[str] = []
        lines_meta: list[dict[str, Any]] = []

        def emit(text: str, kind: str, item: TextItem | None = None, *,
                 out: list[str] = out, lines_meta: list[dict[str, Any]] = lines_meta, **extra: Any) -> None:
            out.append(text)
            meta: dict[str, Any] = {"md_line": len(out), "kind": kind, **extra}
            if item is not None:
                meta["bbox"] = [round(item.x0, 1), round(item.y0, 1), round(item.x1, 1), round(item.y1, 1)]
            lines_meta.append(meta)

        if page.source == "empty":
            review.append({"page": page.page, "kind": "empty_page"})
        for it in page.items:
            if it.conf is not None and it.conf < min_ocr_conf and _DIGIT_RE.search(it.text):
                review.append({"page": page.page, "kind": "low_confidence_number", "text": it.text,
                               "conf": round(it.conf, 4), "bbox": [round(it.x0), round(it.y0), round(it.x1), round(it.y1)]})

        lines = [ln for ln in _group_lines(page.items, unit) if ln[0].y0 < _FOOTER_BAND * page.height]
        blocks: list[list[list[TextItem]]] = []  # consecutive multi-cell lines form one table block
        for ln in lines:
            if len(ln) > 1 and blocks and len(blocks[-1][-1]) > 1:
                blocks[-1].append(ln)
            else:
                blocks.append([ln])

        table_x0: float | None = None  # left edge of the table that ended right before this block
        for b_idx, block in enumerate(blocks):
            first = block[0]
            is_table = len(first) > 1 and (len(block) > 1 or (b_idx == 0 and carry is not None))
            if not is_table:
                text = " ".join(it.text for it in first)
                level = "# " if len(first) == 1 and first[0].size >= 1.6 * body else (
                    "## " if len(first) == 1 and first[0].size >= 1.2 * body else "")
                # shortcut: wrapped cells are detected, not re-joined; a reviewer fixes the source instead
                if len(first) > 1:  # laid out as cells but attached to no table (e.g. the row after a wrapped cell)
                    review.append({"page": page.page, "kind": "orphan_table_row", "text": text})
                elif not level and table_x0 is not None and (
                    first[0].x0 > table_x0 + unit or (b_idx + 1 < len(blocks) and len(blocks[b_idx + 1][0]) > 1)
                ):  # a text fragment inside a table's columns or between its rows: a wrapped cell
                    review.append({"page": page.page, "kind": "table_cell_fragment", "text": text})
                carry, table_x0 = None, None
                emit(f"{level}{text}", "heading" if level else "prose", first[0])
                emit("", "blank")
                continue
            table_x0 = first[0].x0
            rows = block
            if b_idx == 0 and carry is not None and len(first) == len(carry[1]):
                tid, header = carry
                if [it.text for it in first] == header:  # repeated header on the new page
                    rows = rows[1:]
            else:
                table_seq += 1
                tid, header = f"T{table_seq}", [it.text for it in first]
                emit("| " + " | ".join(_cell(c) for c in header) + " |", "table_header", first[0], table=tid)
                emit("|" + "---|" * len(header), "table_sep", table=tid)
                rows = rows[1:]
            for row in rows:
                row_seq[tid] = row_seq.get(tid, 0) + 1
                if len(row) != len(header):
                    review.append({"page": page.page, "kind": "table_shape_mismatch", "table": tid,
                                   "row": row_seq[tid], "cells": len(row), "expected": len(header)})
                else:
                    table_rows.setdefault(tid, []).append((page.page, row_seq[tid], [it.text for it in row]))
                emit("| " + " | ".join(_cell(it.text) for it in row) + " |", "table_row", row[0],
                     table=tid, row=row_seq[tid], min_conf=_min_conf(*(it.conf for it in row)))
            carry = (tid, header)
            emit("", "blank")
        md_pages.append("\n".join(out).strip("\n"))
        page_map.append({
            "page": page.page,
            "source": page.source,
            "items": len(page.items),
            "ocr_min_conf": _min_conf(*(it.conf for it in page.items)),
            "lines": [m for m in lines_meta if m["kind"] != "blank"],
            **({"ocr_raw": page.ocr_raw} if page.ocr_raw is not None else {}),
        })
    for tid, rows in table_rows.items():  # a non-number in a numeric column is a misread at any confidence
        for col in range(len(rows[0][2])):
            numeric = [bool(_NUMERIC_CELL_RE.match(cells[col])) for _, _, cells in rows]
            if len(rows) >= 3 and sum(numeric) >= 0.6 * len(rows):
                review.extend({"page": pg, "kind": "numeric_format_outlier", "table": tid, "row": r, "text": cells[col]}
                              for (pg, r, cells), ok in zip(rows, numeric, strict=True) if not ok)
    return md_pages, page_map, review


def locate_chunks(
    chunks: list[RunbookChunk], md_pages: list[str], page_map: list[dict[str, Any]], *, version: str, sha256: str
) -> dict[str, dict[str, Any]]:
    """Map every chunk back to its pages, table rows and the page its table header came from."""
    flat: list[tuple[int, str, dict[str, Any]]] = []
    header_page: dict[str, int] = {}
    for md, pm in zip(md_pages, page_map, strict=True):
        md_lines = md.splitlines()
        for meta in pm["lines"]:
            if meta["kind"] == "table_header":
                header_page.setdefault(meta["table"], pm["page"])
            if meta["kind"] in ("prose", "table_row"):
                flat.append((pm["page"], md_lines[meta["md_line"] - 1].strip(), meta))
    cursor = 0
    prov: dict[str, dict[str, Any]] = {}
    for chunk in chunks:
        body = chunk.content.splitlines()[2:] if chunk.table_header else chunk.content.splitlines()
        pages: set[int] = set()
        rows: list[int] = []
        table: str | None = None
        for line in (ln.strip() for ln in body):
            if not line:
                continue
            while cursor < len(flat) and flat[cursor][1] != line:
                cursor += 1
            if cursor == len(flat):
                raise ValueError(f"cannot locate chunk {chunk.chunk_id} line in page map")
            page_no, _, meta = flat[cursor]
            pages.add(page_no)
            if meta["kind"] == "table_row":
                rows.append(meta["row"])
                table = meta["table"]
            cursor += 1
        doc_id = chunk.doc_id.split("@", 1)[0]
        prov[chunk.chunk_id] = {
            "chunk_key": hashlib.sha256(
                f"{doc_id}|{version}|{chunk.section_header}|{chunk.content}".encode()
            ).hexdigest()[:16],
            "doc_id": doc_id,
            "version": version,
            "doc_sha256": sha256,
            "heading_path": chunk.section_header,
            "pages": sorted(pages),
            "table": table,
            "rows": [min(rows), max(rows)] if rows else None,
            "table_header_page": header_page.get(table) if table else None,
        }
    return prov


def build_document(
    path: Path,
    *,
    doc_id: str,
    version: str,
    title: str,
    language: Literal["zh-TW", "en", "ja"],
    tenant_id: str,
    allowed_roles: Iterable[Role],
    confidential_on_prem_only: bool = False,
    ocr: OcrEngine | None = None,
    min_ocr_conf: float = 0.90,
    dpi: int = 200,
) -> DocBuild:
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    pages = extract_pages(path, ocr=ocr, dpi=dpi)
    md_pages, page_map, review = pages_to_markdown(pages, min_ocr_conf=min_ocr_conf)
    chunks: list[RunbookChunk] = []
    prov: dict[str, dict[str, Any]] = {}
    if not review:
        code = re.sub(r"[^A-Z0-9]", "", doc_id.upper())
        chunks = parse_docling_markdown(
            markdown=f"\n{PAGE_BREAK}\n".join(md_pages),
            tenant_id=tenant_id,
            doc_id=f"{doc_id}@{version}",
            doc_title=title,
            chunk_id_prefix=f"SOP-{code}-{re.sub(r'[^A-Z0-9]', '', version.upper())}",
            language=language,
            allowed_roles=allowed_roles,
            confidential_on_prem_only=confidential_on_prem_only,
        )
        if not chunks:
            review.append({"page": None, "kind": "no_chunks"})
        prov = locate_chunks(chunks, md_pages, page_map, version=version, sha256=sha)
    return DocBuild(
        doc_id=doc_id,
        version=version,
        sha256=sha,
        source_kinds=sorted({p.source for p in pages}),
        md_pages=md_pages,
        page_map=page_map,
        review=review,
        chunks=chunks if not review else [],
        provenance=prov if not review else {},
    )
