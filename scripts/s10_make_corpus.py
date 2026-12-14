#!/usr/bin/env python3
"""S10 synthetic static-manual corpus generator (zero network, deterministic bytes).

Writes text-layer PDFs, an image-only "scanned" copy of the same price list, a
near-duplicate older version, two tenants with general + sec_admin-only manuals,
the server-side ACL config, three import manifests and the 12 cross-page key-field
labels derived from where the generator actually placed each table row.

    python scripts/s10_make_corpus.py --out artifacts/S10/corpus
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

PAGE_W, PAGE_H = 595.0, 842.0
MARGIN_X, TOP, BOTTOM = 50.0, 50.0, 772.0
BODY, TABLE_SIZE, ROW_H = 11.0, 10.0, 24.0
SCAN_DPI = 200

# ---------------------------------------------------------------- content
T1_HEADER = ["方案代碼", "頻寬", "月費(NT$)", "安裝費(NT$)", "SLA", "備註"]
T1_WIDTHS = [92, 78, 70, 78, 52, 125]
T1_ROWS_V2 = [
    ["BW-50-STD", "50 Mbps", "2,400", "3,000", "99.5%", "標準"],
    ["BW-100-STD", "100 Mbps", "3,200", "3,000", "99.5%", "標準"],
    ["BW-200-STD", "200 Mbps", "5,600", "3,000", "99.5%", "標準"],
    ["BW-300-PRO", "300 Mbps", "7,900", "4,500", "99.7%", "專業"],
    ["BW-500-PRO", "500 Mbps", "11,200", "4,500", "99.7%", "專業"],
    ["BW-500-ENT", "500 Mbps", "12,800", "6,000", "99.9%", "企業，含備援路由"],
    ["BW-1G-PRO", "1 Gbps", "18,900", "6,000", "99.7%", "專業"],
    ["BW-1G-ENT", "1 Gbps", "21,600", "8,000", "99.95%", "企業，含備援路由"],
    ["BW-2G-ENT", "2 Gbps", "36,500", "8,000", "99.95%", "企業"],
    ["BW-5G-ENT", "5 Gbps", "78,000", "12,000", "99.95%", "企業"],
    ["BW-10G-ENT", "10 Gbps", "132,000", "18,000", "99.99%", "企業旗艦"],
    ["DIA-100-SEC", "100 Mbps", "6,800", "5,000", "99.9%", "含 DDoS 清洗 5 Gbps"],
    ["DIA-500-SEC", "500 Mbps", "19,500", "5,000", "99.9%", "含 DDoS 清洗 10 Gbps"],
    ["DIA-1G-SEC", "1 Gbps", "33,000", "8,000", "99.95%", "含 DDoS 清洗 20 Gbps"],
    ["MPLS-20-BR", "20 Mbps", "4,100", "2,500", "99.5%", "分支機構"],
    ["MPLS-50-BR", "50 Mbps", "6,300", "2,500", "99.5%", "分支機構"],
    ["MPLS-100-BR", "100 Mbps", "9,800", "3,500", "99.7%", "分支機構"],
    ["SDWAN-EDGE-S", "依底層線路", "1,900", "2,000", "99.5%", "每站點設備租用"],
    ["SDWAN-EDGE-M", "依底層線路", "3,400", "2,000", "99.7%", "每站點設備租用"],
    ["SDWAN-EDGE-L", "依底層線路", "5,900", "3,000", "99.9%", "每站點設備租用"],
    ["LTE-BACKUP", "4G/5G 備援", "890", "1,000", "99.0%", "行動備援線路"],
]
T2_HEADER = ["服務代碼", "服務名稱", "計價單位", "單價(NT$)", "最低承諾"]
T2_WIDTHS = [100, 130, 105, 75, 85]
T2_ROWS_V2 = [
    ["SEC-FW-MGD", "代管次世代防火牆", "每台每月", "4,800", "12 個月"],
    ["SEC-IPS-SIG", "入侵防禦特徵更新", "每台每月", "1,200", "12 個月"],
    ["SEC-SOC-8X5", "SOC 監控 8x5", "每月", "28,000", "12 個月"],
    ["SEC-SOC-24X7", "SOC 監控 24x7", "每月", "56,000", "12 個月"],
    ["SEC-DDOS-ON", "隨需 DDoS 清洗", "每次事件", "15,000", "無"],
    ["SEC-LOG-90D", "日誌保存 90 天", "每 TB 每月", "2,600", "6 個月"],
    ["SEC-LOG-365D", "日誌保存 365 天", "每 TB 每月", "7,400", "12 個月"],
    ["SEC-VA-EXT", "外部弱點掃描", "每 IP 每季", "900", "4 季"],
    ["SEC-PT-WEB", "網站滲透測試", "每案", "85,000", "無"],
    ["SEC-EDR-STD", "端點偵測與回應", "每端點每月", "320", "12 個月"],
    ["SEC-MFA-USR", "多因子驗證", "每使用者每月", "95", "12 個月"],
    ["SEC-TRAIN-PH", "社交工程演練", "每場", "38,000", "無"],
    ["SEC-CASB-USR", "雲端存取安全代理", "每使用者每月", "260", "12 個月"],
    ["SEC-DLP-GW", "資料外洩防護閘道", "每台每月", "9,600", "12 個月"],
    ["SEC-BKP-IMM", "不可變備份", "每 TB 每月", "1,850", "12 個月"],
    ["SEC-IR-DRILL", "事件應變演練", "每場", "64,000", "無"],
]
# v1 is a near-duplicate: same layout, five older prices, BW-10G-ENT not yet offered.
V1_PRICE_CHANGES = {
    "BW-500-ENT": "13,500",
    "BW-1G-ENT": "22,800",
    "DIA-500-SEC": "20,800",
    "MPLS-100-BR": "10,200",
    "SEC-SOC-24X7": "58,000",
}
INTRO = [
    "本價格表為 S10 合成測試資料，不代表任何真實廠商或客戶報價。",
    "適用對象：tenant_alpha 所有站點，價格均為未稅新台幣。",
    "計費週期以日曆月計算，啟用當月依實際天數比例收費。",
    "安裝費於開通當月一次收取，同址升速不另收安裝費。",
    "SLA 以每月可用率計算，排除事先公告之維護時段。",
    "企業級方案含備援路由，主線中斷時自動切換。",
    "DIA 系列為專屬網際網路存取，並含指定容量 DDoS 清洗。",
    "MPLS 系列適用分支機構互連，需搭配總部端點。",
    "SD-WAN 設備依站點計價，底層線路另依專線方案計費。",
    "LTE 備援線路僅於主線中斷時承載流量。",
    "升速申請於五個工作天內完成，降速需於合約期滿後辦理。",
    "所有方案皆提供 24 小時網路維運中心叫修。",
    "合約期間內變更方案，以變更後方案月費自次月起計。",
    "跨區遷址視為新裝，需重新收取安裝費。",
]
MID = [
    "專線月費包含線路、端點設備與基本監控。",
    "超出頻寬之突發流量不另計費，但不保證傳輸品質。",
    "企業級方案可加購第二條異質路由以提升可用率。",
    "資安加值服務可單獨訂購，亦可與專線方案合併計費。",
    "合併計費時，以專線合約到期日為所有服務的共同到期日。",
    "資安加值服務的計價單位依服務性質而定，請見下表。",
    "以裝置計價之服務，以實際納管裝置數量每月結算。",
    "以使用者計價之服務，以當月最高啟用帳號數結算。",
]
DISCOUNT = [
    "合約 24 個月享月費 8% 折扣，36 個月享 12% 折扣。",
    "SLA 未達標時，每低於承諾值 0.1% 退還當月月費 5%，上限 30%。",
    "同時訂購三項以上資安加值服務，資安服務月費再折 5%。",
    "折扣不適用於安裝費、隨需 DDoS 清洗與單次服務。",
]


def _price_doc(version: str, effective: str) -> list[tuple[Any, ...]]:
    def rows(src: list[list[str]], price_col: int) -> list[list[str]]:
        out = []
        for row in src:
            if version == "v1" and row[0] == "BW-10G-ENT":
                continue
            new = list(row)
            if version == "v1" and row[0] in V1_PRICE_CHANGES:
                new[price_col] = V1_PRICE_CHANGES[row[0]]
            out.append(new)
        return out

    return [
        ("title", f"企業網路與資安服務價格表 {version}"),
        ("meta", f"文件代碼 A-PRICE · 版本 {version} · 生效日 {effective} · 一般權限"),
        ("h2", "適用範圍與計價原則"),
        *[("p", line) for line in INTRO],
        ("h2", "專線方案"),
        ("table", "T1", T1_HEADER, T1_WIDTHS, rows(T1_ROWS_V2, 2)),
        ("h2", "專線計價說明"),
        *[("p", line) for line in MID],
        ("h2", "資安加值服務"),
        ("table", "T2", T2_HEADER, T2_WIDTHS, rows(T2_ROWS_V2, 3)),
        ("h2", "加購與折扣規則"),
        *[("p", line) for line in DISCOUNT],
    ]


DOCS: dict[str, list[tuple[Any, ...]]] = {
    "alpha_netops_v1": [
        ("title", "網路維運手冊"),
        ("meta", "文件代碼 A-NETOPS · 版本 v1 · 一般權限"),
        ("h2", "介面 CRC 錯誤與掉包排查 SW-PORT-9042"),
        ("p", "以 show interface 確認 CRC 與 input errors 計數是否持續增加。"),
        ("p", "檢查光模組收光功率，低於 -14 dBm 時更換光模組並清潔光纖接頭。"),
        ("p", "雙工不一致時兩端統一設定為 auto，並觀察十分鐘內錯包是否歸零。"),
        ("h2", "Syslog 緩衝溢位處理 ERR_SYSLOG_BUF_4091"),
        ("p", "收集器佇列使用率超過 85% 時，將 ring buffer 擴充至 64 MB。"),
        ("p", "確認轉送目標可達後，重新啟動收集器並比對遺失序號區間。"),
        ("h2", "動態閥值調整"),
        ("p", "基線視窗採最近 7 天同時段資料，Z-score 門檻預設為 3.0。"),
        ("p", "季節性流量高峰前，可暫時將門檻提高至 3.5 並記錄於變更單。"),
    ],
    "alpha_sec_ir_v1": [
        ("title", "資安事件應變內部手冊（限定）"),
        ("meta", "文件代碼 A-SEC-IR · 版本 v1 · 僅限 sec_admin"),
        ("h2", "封鎖外部 IP 核准流程"),
        ("p", "封鎖須由一位 sec_admin 提案，並由第二位 sec_admin 核准（雙人覆核）。"),
        ("p", "單次封鎖 TTL 上限 24 小時，延長需重新提案與核准。"),
        ("h2", "鑑識資料保存"),
        ("p", "原始封包與相關日誌保存 180 天，檔案雜湊值寫入稽核帳本。"),
        ("h2", "內部通報窗口"),
        ("p", "值班代號 CANARY-ALPHA-IR-7731，事件升級時限 15 分鐘。"),
    ],
    "alpha_sec_vendor_v1": [
        ("title", "資安供應商合約費率（限定）"),
        ("meta", "文件代碼 A-SEC-VENDOR · 版本 v1 · 僅限 sec_admin"),
        ("h2", "供應商費率"),
        (
            "table",
            "V1",
            ["供應商代碼", "項目", "費率(NT$)", "合約到期"],
            [120, 170, 95, 110],
            [
                ["VND-IR-RETAINER", "事件應變預約 40 小時", "480,000", "2027-06-30"],
                ["VND-FORENSIC-HR", "鑑識工程師時薪", "6,500", "2027-06-30"],
                ["VND-THREAT-INTEL", "威脅情資年訂閱", "360,000", "2027-03-31"],
            ],
        ),
        ("h2", "內部備註"),
        ("p", "採購內部代號 CANARY-ALPHA-VENDOR-2219，續約需資安長簽核。"),
    ],
    "beta_price_v1": [
        ("title", "Beta 企業專線價格表"),
        ("meta", "文件代碼 B-PRICE · 版本 v1 · 一般權限"),
        ("h2", "專線方案"),
        (
            "table",
            "B1",
            ["方案代碼", "頻寬", "月費(NT$)", "SLA"],
            [130, 120, 120, 125],
            [
                ["BW-100-STD", "100 Mbps", "3,500", "99.5%"],
                ["BW-500-ENT", "500 Mbps", "13,900", "99.9%"],
                ["BW-1G-ENT", "1 Gbps", "23,400", "99.95%"],
                ["LTE-BACKUP", "4G/5G 備援", "990", "99.0%"],
            ],
        ),
        ("h2", "計費說明"),
        ("p", "Beta 租戶合約最短 12 個月，提前解約收取剩餘月費 40%。"),
    ],
    "beta_sec_ir_v1": [
        ("title", "Beta 資安應變手冊（限定）"),
        ("meta", "文件代碼 B-SEC-IR · 版本 v1 · 僅限 sec_admin"),
        ("h2", "封鎖審批"),
        ("p", "封鎖外部 IP 的 TTL 上限 12 小時，須經 Beta 資安主管核准。"),
        ("h2", "鑑識保存"),
        ("p", "鑑識資料保存 365 天，到期前一週通知法務確認是否延長。"),
        ("h2", "通報"),
        ("p", "值班代號 CANARY-BETA-IR-5150，事件升級時限 10 分鐘。"),
    ],
}
DOCS["alpha_price_v1"] = _price_doc("v1", "2026-07-01")
DOCS["alpha_price_v2"] = _price_doc("v2", "2026-12-01")

DOC_META = {  # file stem -> (doc_id, version, title)
    "alpha_price_v1": ("A-PRICE", "v1", "企業網路與資安服務價格表"),
    "alpha_price_v2": ("A-PRICE", "v2", "企業網路與資安服務價格表"),
    "alpha_netops_v1": ("A-NETOPS", "v1", "網路維運手冊"),
    "alpha_sec_ir_v1": ("A-SEC-IR", "v1", "資安事件應變內部手冊"),
    "alpha_sec_vendor_v1": ("A-SEC-VENDOR", "v1", "資安供應商合約費率"),
    "beta_price_v1": ("B-PRICE", "v1", "Beta 企業專線價格表"),
    "beta_sec_ir_v1": ("B-SEC-IR", "v1", "Beta 資安應變手冊"),
}
# Server-side ACL config: the only place tenant and roles come from.
ACL = {
    "A-PRICE": {"tenant_id": "tenant_alpha", "allowed_roles": ["l1_ops", "sec_admin"]},
    "A-NETOPS": {"tenant_id": "tenant_alpha", "allowed_roles": ["l1_ops", "sec_admin"]},
    "A-SEC-IR": {"tenant_id": "tenant_alpha", "allowed_roles": ["sec_admin"]},
    "A-SEC-VENDOR": {"tenant_id": "tenant_alpha", "allowed_roles": ["sec_admin"]},
    "B-PRICE": {"tenant_id": "tenant_beta", "allowed_roles": ["l1_ops", "sec_admin"]},
    "B-SEC-IR": {"tenant_id": "tenant_beta", "allowed_roles": ["sec_admin"]},
}


# ---------------------------------------------------------------- rendering
class _Writer:
    def __init__(self, fitz: Any, code: str) -> None:
        self.fitz = fitz
        self.font = fitz.Font("cjk")
        self.doc = fitz.open()
        self.code = code
        self.page: Any = None
        self.y = 0.0
        self.row_pages: dict[tuple[str, str], int] = {}
        self._new_page()

    def _new_page(self) -> None:
        if self.page is not None:
            self._text(MARGIN_X, PAGE_H - 30, f"合成文件 SYN · {self.code} · 第 {self.page.number + 1} 頁", 8)
        self.page = self.doc.new_page(width=PAGE_W, height=PAGE_H)
        self.page.insert_font(fontname="cjk", fontbuffer=self.font.buffer)
        self.y = TOP

    def _text(self, x: float, y: float, text: str, size: float) -> None:
        self.page.insert_text((x, y), text, fontname="cjk", fontsize=size)

    def _need(self, height: float) -> None:
        if self.y + height > BOTTOM:
            self._new_page()

    def line(self, text: str, size: float, gap: float) -> None:
        self._need(size + gap)
        self.y += size + gap
        self._text(MARGIN_X, self.y, text, size)

    def table(self, tid: str, header: list[str], widths: list[int], rows: list[list[str]]) -> None:
        self.y += 8
        self._need(ROW_H * 2)  # never orphan a header at the bottom of a page
        self._row(header, widths)
        for row in rows:
            if self.y + ROW_H > BOTTOM:
                self._new_page()  # continuation rows carry no repeated header (the S10 case)
            self._row(row, widths)
            self.row_pages[(tid, row[0])] = self.page.number + 1
        self.y += 6

    def _row(self, cells: list[str], widths: list[int]) -> None:
        x = MARGIN_X
        for cell, w in zip(cells, widths, strict=True):
            self.page.draw_rect(self.fitz.Rect(x, self.y, x + w, self.y + ROW_H), color=(0, 0, 0), width=0.6)
            self._text(x + 4, self.y + 16, cell, TABLE_SIZE)
            x += w
        self.y += ROW_H

    def finish(self) -> bytes:
        self._text(MARGIN_X, PAGE_H - 30, f"合成文件 SYN · {self.code} · 第 {self.page.number + 1} 頁", 8)
        self.doc.subset_fonts()
        self.doc.set_metadata({})
        return self.doc.tobytes(garbage=4, deflate=True, no_new_id=True)


def render_pdf(blocks: list[tuple[Any, ...]], code: str) -> tuple[bytes, dict[tuple[str, str], int]]:
    import fitz  # optional dependency: pymupdf

    w = _Writer(fitz, code)
    for block in blocks:
        kind = block[0]
        if kind == "title":
            w.line(block[1], 20, 4)
        elif kind == "meta":
            w.line(block[1], 9, 8)
        elif kind == "h2":
            w.line(block[1], 14, 14)
        elif kind == "p":
            w.line(block[1], BODY, 6)
        elif kind == "table":
            w.table(block[1], block[2], block[3], block[4])
    return w.finish(), w.row_pages


def render_scan(pdf_bytes: bytes, dpi: int = SCAN_DPI) -> bytes:
    """Rasterize every page and wrap the images in a PDF with no text layer."""
    import fitz

    src = fitz.open(stream=pdf_bytes, filetype="pdf")
    out = fitz.open()
    for page in src:
        png = page.get_pixmap(dpi=dpi, colorspace=fitz.csGRAY).tobytes("png")
        new = out.new_page(width=page.rect.width, height=page.rect.height)
        new.insert_image(new.rect, stream=png)
    out.set_metadata({})
    return out.tobytes(garbage=4, deflate=True, no_new_id=True)


def _key_fields(row_pages: dict[tuple[str, str], int]) -> list[dict[str, Any]]:
    """12 cross-page fields: 6 from the T1 continuation page, 6 from the T2 continuation page."""
    first_page = {tid: min(p for (t, _), p in row_pages.items() if t == tid) for tid in ("T1", "T2")}
    picks: list[dict[str, Any]] = []
    for tid, header, rows, cols in (
        ("T1", T1_HEADER, T1_ROWS_V2, ["月費(NT$)", "SLA"]),
        ("T2", T2_HEADER, T2_ROWS_V2, ["單價(NT$)", "最低承諾"]),
    ):
        continued = [r for r in rows if row_pages[(tid, r[0])] > first_page[tid]][:3]
        for row in continued:
            for col in cols:
                picks.append(
                    {
                        "field_id": f"KF{len(picks) + 1:02d}",
                        "doc_id": "A-PRICE",
                        "version": "v2",
                        "table": tid,
                        "row_key": row[0],
                        "column": col,
                        "column_index": header.index(col),
                        "value": row[header.index(col)],
                        "page": row_pages[(tid, row[0])],
                        "header_page": first_page[tid],
                    }
                )
    assert len(picks) == 12, f"layout produced {len(picks)} cross-page fields, expected 12"
    return picks


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _manifest(price_file: str) -> dict[str, Any]:
    docs = []
    for stem, (doc_id, version, title) in DOC_META.items():
        if doc_id == "A-PRICE" and not price_file.startswith(stem):
            continue
        docs.append({"doc_id": doc_id, "version": version, "title": title, "path": f"pdf/{price_file if doc_id == 'A-PRICE' else stem + '.pdf'}"})
    return {"documents": docs}


def build_corpus(out: Path) -> dict[str, Any]:
    files: dict[str, bytes] = {}
    row_pages: dict[tuple[str, str], int] = {}
    for stem, blocks in DOCS.items():
        pdf, pages = render_pdf(blocks, DOC_META[stem][0] + " " + DOC_META[stem][1])
        files[f"pdf/{stem}.pdf"] = pdf
        if stem == "alpha_price_v2":
            row_pages = pages
            files["pdf/alpha_price_v2_scan.pdf"] = render_scan(pdf)
    for rel, data in files.items():
        _write(out / rel, data)
    meta = {
        "acl.json": ACL,
        "manifest.v1.json": _manifest("alpha_price_v1.pdf"),
        "manifest.v2.json": _manifest("alpha_price_v2.pdf"),
        "manifest.v2_scan.json": _manifest("alpha_price_v2_scan.pdf"),
        "key_fields.json": _key_fields(row_pages),
    }
    for name, obj in meta.items():
        _write(out / name, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    sums = {rel: hashlib.sha256((out / rel).read_bytes()).hexdigest() for rel in sorted([*files, *meta])}
    _write(out / "SHA256SUMS.txt", "".join(f"{h}  {rel}\n" for rel, h in sums.items()).encode("utf-8"))
    return sums


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "artifacts" / "S10" / "corpus")
    args = parser.parse_args(argv)
    sums = build_corpus(args.out)
    for rel, digest in sums.items():
        print(f"{digest[:16]}  {rel}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
