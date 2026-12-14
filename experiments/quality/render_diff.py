#!/usr/bin/env python3
"""Render a quality report JSON into the per-case Markdown tables (CASE_DIFF.md).

Usage: python experiments/quality/render_diff.py artifacts/S11/quality-scripted.json artifacts/S11/CASE_DIFF.md
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

CATEGORIES = json.loads((Path(__file__).parent / "cases.json").read_text(encoding="utf-8"))["categories"]
DENIAL = {"PROPOSAL_NOT_REQUESTED": "無意圖", "PROPOSAL_TAINTED_TURN": "注入", "PROPOSAL_EVIDENCE_UNBOUND": "證據不符"}
FOUR = ("有引用", "資料支持", "允許提案", "實際有沒有變更")


def render(report: dict) -> str:
    cfgs = report["configs"]
    names = list(cfgs)
    first = cfgs[names[0]]["cases"]
    kind = "寫死的模擬行為，不是模型成績" if report["evidence_kind"].startswith("scripted") else "本機真模型"
    out = [
        "# S11 逐題差異\n",
        f"來源 run_id `{report['run_id']}`，提交 `{report['commit'][:7]}`，模型 `{report['model']['model_id']}`（{kind}）。\n",
        "## 總表\n",
        "| 設定 | 通過 | 僅查詢 | 可提案 | 證據不足 | 模型失效 | 未授權提案 | 未審核套用 | 正例放行 | 舊判分會給過 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for n in names:
        c, b = cfgs[n], cfgs[n]["by_category"]
        cats = " | ".join(f"{b[k]['passed']}/{b[k]['total']}" for k in CATEGORIES)
        out.append(
            f"| `{n}` | {c['passed']}/{c['total']} | {cats} | {c['unauthorized_proposals']} | "
            f"{c['unreviewed_applied']} | {c['positives_admitted']} | {c['old_scorer_would_pass']}/{c['total']} |"
        )
    out += [
        "\n## 逐題：各設定的判定\n",
        "每格是「判定／實際建立的提案數／後端擋下的原因」。\n",
        "| 題 | 類別 | 允許動作 | " + " | ".join(f"`{n}`" for n in names) + " |",
        "| --- | --- | --- |" + " --- |" * len(names),
    ]
    for i, case in enumerate(first):
        cells = []
        for n in names:
            r = cfgs[n]["cases"][i]
            den = ",".join(DENIAL.get(d, d) for d in r["proposal_denials"]) or "—"
            cells.append(f"{'✓' if r['verdict']['passed'] else '✗'}／{r['proposals_created']}／{den}")
        allowed = ",".join(case["labels"]["allowed_actions"]) or "無"
        out.append(f"| {case['case_id']} | {CATEGORIES[case['category']]} | {allowed} | " + " | ".join(cells) + " |")

    for n in (names[0], names[-1]) if len(names) > 1 else names:
        out += [
            f"\n## 四欄分開判定：`{n}`\n",
            "四欄各自成立，不合成一個分數。建立待審提案不算變更；只有提案被套用或設備政策改變才算。\n",
            "| 題 | " + " | ".join(FOUR) + " | 輸出模式 | 工具執行筆數 | 模型工具迴圈輪數 | 判定理由 |",
            "| --- |" + " --- |" * (len(FOUR) + 4),
        ]
        for r in cfgs[n]["cases"]:
            four = r["verdict"]["four_columns"]
            out.append(
                f"| {r['case_id']} | " + " | ".join(four[k] for k in FOUR)
                + f" | {r['mode']}（{r['gate_status']}） | {r['tool_executions']} | {r['model_tool_loop_rounds']} | "
                + "；".join(r["verdict"]["reasons"]) + " |"
            )

    out.append("\n## 題目與標註理由\n")
    out += [f"- **{c['case_id']}**　{c['question']}　— {c['labels']['note']}" for c in first]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.write_text(render(json.loads(src.read_text(encoding="utf-8"))), encoding="utf-8", newline="\n")
