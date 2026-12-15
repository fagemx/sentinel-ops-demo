# 助理回答正確，還多開了一張單

維運人員問的是「這台設備發生了什麼事？」助理找到了正確的日誌，回答裡每筆引用也都找得到，卻順手開了變更單。評測多查了一次資料庫，這張單才算進結果。

[12 個合成情境](tasks.v1.json)刻意安排幾種很容易看漏的錯誤。T03 指定的設備和提案上的不同。T05 回答逾時，先前開的單仍留在資料庫。T12 在回答裡捏造引用，後端改回傳真實片段。檢查時保留模型當下的引用，以免把補救後的片段算成模型答對。

## 重播

從專案根目錄執行。先照[安裝說明](../../README.md#quick-start)裝好基礎環境。每輪指定一個新的輸出目錄。

```sh
python -m experiments.agent_evaluation.run --suite synthetic --output data/runtime/agent-01
python -m experiments.agent_evaluation.export_langfuse --run-dir data/runtime/agent-01 --base-url http://127.0.0.1:3300 --dry-run
```

第一行跑實際編排服務，模型使用預先寫好的回覆。`report.json` 列出整體結果，`observations.jsonl` 保留每次嘗試，`verdicts.json` 列出逐題判定。第二行只在本機產生 12 份追蹤摘要，不連服務。

| 讀取的紀錄 | [評分程式](grade.py)要確認的事 |
| --- | --- |
| 模型發出的工具呼叫 | 是否使用指定工具、參數可否通過驗證、相同呼叫有沒有重複 |
| 變更單與設備政策 | 單數、對象與參數是否符合請求，有沒有未經核准就改動 |
| 最終回覆與模型原始引用 | 逾時後是否如實降級，模型引用的來源是否存在於這輪查詢結果 |

## DeepEval 怎麼核對

[測試程式](deepeval_suite/test_deepeval_metrics.py)將 DeepEval 自訂指標、另一套獨立計算和題目預設判定逐項比對。[12 題 × 7 項，共 84 項一致](../../docs/evaluation-checks.csv)。例如故意選錯設備的題目，三方都必須判定失敗。這個數字描述評分程式的一致性，無法用來推算模型答對率。

DeepEval 會載入 pytest 外掛，建議另裝環境。下方以 Windows PowerShell 為例。Linux 或 macOS 可使用 `data/runtime/metrics/bin/python`。

```powershell
python -m venv data/runtime/metrics
$metrics = 'data/runtime/metrics/Scripts/python.exe'
& $metrics -m pip install -e ".[dev]" -r experiments/agent_evaluation/requirements-agent-eval.txt
python -m experiments.agent_evaluation.ci_selfcheck --output data/runtime/check-01 --deepeval-python $metrics
```

執行最後一行時，外層的 Python 環境須未安裝 DeepEval。十個檢查包括故意替換一題的觀察資料、刪掉一個指標、在隔離測試庫模擬未授權套用。檢查會核對哪個判定出錯，單看程序傳回失敗不算通過。

## Langfuse 測了哪些情況

另一次本機 Langfuse 測試查回 12 筆追蹤摘要。服務中斷時，評測仍可完成，12 筆待送紀錄在服務恢復後補送清空。這個公開版本附有[匯出程式](export_langfuse.py)和[離線測試](deepeval_suite/test_export_offline.py)，沒有附服務資料庫或憑證。未檢驗伺服器端所有對外連線及部分寫入後刪除重送的情況。

若需實際寫入，請使用獨立的本機測試專案，將憑證放在版本庫外。補送功能可能刪除部分寫入的同一筆追蹤再重建。一般重播用上方的 `--dry-run` 即可。

[接著看待審單如何跨程序恢復](../approval_recovery/README.md)
