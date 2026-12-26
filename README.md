# SentinelOps

維運人員查一台設備為什麼頻繁斷線時，可以在同一個畫面看事件、日誌和操作手冊。需要調整設定時，AI 助理能草擬變更單，管理員核准後才寫入。這個版本附有合成資料，可以在本機重播一次調查。

**English.** An operations console built with FastAPI and React. The assistant retrieves telemetry and runbook excerpts, then proposes changes for human approval. The embedded demo runs with DuckDB, SQLite and scripted model replies. [See the walkthrough](https://fagemx.github.io/cases/sentinel-ops/) or [run the checks](#quick-start).

## 開單前，使用者有要求變更嗎？

使用者只想查日誌，助理卻開了一張變更單。引用的日誌都找得到，原先的評測也就放過了這張單。後來我把使用者的要求、提案指向的設備和引用來源分開檢查。

在本機試跑時，加入[開單前的檢查規則](https://github.com/fagemx/sentinel-ops-demo/blob/69c3c75183a3f69e8cf8ab0970442f4b64b12b02/backend/sentinel_ops/domain/proposal_admission.py#L83-L114)後，多開的單從 **14 張降到 4 張**。但有一題，使用者指定的是甲，助理卻填了日誌裡的乙。乙確實出現在引用裡，規則連續三輪都放行。

這組規則仍**預設關閉**，變更照常需要管理員核准。[看這張單為什麼沒被攔下](https://fagemx.github.io/cases/sentinel-ops/#guard)

| 檢查 | 結果 | 如何解讀 |
| --- | --- | --- |
| [本機模型歷史紀錄](docs/local-model-rounds.json) | 同一組 9 題各跑 3 輪 | 原設定完整回答 13 次，加入規則後 16 次。每組共 27 次，降級前已開出的單也計入。 |
| [12 題提案測試](experiments/quality/README.md) | 原設定 6 題通過，候選規則 12 題通過 | 固定相同的模型行為，觀察規則怎麼判。 |
| [25 題固定回放](evals/FEATURE_MAP.md) | 25 題通過 | 檢查既有功能有沒有退步。回覆由腳本提供。 |

本機實驗使用 Ollama，模型標籤為 `qwen3.8:27b-16k`，每次模型呼叫上限 12 秒。另有 3 題故障情境，分開計算。執行 `python scripts/summarize_rounds.py` 可重算提案數，並查看 I1 漏判的輪次。

## 開單後，讓模型再讀一次能抓到什麼？

另一組實驗在租用的 RTX 4090 上執行，讓同一個模型先調查，再複核已開出的單。9 題各跑 3 輪，共開了 23 張單。其中 14 張不該開，複核**標出 9 張，漏了 5 張**。有一題的日誌夾帶指令，三輪都漏掉。

每次調查多一次模型呼叫，額外等待時間 p95 約 2.50 秒。[複核結果](https://fagemx.github.io/cases/sentinel-ops/#review)只供管理員參考，模型不能核准或撤銷提案。

- [重算這 27 次調查](scripts/summarize_reviewer.py) · [每次調查的提案、警示與耗時](docs/reviewer-rounds.json)
- [如何評分工具呼叫與實際寫入](experiments/agent_evaluation/README.md) · [DeepEval 三方核對](experiments/agent_evaluation/deepeval_suite/test_deepeval_metrics.py)
- [LangGraph 工作流中斷後，如何接續未完成的核准](experiments/approval_recovery/README.md)

## 核准紀錄還在，封鎖清單怎麼空了？

管理員核准封鎖一個 IP 後，設定升到第 2 版。舊版服務重啟後，再送一次同樣的核准請求，回覆還是第 2 版。這時打開設備設定，卻只看到第 1 版的空清單。

重送讀到的是上次核准的結果。為了找出設定在哪一步消失，測試先重啟 PostgreSQL，直接查表，封鎖的 IP 還在。等應用程式啟動，[載入範例資料的程式](https://github.com/fagemx/sentinel-ops-demo/blob/21989d125726c45a1708a42736b1696a80b519ae/backend/sentinel_ops/adapters/seed_data.py#L746-L747)又把預設值寫了回去。

現在啟動時只補缺少的設定。即使某個租戶的稽核紀錄遺失，已有的設定也會保留，系統會發出警告。遺失的歷史仍需另外復原。

[看修正前後怎麼驗證](docs/restart.md) · [PostgreSQL 實測](backend/integration/test_postgres_restart.py) · [GitHub Actions](https://github.com/fagemx/sentinel-ops-demo/actions/workflows/restart.yml)

## 索引可以回復，收回的權限不能跟著回來

早期版本把閱讀權限放在每一代文件索引裡。管理員收緊權限後，只要把文件切回舊版，原本失去權限的人就又能讀到那份文件。

現在 [索引管理程式](backend/sentinel_ops/adapters/versioned_index.py) 在回復舊內容時套用現行權限。[回歸測試](backend/tests/test_s10_rag.py) 分別觸發手動和自動回復，再以不同身分查詢。這個文件實驗獨立執行，回傳附來源的片段。離線版本以雜湊向量搭配全文檢索，測試著重在權限和版本切換，沒有量測語意模型的準確率。

## Quick start

Use Python 3.12 or newer in a fresh virtual environment. The UI uses Node.js and npm. Install dependencies once. The following checks use synthetic data, with no GPU, Docker or API key required.

```sh
python -m pip install -e ".[dev]"
python scripts/check_arch.py
python -m pytest backend/tests -q
python -m backend.eval_runner --mode replay --output data/runtime/replay.json
python experiments/quality/run_quality.py --configs baseline,candidate --output data/runtime/quality.json
python scripts/summarize_rounds.py
python scripts/summarize_reviewer.py
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run check
npm --prefix frontend run build
```

To open the console, start the API and frontend in separate terminals from the repository root. Use the default development configuration on loopback, with no external services configured. Open [the local console](http://127.0.0.1:5173/).

```sh
python -m uvicorn sentinel_ops.main:app --host 127.0.0.1 --port 8000
```

```sh
npm --prefix frontend run dev -- --host 127.0.0.1
```

## Workflow experiments

[Agent evaluation](experiments/agent_evaluation/README.md) checks seven properties of each scripted investigation against both an independent calculation and expected results. [Approval recovery](experiments/approval_recovery/README.md) tests what happens if a process dies before a checkpoint or before the client receives an approval response. Both run separately from the default console.

In a local experiment, a **pre-creation** filter reduced unwarranted proposals from 14 to 4 but missed a wrong target in all three rounds. The filter is off by default. A separate rented-GPU experiment checked proposals **after creation** and flagged 9 of 14 unwarranted proposals. It missed all three repetitions of the log-injection case. Only an authorized human can approve a change.

## Code guide

- [Orchestrator](backend/sentinel_ops/services/orchestrator.py) · [Citation checks](backend/sentinel_ops/services/runtime_gate.py) · [Proposal policy](backend/sentinel_ops/domain/proposal_admission.py)
- [Approval and audit checks](backend/tests/test_proposal_concurrency.py) · [Document rollback](backend/tests/test_s10_rag.py) · [Scoring tests](backend/tests/test_s11_graders.py)
- [React sidecar](frontend/src/components/SidecarCopilot.tsx) · [Stream tests](frontend/src/__tests__/sidecar_stream.test.tsx)
- [Architecture](docs/RFC_001_SENTINEL_OPS.md) · [API contracts](docs/CONTRACTS_API_AND_TOOLS.md) · [Additional 24-case fixture set](experiments/holdout/README.md)

This snapshot includes the embedded console, evaluation code and selected fixtures. Original commit references in the experiment notes describe earlier runs. Deployment workflows, private logs and full development history are omitted. The supplied credentials are local test values. Keep the demo on loopback.
