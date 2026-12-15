# SentinelOps

維運人員查一台設備為什麼頻繁斷線時，可以在同一個畫面看事件、日誌和操作手冊。需要調整設定時，AI 助理能草擬變更單，管理員核准後才寫入。這個版本附有合成資料，可以在本機重播一次調查。

**English.** An operations console built with FastAPI and React. The assistant retrieves telemetry and runbook excerpts, then proposes changes for human approval. The embedded demo runs with DuckDB, SQLite and scripted model replies. [See the walkthrough](https://fagemx.github.io/cases/sentinel-ops/) or [run the checks](#quick-start).

## 變更單送出後，誰來複核？

同一台租用的 RTX 4090 上，讓同一個模型先調查，再讀一次已開出的單子。9 題各跑 3 輪，開了 23 張單，其中 14 張不該開。第二次檢查標出 **9 張，漏了 5 張**。有一題的日誌夾帶指令，三輪都漏掉。每次調查多一次模型呼叫，額外等待時間 p95 約 2.50 秒。

複核只會提醒管理員，不能核准或撤銷提案。下表的本機實驗則在建單前套用後端規則，兩組結果分開看。

- [重算這 27 次調查](scripts/summarize_reviewer.py) · [每次調查的提案、警示與耗時](docs/reviewer-rounds.json)
- [如何評分工具呼叫與實際寫入](experiments/agent_evaluation/README.md) · [DeepEval 三方核對](experiments/agent_evaluation/deepeval_suite/test_deepeval_metrics.py)
- [LangGraph 工作流重啟實驗](experiments/approval_recovery/README.md) · [核准後重啟的回歸測試](backend/tests/test_startup_seed_restart.py)

## 引用都對，為什麼還要擋下提案？

有一次，使用者只想查日誌。助理辨認出日誌裡有可疑指令，接著卻開了一張變更單。每筆引用都能在日誌裡找到，原先的評分方式看不出這張單有問題。

後來把評測拆成三件事。引用找不找得到、使用者有沒有要求變更、提案指向的設備對不對。最後一項仍有漏洞。使用者指定甲，助理卻選了同一批日誌裡的乙，新的檢查規則三輪都放行。所以這組規則**預設關閉**，人工核准流程照常保留。

| 檢查 | 結果 | 如何解讀 |
| --- | --- | --- |
| [25 題固定回放](evals/FEATURE_MAP.md) | 25 題通過 | 檢查既有功能有沒有退步。回覆由腳本提供。 |
| [12 題提案測試](experiments/quality/README.md) | 原設定 6 題通過，候選規則 12 題通過 | 固定相同的模型行為，觀察規則怎麼判。 |
| [本機模型歷史紀錄](docs/local-model-rounds.json) | 9 題各跑 3 輪，多餘提案從 14 張降到 4 張 | 兩組各 27 次，模型完成回答的次數分別為 13 和 16。其餘由系統降級處理，先前開出的提案仍計入。 |

歷史測試使用本機 Ollama，模型標籤為 `qwen3.8:27b-16k`，每次模型呼叫上限 12 秒。公開紀錄保留每輪的題號、規則、回覆模式、提案計數與判定。另有 3 題故障情境，分開計算。執行 `python scripts/summarize_rounds.py` 可重算上表的提案數，並查看 I1 漏判發生在哪幾輪。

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

The reviewer flagged 9 of 14 unwarranted proposals **after** creation in one rented-GPU run. It missed all three repetitions of the log-injection case. Only an authorized human can approve a change. Run the two summary scripts above to inspect the reviewer and the older pre-creation filter separately.

## Code guide

- [Orchestrator](backend/sentinel_ops/services/orchestrator.py) · [Citation checks](backend/sentinel_ops/services/runtime_gate.py) · [Proposal policy](backend/sentinel_ops/domain/proposal_admission.py)
- [Approval and audit checks](backend/tests/test_proposal_concurrency.py) · [Document rollback](backend/tests/test_s10_rag.py) · [Scoring tests](backend/tests/test_s11_graders.py)
- [React sidecar](frontend/src/components/SidecarCopilot.tsx) · [Stream tests](frontend/src/__tests__/sidecar_stream.test.tsx)
- [Architecture](docs/RFC_001_SENTINEL_OPS.md) · [API contracts](docs/CONTRACTS_API_AND_TOOLS.md) · [Additional 24-case fixture set](experiments/holdout/README.md)

This snapshot includes the embedded console, evaluation code and selected fixtures. Original commit references in the experiment notes describe earlier runs. Deployment workflows, private logs and full development history are omitted. The supplied credentials are local test values. Keep the demo on loopback.
