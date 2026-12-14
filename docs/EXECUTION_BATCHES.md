# SentinelOps 分批原子化施工與驗證計畫（Batched Execution Plan）

> **施工紀律（`arch` Mode 1 Step 5）**：
> 每一批次（Batch）必須獨立完成實作、補齊正向＋破壞性負向測試、跑過 `python scripts/check_arch.py` 與對應測試閘門後，獨立建立乾淨的 `git commit`。嚴禁跨多批未驗證一口氣混寫幾千行。

---

## Batch 1：領域核心、契約型別、機械結構測試與雙模儲存底座（Foundation & Data Plane）
- **目標**：建立單向分層骨架（`domain → ports → adapters`），讓嵌入式模式（`DuckDB + SQLite/FTS5 + Local Vector`）與微服務模式（`ClickHouse + PostgreSQL/pgvector`）共用完全一致的 Repository 介面。
- **交付項目**：
  1. `backend/sentinel_ops/domain/`：不可變 `AuthContext`、`Incident`、`TelemetrySummary`、`LogRecord`、`RunbookChunk`、`ActionProposal`、`AuditEntry` 模型與穩定錯誤階層。
  2. `backend/sentinel_ops/ports/`：`TelemetryStore`、`KnowledgeStore`（預留 `RagflowAdapter` 擴充契約）、`StateAndAuditStore`、`ModelProvider` 四大 Protocol。
  3. `backend/sentinel_ops/adapters/`：
     - 遙測引擎：`DuckDBTelemetryStore`（CI 秒跑）與 `ClickHouseTelemetryStore`（含週期性動態閥值 Z-Score 計算與 Drain3 範本聚合）。
     - 狀態與知識庫：RBAC `allowed_roles` **前置過濾（Pre-filtering）** ＋ **BM25 + Dense Vector RRF（`k=60`）混合檢索** ＋ **SHA-256 雜湊鏈稽核帳本**。
  4. **高真實感種子資料產生器（Seed & Docling Fixture Pack）**：
     - 3 個模擬企業故障場景（① SSH 慢速／高速暴力破解 ＋ 異常外傳、② 核心交換器介面掉包與設定漂移、③ 含惡意 Indirect Prompt Injection 字串的髒 Syslog 攻擊測試）。
     - 跨頁錯誤碼 Markdown 表格手冊、機密 `sec_admin` 專屬資安應變 SOP、以及**英／日／繁中多語系設備手冊切片**。
- **必過驗收閘門**：
  - `python scripts/check_arch.py`
  - Hypothesis 屬性測試：隨機竄改 `audit_ledger` 任意位元組 100% 被 `verify_chain()` 抓出；`L1_ops` 查詢任意關鍵字對 `sec_admin` 文件命中數恆為 `0`。

---

## Batch 2：客觀工具執行器、三模 AI Gateway、Runtime 驗收門禁與優雅降級（AI Brain & Safety Gates）
- **目標**：實作借鏡 CNCF `HolmesGPT` 的受控調查迴圈，確保 AI 調用既有深度推理效果，又受硬護欄約束。
- **交付項目**：
  1. `ModelGateway`：`cloud`（OpenAI 相容 + Vision 截圖輸入）、`local`（Ollama / vLLM + `asyncio.Semaphore` 併發保護）、`replay`（確定性黃金錄製重放）三模無縫熱切換。
  2. `CapabilityToolExecutor`：4 把客觀工具執行器（自動焊入 `AuthContext.tenant_id/roles`、硬鎖 72h 時間窗與筆數、封鎖私有／閘道 IP 寫入 `BLOCK_EXTERNAL_IP`）。
  3. `InvestigationOrchestrator`：支援 UI Context Pinning、平行非同步工具取證（`asyncio.gather`）、`max_steps=3` 迴圈護欄、結構化推理（先列時間線與排除之競爭假設，再給根因結論）。
  4. `RuntimeVerificationGate`：引用編號白名單差集驗證、敏感憑證正則脫敏、逾時／斷線／幻覺自動切換 `mode="degraded_deterministic"`。
- **必過驗收閘門**：
  - 負向測試：模擬模型吐出虛構 `[LOG-9999]`、模擬模型超時 `15s`、模擬 Syslog 內嵌越獄指令，驗證 100% 安全攔截與降級、0 筆 HTTP 500。

---

## Batch 3：FastAPI 生產級 API、SSE 即時工具軌跡串流與 ACID 變更核准交易（API & Concurrency）
- **目標**：將編排引擎暴露為受 RBAC、CSRF、冪等鍵與樂觀鎖保護的 REST / SSE 服務。
- **交付項目**：
  1. `/health/live`、`/health/ready`、全域錯誤脫敏中介層（附 `X-Trace-Id`）、`APP_ENV=production` 預設密鑰 Fail-Closed 檢查。
  2. `POST /api/v1/copilot/investigate`（SSE 即時推送工具呼叫步驟膠囊、耗時、引用證據與變更 Diff 卡）與 `POST /api/v1/copilot/attachments`（5MB + Magic Bytes 截圖驗證）。
  3. `POST /api/v1/proposals/{id}/approve`、`reject`、`rollback`：嚴格遵守全局鎖序、驗 `Role.SEC_ADMIN`、`Idempotency-Key`、`expires_at` 與 `base_config_version`，單一交易更新策略並串接雜湊鏈帳本。
- **必過驗收閘門**：
  - 併發測試：10 個並行請求同時核准同一張提案單，僅 1 次生效、帳本無斷鏈無重複；過期或版本衝突回 `410 / 409`。

---

## Batch 4：React + TypeScript 戰情主控台與情境感知 AI 側邊欄雙向連動（Console & Sidecar UI）
- **目標**：打造直追 Zeabur / Datadog Bits AI 的現代化雙欄互動介面。
- **交付項目**：
  1. **頂部全局控制列**：角色視角切換（`L1 值班員` vs `資安主管`）、語系切換（`繁中 / EN / 日本語`）、模型模式狀態燈號（`Cloud / Local On-Prem / Replay`）與稽核鏈完整性徽章。
  2. **左側主舞台**：
     - 「**需要你處理**」同源告警聚合診斷卡（一鍵點「送入側邊欄深查」自動釘選 Context）。
     - 流量趨勢與**動態閥值上下界帶**視覺化圖表、Drain3 日誌範本排行與可高亮定位的原始 Syslog 明細表。
     - 獨立分頁：**防竄改稽核帳本檢視器（一鍵驗鏈）** 與 **25 題 Golden Eval 對照成績單面板**。
  3. **右側內嵌 AI 側邊欄（Sidecar Copilot Drawer）**：
     - 當前釘選設備／時間窗 Context 標籤 ＋ 報錯截圖拖曳上傳區。
     - 即時展開的 **Tool-Call 執行軌跡膠囊**（顯示查詢條件與毫秒耗時）。
     - **雙向高亮引用按鈕**：點擊回答中的 `[LOG-xxx]` / `[SOP-xxx]`，左側自動跳轉並閃爍高亮對應原始列／手冊表格！
     - **Zeabur 式 Action Diff 預覽核准卡**：並排顯示變更前後設定 Diff、風險評估與 `[核准套用]` / `[駁回]` 按鈕（`L1_ops` 視角下核准按鈕反灰鎖定並提示需 `sec_admin` 權限）。
- **必過驗收閘門**：
  - `npm --prefix frontend run check`（TypeScript 嚴格模式 0 錯誤 + 元件串流競態測試）。

---

## Batch 5：25 題黃金評測套件（Golden Eval Suite）與前後端整合驗證（Eval & E2E）
- **目標**：實作 `backend/eval_runner.py`，跑出「純向量 Naive RAG vs. SentinelOps（Hybrid RRF + Contextual Table + Runtime Gate）」在 25 題基準集上的真實量化對照報表。
- **交付項目**：
  1. 完整 25 題鎖定評測集（精確錯誤碼、跨頁表格、多語系手冊、跨源流量+日誌根因、無資料拒答、ACL 越權測試、間接注入測試）。
  2. 自動化 CI 工作流（`.github/workflows/ci.yml`）：每次 Push 自動跑 `check_arch.py` → 後端測試 → 前端檢查 → 25 題 Eval Gate。

---

## Batch 6：完工全量風險分級深審（`arch` Mode 2 P0→P4 Audit + Disprove）與 Docker 一鍵交付演練
- **目標**：由獨立審查代理依 `REVIEW.md` 執行 `full` 等級 P0→P4 靜態深審與反證過濾，修復所有確認缺陷，驗證 `docker compose up --build` 一鍵啟動與 README 展示文件定稿。
