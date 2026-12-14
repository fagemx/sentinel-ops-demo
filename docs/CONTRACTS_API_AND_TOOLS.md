# Canon 契約文件：API、四把客觀能力工具、資料庫鎖序與稽核帳本

> **地位：Canon（唯一真相來源）**。前後端實作、測試與審查一律以本契約為準；修改契約須同步更新對應型別與測試。

---

## 1. 認證上下文與信任規則（Zero-Trust Auth Context）

所有 `/api/v1/*`（除 `/health/*` 外）必須經過伺服器端認證中介層解析出不可變 `AuthContext`：

```python
class Role(StrEnum):
    L1_OPS = "l1_ops"           # 可檢視一般監控、發起調查、建立變更提案（不可核准高風險變更，不可讀機密 SOP）
    SEC_ADMIN = "sec_admin"     # 可檢視機密資安手冊、核准／駁回／回滾變更提案、查閱完整稽核帳本

class AuthContext(BaseModel):
    user_id: str
    tenant_id: str              # 唯一租戶真相！嚴禁從 Request Query/Body 或 LLM Tool Call 覆蓋！
    roles: frozenset[Role]
    session_epoch: int          # 登出／撤銷／角色切換時遞增；SSE 輸出 final_diagnosis 前必重驗未失效！
```

### 認證通道與 CSRF / 快取硬規則（RT-03 強化）
1. **通道分離（Channel Binding）**：若請求帶 `Authorization: Bearer <token>`，則完全忽略 Cookie；若使用 Cookie 認證，則**所有非 `GET/HEAD/OPTIONS` 端點**（含 `investigate`、`attachments`、`approve`、`reject`、`rollback`）一律強制驗證 `Origin` 白名單 ＋ **HMAC 綁定 `(user_id, session_id)` 之 `X-CSRF-Token`**。
2. **禁止瀏覽器快取跨角色殘留**：所有 `/api/v1/*` 回應強制附加 `Cache-Control: no-store`。
3. **生產模式 Fail-Closed（RT-01 / RT-03）**：`APP_ENV == "production"` 時禁用測試帳號切換端點，且若 `JWT_SIGNING_KEY`、`CSRF_SECRET_KEY`、`POSTGRES_DSN` 或 `CLICKHOUSE_*_PASSWORD` 仍為開發預設值，啟動直接拒絕並退出。

---

## 2. 客觀能力工具契約（4 Orthogonal Capability Tools — 取代主觀意圖分類）

LLM **僅能看見以下 4 個工具 Schema**。注意：**所有 Schema 均刻意不包含 `tenant_id` 與 `user_roles`**，由宿主執行器在呼叫儲存層時強制焊入。

### Tool 1：`query_telemetry_metrics`（唯讀：查 SNMP 指標與 NetFlow 流量聚合／動態閥值）
```json
{
  "name": "query_telemetry_metrics",
  "description": "查詢指定設備或全網段在近期時間窗內的 CPU/記憶體/掉包率、NetFlow Top-K 異常連線 IP，以及與週期性動態閥值基線的偏離倍數（Z-Score）。",
  "parameters": {
    "type": "object",
    "properties": {
      "host_id": {"type": "string", "pattern": "^[a-zA-Z0-9._-]{1,64}$"},
      "metric_type": {"type": "string", "enum": ["cpu_mem", "interface_drop", "netflow_top_talkers", "outbound_spike"]},
      "lookback_minutes": {"type": "integer", "minimum": 5, "maximum": 4320}
    },
    "required": ["metric_type", "lookback_minutes"],
    "additionalProperties": false
  }
}
```

### Tool 2：`search_structured_logs`（唯讀：查 Drain3 日誌範本統計與原始 Syslog 明細）
```json
{
  "name": "search_structured_logs",
  "description": "透過結構化條件（設備、嚴重度、事件範本類別、來源 IP 或精確關鍵字）查詢 Syslog 事件統計與帶 [LOG-xxx] 編號之原始明細。",
  "parameters": {
    "type": "object",
    "properties": {
      "host_id": {"type": "string", "pattern": "^[a-zA-Z0-9._-]{1,64}$"},
      "severity_min": {"type": "string", "enum": ["INFO", "WARN", "ERROR", "CRITICAL"]},
      "src_ip": {"type": "string", "pattern": "^[0-9a-fA-F:.]{3,45}$"},
      "keyword": {"type": "string", "maxLength": 80},
      "lookback_minutes": {"type": "integer", "minimum": 5, "maximum": 4320},
      "limit": {"type": "integer", "minimum": 1, "maximum": 50}
    },
    "required": ["lookback_minutes"],
    "additionalProperties": false
  }
}
```

### Tool 3：`search_runbook_docs`（唯讀：ACL 前置過濾 ＋ BM25/Vector RRF 混合檢索多語系手冊）
```json
{
  "name": "search_runbook_docs",
  "description": "使用混合檢索（BM25 精確錯誤碼/CVE + 多語系語意向量 RRF 融合）搜尋當前使用者有權限查閱的企業維運 SOP、設備表格手冊與歷史事故檢討報告，回傳 [SOP-xxx] 切片。",
  "parameters": {
    "type": "object",
    "properties": {
      "query": {"type": "string", "minLength": 2, "maxLength": 300},
      "error_code_filter": {"type": "string", "maxLength": 40},
      "top_k": {"type": "integer", "minimum": 1, "maximum": 8}
    },
    "required": ["query"],
    "additionalProperties": false
  }
}
```

### Tool 4：`propose_remediation_action`（唯讀草稿：建立待人工核准之變更預覽單，絕不直接執行！）
```json
{
  "name": "propose_remediation_action",
  "description": "當根因明確且有對應 SOP 依據時，建立一張『待管理員人工核准』的變更預覽單（Diff Card）。此工具不會直接修改任何線上設定。",
  "parameters": {
    "type": "object",
    "properties": {
      "action_type": {"type": "string", "enum": ["BLOCK_EXTERNAL_IP", "ENABLE_DYNAMIC_THRESHOLD", "CREATE_INCIDENT_TICKET"]},
      "target_resource": {"type": "string", "maxLength": 80},
      "proposed_params": {
        "type": "object",
        "description": "依 action_type 強定型：BLOCK_EXTERNAL_IP 傳 {ip, ttl_hours(1..168)}；ENABLE_DYNAMIC_THRESHOLD 傳 {sigma_k(2.0..5.0), min_persist_windows(1..6)}；CREATE_INCIDENT_TICKET 傳 {severity, assignee_group}"
      },
      "supporting_citation_ids": {
        "type": "array",
        "items": {"type": "string", "pattern": "^(LOG|FLOW|SOP)-[A-Z0-9_-]+$"},
        "minItems": 1
      },
      "risk_note": {"type": "string", "maxLength": 300}
    },
    "required": ["action_type", "target_resource", "proposed_params", "supporting_citation_ids", "risk_note"],
    "additionalProperties": false
  }
}
```
> **防自我阻斷（Anti-Self-DoS）硬護欄校驗（RT-02 強化）**：
> 1. 宿主以 Pydantic Discriminated Union 嚴格校驗 `proposed_params`；`BLOCK_EXTERNAL_IP` **僅接受單一主機 IP（`/32` 或 `/128`，嚴禁任意網段 CIDR）**。
> 2. 對 IPv6 先拆解 `.ipv4_mapped` / `.sixtofour` / `.teredo` 與 NAT64 `64:ff9b::/96` 正規化為底層 IP，再驗證 `is_global == True` **且不在 `PROTECTED_NEVER_BLOCK_CIDRS` 保護清單內**（保護清單預設涵蓋：RFC1918 私有網段、Loopback、Link-Local、CGNAT `100.64.0.0/10`、公共根 DNS `1.1.1.1 / 8.8.8.8 / 9.9.9.9`、租戶自家公網 WAN/NAT 出口、IdP/NTP 以及 `CLOUD_LLM_BASE_URL` 動態解析 IP）。
> 3. 對同一 `(tenant_id, incident_id, action_type, target_resource)` 若已存在 `PENDING_APPROVAL` 舊單，新單自動將舊單標為 `SUPERSEDED`，防止重整重問洗版。
> 4. `search_structured_logs` 的 `keyword` 強制走**純字面子字串匹配**（ClickHouse `positionCaseInsensitive` / DuckDB `contains`，嚴禁拼入正則或未跳脫 `LIKE`），`src_ip` 必先過 `ipaddress.ip_address()` 校驗（RT-09）。

---

## 3. 核心 HTTP / SSE API 端點與穩定錯誤碼

| 方法與路徑 | 用途 | 關鍵契約與保護 |
| :--- | :--- | :--- |
| `GET /health/live` & `GET /health/ready` | 存活與就緒探針 | `ready` 實測 OLTP、OLAP 連線與本地檢索器就緒，未就緒回 `503` |
| `GET /api/v1/incidents` | 左側首頁「需要處理的聚合事件卡」清單 | 確定性同源降噪聚合，即使 LLM 關閉仍 100% 秒開 |
| `GET /api/v1/telemetry/overview` | 左側三源圖表（流量＋動態閥值帶＋範本統計＋日誌明細） | 強制綁定 `tenant_id`，分頁 `limit <= 200`，支援點擊 `[LOG-id]` 高亮 |
| `POST /api/v1/copilot/attachments` | 側邊欄上傳報錯截圖 | `<= 5MB`、驗 PNG/JPEG/WEBP Magic Bytes、**解碼前驗長寬 `<= 4096×4096`（總像素 `<= 12M` 防解壓縮炸彈）並剝除 EXIF/文本塊**；表綁定 `(attachment_id, tenant_id, uploader_user_id, expires_at)`（RT-04） |
| `GET /api/v1/copilot/attachments/{id}` | 受保護之截圖預覽讀取 | 驗 `tenant_id` 與所有權（禁公開靜態掛載），附 `CSP: default-src 'none'` 與 `nosniff` |
| `POST /api/v1/copilot/investigate` | 側邊欄發起調查（`text/event-stream` SSE） | **入口先過准入限流（每用戶 `<=2`、每租戶 `<=8`、全局 `<=16`，超額秒回 `429`）**；落庫建 `investigation_id`；出站前必經 `OutboundScrubber` 脫敏且預設 `ALLOW_CLOUD_EGRESS=false`（RT-08, RT-10） |
| `GET /api/v1/copilot/investigations` | F5 重整／跨視窗恢復調查紀錄 | 依 `tenant_id + incident_id` 取回已完成或進行中之調查與引用明細（RT-11） |
| `GET /api/v1/proposals` | F5 重整／`L1_ops -> sec_admin` 交棒讀取提案單 | 依 `tenant_id`（可選 `incident_id`, `status`）拉取待核准 Diff 卡與可回滾紀錄（RT-11） |
| `POST /api/v1/proposals/{id}/approve` | 管理員核准執行變更預覽卡 | **僅限 `SEC_ADMIN`**；驗 `X-CSRF-Token` + `Idempotency-Key`（含 `request_hash`）+ `expires_at` + `base_config_version` |
| `POST /api/v1/proposals/{id}/reject` | 駁回變更預覽卡 | 驗 `X-CSRF-Token`，記錄駁回原因至 `audit_ledger` 與 `signals/papercuts.jsonl` |
| `POST /api/v1/proposals/{id}/rollback` | 一鍵回滾已套用之變更單 | **僅限 `SEC_ADMIN`**；驗 `X-CSRF-Token` + `Idempotency-Key`；**強制檢查 `device_policies.current_version == proposal.applied_config_version`**（若後續已有更新變更則回 `409 ROLLBACK_SUPERSEDED_BY_NEWER_CHANGE`，嚴禁覆寫新設定！RT-06） |
| `GET /api/v1/audit/ledger` & `/verify` | 查閱與全鏈雜湊完整性校驗 | 逐筆重算 `SHA256(prev_hash + canonical_json)`，回報 `chain_valid: bool` |
| `GET /api/v1/evals/latest` | 內建評測面板數據 | 展示 25 題 Golden Eval（Naive Vector vs. Hybrid RRF + Gate）真實跑分對照 |

### 穩定錯誤碼規範（HTTP 500 絕不裸露內部例外訊息）
所有非 2xx 回應統一格式：`{"error": {"code": "STABLE_CODE", "message": "人類可讀安全說明", "trace_id": "uuid"}}`
- `401 AUTH_REQUIRED` / `403 INSUFFICIENT_ROLE` / `403 CSRF_VALIDATION_FAILED`
- `409 VERSION_CONFLICT` / `409 ROLLBACK_SUPERSEDED_BY_NEWER_CHANGE`
- `410 PROPOSAL_EXPIRED`（提案超過 30 分鐘有效期）
- `413 PAYLOAD_TOO_LARGE` / `422 VALIDATION_FAILED` / `422 IMAGE_DIMENSIONS_EXCEEDED` / `422 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH` / `429 RATE_LIMITED`
- `500 INTERNAL_ERROR`（僅回通用訊息 + `trace_id`，詳細堆疊只寫後端結構化 Log）

---

## 4. 資料庫全局鎖序與雜湊鏈帳本規則（Lock Ordering & Audit Chain）

### 4.1 全局唯一有向鎖序（防死鎖與防 `READ COMMITTED` 冪等競態鐵律，RT-05 & RT-07）
凡單一交易內涉及冪等鍵與多表更新，所有程式碼路徑必須嚴格遵守以下順序：
0. **`idempotency_keys`（原子搶佔）**：先執行 `INSERT INTO idempotency_keys(tenant_id, idempotency_key, request_hash, status) VALUES (..., 'IN_PROGRESS') ON CONFLICT DO NOTHING`；若未插入則對該列鎖定讀取，核對 `request_hash == SHA256(method + path + canonical_body)`，已完成者直接原樣重放 `response_json`（避免併發雙擊誤入步驟 2 拿到 `409`）。
1. `incidents`
2. `action_proposals`
3. `device_policies`
4. `audit_ledger`：DDL 強制加 `UNIQUE (tenant_id, seq_no)` 與 `UNIQUE (tenant_id, prev_hash)`；所有寫帳本路徑統一經由 `AuditAppender`（PostgreSQL 取 `pg_advisory_xact_lock(hashtext('audit:' || tenant_id))`；嵌入式 SQLite 取進程內 `asyncio.Lock` ＋ `BEGIN IMMEDIATE` 寫鎖交易）。

### 4.2 稽核帳本單筆確定性雜湊計算公式（跨 DB 零漂移，RT-07）
```text
# 注意：actor_roles 與 retrieved_evidence_ids 必須先轉為 sorted(list[str])！
# created_at_iso 必須以固定格式 UTC 字串 "YYYY-MM-DDTHH:MM:SS.ffffffZ" 原樣持久化於 TEXT 欄位，重算時不依賴 DB TIMESTAMPTZ 轉型！
canonical_payload = JSON.stringify({
  seq_no, tenant_id, trace_id, actor_user_id,
  actor_roles: sorted(actor_roles),
  event_type, target_id,
  retrieved_evidence_ids: sorted(retrieved_evidence_ids),
  llm_mode, model_id, gate_status, payload_diff, created_at_iso
}, sort_keys=True, separators=(',', ':'))

record_hash = SHA256_HEX( f"{prev_hash}|{canonical_payload}" )
# 每個 tenant 第 1 筆紀錄之 prev_hash 固定為 "GENESIS:" + tenant_id
```
