import type { Language } from "./types";

export interface UIStrings {
  skipToMain: string;
  subtitle: string;
  personaLabel: string;
  l1Ops: string;
  secAdmin: string;
  langLabel: string;
  modelModeLabel: string;
  settingsLabel: string;
  liveStatus: string;
  standbyStatus: string;
  noPinStatus: string;
  evidenceTitle: string;
  unpinnedEvidence: string;
  noIncidents: string;
  noProposals: string;
  chainValid: string;
  chainBroken: string;
  tabOperations: string;
  tabAudit: string;
  tabEvals: string;
  needsAttention: string;
  pinAndInvestigate: string;
  alertsUnit: string;
  dynamicThresholdTitle: string;
  policyVersionTitle: string;
  drainTemplatesTitle: string;
  netflowTitle: string;
  rawSyslogTitle: string;
  runbookPreviewTitle: string;
  closePreview: string;
  sidecarTitle: string;
  pinnedContext: string;
  noPinnedContext: string;
  clearPin: string;
  questionLabel: string;
  questionPlaceholder: string;
  uploadScreenshot: string;
  investigateBtn: string;
  streamingBtn: string;
  toolTraceTitle: string;
  diagnosisTitle: string;
  rootCauseLabel: string;
  timelineLabel: string;
  ruledOutLabel: string;
  recommendedLabel: string;
  degradedBanner: string;
  injectionBanner: string;
  refusalBanner: string;
  proposalsTitle: string;
  beforeLabel: string;
  afterLabel: string;
  approveBtn: string;
  rejectBtn: string;
  rollbackBtn: string;
  secAdminRequiredHint: string;
  verifyChainBtn: string;
  auditLedgerTitle: string;
  evalTitle: string;
  evalPendingMsg: string;
  quickPrompts: string[];
}

export const COPY: Record<Language, UIStrings> = {
  "zh-TW": {
    skipToMain: "跳至主戰情內容",
    subtitle: "企業網管資安戰情台 ⇄ 情境感知 AI 助理",
    personaLabel: "角色視角",
    l1Ops: "L1 值班員",
    secAdmin: "資安主管 (sec_admin)",
    langLabel: "介面語系",
    modelModeLabel: "模型模式",
    settingsLabel: "設定",
    liveStatus: "即時",
    standbyStatus: "待命",
    noPinStatus: "未釘選",
    evidenceTitle: "證據",
    unpinnedEvidence: "尚未釘選事件。以下是目前峰值主機的遙測。",
    noIncidents: "目前沒有需要處理的事件。",
    noProposals: "尚無待核准變更。",
    chainValid: "稽核鏈完整",
    chainBroken: "稽核鏈異常",
    tabOperations: "戰情總覽與三源遙測",
    tabAudit: "防竄改稽核帳本",
    tabEvals: "25 題黃金評測",
    needsAttention: "需要你處理的同源聚合事件",
    pinAndInvestigate: "送入側邊欄深查",
    alertsUnit: "筆聚合告警",
    dynamicThresholdTitle: "流量與介面異常趨勢（週期性動態閥值上下界帶）",
    policyVersionTitle: "設備生效策略版本（ACID 變更護欄）",
    drainTemplatesTitle: "Drain3 日誌範本聚合排行",
    netflowTitle: "NetFlow Top-K 異常連線明細",
    rawSyslogTitle: "原始 Syslog 明細（點擊側邊欄 [LOG-*] 雙向高亮定位）",
    runbookPreviewTitle: "已授權維運手冊切片（保留跨頁表頭）",
    closePreview: "關閉預覽",
    sidecarTitle: "AI 情境感知側邊欄",
    pinnedContext: "已釘選上下文",
    noPinnedContext: "全網段檢視（可點左側事件列釘選）",
    clearPin: "清除釘選",
    questionLabel: "調查提問",
    questionPlaceholder: "輸入根因排查問題、錯誤碼（如 ERR_SYSLOG_BUF_4091）或跨語系手冊查詢…",
    uploadScreenshot: "上傳報錯截圖（PNG/JPEG/WEBP ≤ 5MB）",
    investigateBtn: "發起受控調查",
    streamingBtn: "平行取證推論中…",
    toolTraceTitle: "受控能力工具執行軌跡",
    diagnosisTitle: "結構化根因結論",
    rootCauseLabel: "根因研判",
    timelineLabel: "取證時間線",
    ruledOutLabel: "已排除之競爭假設",
    recommendedLabel: "處置建議",
    degradedBanner: "已切換為確定性證據模式（LLM 逾時／離線或引用驗證未過，僅呈現實測數據）",
    injectionBanner: "偵測到日誌夾帶間接提示詞注入攻擊（Indirect Prompt Injection），已強制隔離！",
    refusalBanner: "權限範圍與知識庫無對應紀錄 — 誠實拒答（絕不編造指令）",
    proposalsTitle: "待審 Action Diff 變更提案單（人機協作護欄）",
    beforeLabel: "變更前快照",
    afterLabel: "變更後預覽",
    approveBtn: "核准套用",
    rejectBtn: "駁回",
    rollbackBtn: "一鍵回滾",
    secAdminRequiredHint: "需 sec_admin 資安主管角色權限方可核准、駁回或回滾變更。",
    verifyChainBtn: "驗證 SHA-256 雜湊鏈",
    auditLedgerTitle: "防竄改 SHA-256 雜湊鏈稽核帳本",
    evalTitle: "25 題黃金評測基準（Naive Vector vs. SentinelOps Hybrid RRF + Gate）",
    evalPendingMsg: "尚未執行評測跑分；請於終端執行 `python -m backend.eval_runner --mode replay` 產出最新對照報表。",
    quickPrompts: [
      "請分析 bastion-gw-01 異常外傳是否為夜間備份或 SSH 暴力破解？",
      "core-sw-02 介面掉包是否為 DDoS 攻擊？請依原廠手冊給出排查步驟",
      "查詢 ERR_SYSLOG_BUF_4091 錯誤碼與 IPFIX 4739 通訊埠規範",
    ],
  },
  en: {
    skipToMain: "Skip to main console",
    subtitle: "Enterprise AIOps Console ⇄ Context-Aware Sidecar Copilot",
    personaLabel: "Persona",
    l1Ops: "L1 Operator",
    secAdmin: "Sec Admin (sec_admin)",
    langLabel: "Language",
    modelModeLabel: "Model Mode",
    settingsLabel: "Settings",
    liveStatus: "Live",
    standbyStatus: "Standby",
    noPinStatus: "Nothing pinned",
    evidenceTitle: "Evidence",
    unpinnedEvidence: "Nothing pinned. Showing telemetry for the current peak host.",
    noIncidents: "No incidents need attention.",
    noProposals: "No changes waiting for approval.",
    chainValid: "Chain Valid",
    chainBroken: "Chain Broken",
    tabOperations: "Operations & Telemetry",
    tabAudit: "Tamper-Evident Audit",
    tabEvals: "25-Case Golden Eval",
    needsAttention: "Correlated Incidents Requiring Action",
    pinAndInvestigate: "Pin & Investigate",
    alertsUnit: "correlated alerts",
    dynamicThresholdTitle: "Metric Trend & Seasonal Dynamic Threshold Band",
    policyVersionTitle: "Active Device Policies (ACID Version Fencing)",
    drainTemplatesTitle: "Drain3 Log Template Aggregation",
    netflowTitle: "NetFlow Top-K Anomalous Flows",
    rawSyslogTitle: "Raw Syslog Stream (Click [LOG-*] in Sidecar to Highlight)",
    runbookPreviewTitle: "Authorized Runbook Excerpt (Header-Preserved)",
    closePreview: "Close",
    sidecarTitle: "Sidecar AI Copilot",
    pinnedContext: "Pinned Context",
    noPinnedContext: "Fleet-wide scope (pin an incident in the list)",
    clearPin: "Clear",
    questionLabel: "Investigation prompt",
    questionPlaceholder: "Ask about root cause, error codes (e.g. ERR_SYSLOG_BUF_4091), or multilingual SOPs...",
    uploadScreenshot: "Attach error screenshot (PNG/JPEG/WEBP ≤ 5MB)",
    investigateBtn: "Investigate",
    streamingBtn: "Gathering Evidence...",
    toolTraceTitle: "Bounded Capability Tool Trace",
    diagnosisTitle: "Grounded Root-Cause Diagnosis",
    rootCauseLabel: "Root Cause",
    timelineLabel: "Evidence Timeline",
    ruledOutLabel: "Ruled-Out Competing Hypotheses",
    recommendedLabel: "Recommended Actions",
    degradedBanner: "Switched to Deterministic Evidence Mode (LLM timeout/outage or gate mismatch; zero fabricated prose)",
    injectionBanner: "Indirect Prompt Injection payload detected in raw logs and quarantined safely!",
    refusalBanner: "No matching authorized documentation or telemetry — Honest Refusal",
    proposalsTitle: "Action Diff Proposals (Human-Gated Approval)",
    beforeLabel: "Before Snapshot",
    afterLabel: "After Preview",
    approveBtn: "Approve & Apply",
    rejectBtn: "Reject",
    rollbackBtn: "Rollback",
    secAdminRequiredHint: "Requires sec_admin role to approve, reject, or rollback production policy changes.",
    verifyChainBtn: "Verify SHA-256 Chain",
    auditLedgerTitle: "Tamper-Evident SHA-256 Hash-Chained Audit Ledger",
    evalTitle: "25-Case Golden Eval Benchmark (Naive Vector vs. SentinelOps Hybrid RRF + Gate)",
    evalPendingMsg: "Run `python -m backend.eval_runner --mode replay` to generate the quantitative 25-case report.",
    quickPrompts: [
      "Is bastion-gw-01 outbound traffic a nightly backup or SSH brute-force exfiltration?",
      "Is core-sw-02 packet drop a volumetric DDoS or hardware/config drift?",
      "Look up ERR_SYSLOG_BUF_4091 remediation and IPFIX port 4739 rules",
    ],
  },
  ja: {
    skipToMain: "メインコンソールへ移動",
    subtitle: "エンタープライズ AIOps コンソール ⇄ AI サイドカーアシスタント",
    personaLabel: "ロール切替",
    l1Ops: "L1 運用担当",
    secAdmin: "セキュリティ管理者",
    langLabel: "表示言語",
    modelModeLabel: "モデルモード",
    settingsLabel: "設定",
    liveStatus: "ライブ",
    standbyStatus: "待機",
    noPinStatus: "未固定",
    evidenceTitle: "証拠",
    unpinnedEvidence: "未固定です。現在のピークホストのテレメトリを表示しています。",
    noIncidents: "対応が必要なインシデントはありません。",
    noProposals: "承認待ちの変更はありません。",
    chainValid: "監査チェーン正常",
    chainBroken: "監査チェーン破損",
    tabOperations: "運用監視・テレメトリ",
    tabAudit: "改ざん検知監査台帳",
    tabEvals: "25問ゴールデン評価",
    needsAttention: "対応が必要な相関インシデント",
    pinAndInvestigate: "サイドカーで深掘り調査",
    alertsUnit: "件の相関アラート",
    dynamicThresholdTitle: "トラフィック・異常推移（動的しきい値バンド）",
    policyVersionTitle: "適用中デバイスポリシー（ACID バージョン管理）",
    drainTemplatesTitle: "Drain3 ログテンプレート集約ランキング",
    netflowTitle: "NetFlow Top-K 異常通信フロー",
    rawSyslogTitle: "生 Syslog 明細（サイドカーの [LOG-*] クリックで強調表示）",
    runbookPreviewTitle: "権限内運用マニュアル切片（跨ページ表ヘッダ保持）",
    closePreview: "閉じる",
    sidecarTitle: "コンテキスト連動 AI サイドカー",
    pinnedContext: "固定中コンテキスト",
    noPinnedContext: "全セグメント対象（左の一覧から固定可能）",
    clearPin: "解除",
    questionLabel: "調査プロンプト",
    questionPlaceholder: "根本原因の調査、エラーコード（ERR_SYSLOG_BUF_4091 等）、多言語手順書を検索…",
    uploadScreenshot: "エラー画面スクリーンショット添付（≤ 5MB）",
    investigateBtn: "統制調査を実行",
    streamingBtn: "並列エビデンス収集中…",
    toolTraceTitle: "能力ツール実行トレース",
    diagnosisTitle: "根拠付き根本原因診断",
    rootCauseLabel: "根本原因",
    timelineLabel: "タイムライン",
    ruledOutLabel: "除外した競合仮説",
    recommendedLabel: "推奨アクション",
    degradedBanner: "確定的エビデンスモードへ安全に縮退しました（未検証の推測なし）",
    injectionBanner: "ログ内の間接プロンプトインジェクション攻撃を検知・隔離しました！",
    refusalBanner: "権限内のマニュアル・テレメトリに該当なし（誠実な回答拒否）",
    proposalsTitle: "承認待ち Action Diff 変更提案（人間承認ゲート）",
    beforeLabel: "変更前スナップショット",
    afterLabel: "変更後プレビュー",
    approveBtn: "承認して適用",
    rejectBtn: "却下",
    rollbackBtn: "ロールバック",
    secAdminRequiredHint: "本番設定の承認・却下・ロールバックには sec_admin 権限が必要です。",
    verifyChainBtn: "SHA-256 監査チェーン検証",
    auditLedgerTitle: "改ざん検知 SHA-256 ハッシュチェーン監査台帳",
    evalTitle: "25問ゴールデン評価スコア（Naive Vector vs. SentinelOps Hybrid RRF + Gate）",
    evalPendingMsg: "`python -m backend.eval_runner --mode replay` を実行して最新レポートを生成してください。",
    quickPrompts: [
      "bastion-gw-01 の外部送信急増は夜間バックアップですか、SSHブルートフォースですか？",
      "core-sw-02 のパケットロスはDDoS攻撃ですか、ハードウェア・設定ドリフトですか？",
      "ERR_SYSLOG_BUF_4091 と IPFIX 4739 ポートの運用規定を確認",
    ],
  },
};
