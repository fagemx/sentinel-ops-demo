export type Role = "l1_ops" | "sec_admin";
export type Language = "zh-TW" | "en" | "ja";
export type LLMMode = "replay" | "local" | "cloud";
export type Severity = "INFO" | "WARN" | "ERROR" | "CRITICAL";
export type ProposalStatus =
  | "PENDING_APPROVAL"
  | "APPROVED_APPLIED"
  | "REJECTED"
  | "EXPIRED"
  | "SUPERSEDED"
  | "ROLLED_BACK";

export interface AuthUser {
  user_id: string;
  tenant_id: string;
  roles: Role[];
  session_epoch: number;
}

export interface SessionState {
  user: AuthUser;
  csrf_token: string;
  access_token?: string;
}

export interface AuthProviders {
  app_env: string;
  persona_enabled: boolean;
  password_login_enabled: boolean;
  oidc_enabled: boolean;
}

export interface SystemStatus {
  app_env: string;
  storage_profile: string;
  llm_mode: LLMMode;
  model_id: string;
  allow_cloud_egress: boolean;
  inflight_sse: number;
  inflight_llm: number;
  tenant_id: string;
  correlator_enabled?: boolean;
  actuation_enabled?: boolean;
}

export interface OutboxEvent {
  outbox_id: string;
  tenant_id: string;
  proposal_id: string;
  action_type: string;
  operation: "APPLY" | "ROLLBACK";
  target_resource: string;
  payload_json: Record<string, unknown>;
  status: "PENDING" | "DISPATCHED" | "FAILED_COMPENSATED" | "SKIPPED_LOCAL";
  attempts: number;
  last_error: string | null;
  device_snapshot_json: Record<string, unknown>;
  created_at_iso: string;
  updated_at_iso: string;
}

export interface Incident {
  incident_id: string;
  tenant_id: string;
  title: string;
  summary: string;
  severity: Severity;
  status: string;
  primary_host_id: string;
  affected_hosts: string[];
  alert_count: number;
  anomaly_z_score: number;
  category: string;
  created_at_iso: string;
  updated_at_iso: string;
}

export interface TelemetryPoint {
  ts_iso: string;
  host_id: string;
  metric_name: string;
  value: number;
  baseline_mean: number;
  baseline_std: number;
  upper_bound: number;
  lower_bound: number;
  z_score: number;
  is_anomaly: boolean;
}

export interface NetFlowRecord {
  flow_id: string;
  tenant_id: string;
  ts_iso: string;
  host_id: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  bytes_out: number;
  bytes_in: number;
  packets: number;
  baseline_bytes_out: number;
  z_score: number;
}

export interface LogTemplateStat {
  template_id: string;
  pattern: string;
  count: number;
  sample_log_id: string;
  severity: Severity;
}

export interface LogRecord {
  log_id: string;
  tenant_id: string;
  ts_iso: string;
  host_id: string;
  severity: Severity;
  src_ip: string | null;
  facility: string;
  template_id: string;
  template_pattern: string;
  message: string;
}

export interface TelemetryOverview {
  tenant_id: string;
  host_id: string | null;
  lookback_minutes: number;
  outbound_metrics: TelemetryPoint[];
  interface_metrics: TelemetryPoint[];
  cpu_mem_metrics: TelemetryPoint[];
  top_talkers: NetFlowRecord[];
  log_templates: LogTemplateStat[];
  recent_logs: LogRecord[];
  total_logs: number;
}

export interface RunbookChunk {
  chunk_id: string;
  tenant_id: string;
  doc_id: string;
  doc_title: string;
  section_header: string;
  table_header: string | null;
  language: Language;
  allowed_roles: Role[];
  confidential_on_prem_only: boolean;
  error_codes: string[];
  content: string;
  rrf_score?: number;
}

export interface DevicePolicy {
  policy_id: string;
  tenant_id: string;
  target_resource: string;
  current_version: number;
  config_json: Record<string, unknown>;
  updated_at_iso: string;
}

export interface ActionProposal {
  proposal_id: string;
  tenant_id: string;
  incident_id: string | null;
  investigation_id: string | null;
  action_type: "BLOCK_EXTERNAL_IP" | "ENABLE_DYNAMIC_THRESHOLD" | "CREATE_INCIDENT_TICKET";
  target_resource: string;
  proposed_params: Record<string, unknown>;
  before_snapshot: Record<string, unknown>;
  after_snapshot: Record<string, unknown>;
  base_config_version: number;
  applied_config_version: number | null;
  supporting_citation_ids: string[];
  risk_note: string;
  status: ProposalStatus;
  created_by_user_id: string;
  decided_by_user_id: string | null;
  decision_reason: string | null;
  created_at_iso: string;
  expires_at_iso: string;
  decided_at_iso: string | null;
}

export interface ProposalDecisionResult {
  proposal: ActionProposal;
  policy: DevicePolicy | null;
  audit_entry: AuditEntry;
  replayed: boolean;
}

export interface AuditEntry {
  seq_no: number;
  tenant_id: string;
  trace_id: string;
  actor_user_id: string;
  actor_roles: string[];
  event_type: string;
  target_id: string;
  retrieved_evidence_ids: string[];
  llm_mode: string;
  model_id: string;
  gate_status: string;
  payload_diff: Record<string, unknown>;
  created_at_iso: string;
  prev_hash: string;
  record_hash: string;
}

export interface AuditVerifyResult {
  tenant_id: string;
  chain_valid: boolean;
  checked_count: number;
  broken_seq_no: number | null;
  reason: string | null;
}

export interface DiagnosisOutput {
  summary: string;
  root_cause: string;
  timeline: string[];
  ruled_out_hypotheses: string[];
  recommended_actions: string[];
  cited_evidence_ids: string[];
  refusal: boolean;
  injection_detected: boolean;
  confidence: "high" | "medium" | "low" | "degraded";
}

export interface ToolTraceItem {
  call_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  status: "running" | "ok" | "blocked" | "error";
  duration_ms?: number;
  summary?: string;
  error_code?: string | null;
  evidence_count?: number;
  evidence_ids?: string[];
  proposal_id?: string | null;
}

export interface InvestigationRecord {
  investigation_id: string;
  tenant_id: string;
  incident_id: string | null;
  host_id: string | null;
  user_id: string;
  question: string;
  mode: string;
  model_id: string;
  status: string;
  diagnosis_json: DiagnosisOutput;
  tool_trace_json: ToolTraceItem[];
  evidence_ids: string[];
  created_at_iso: string;
  updated_at_iso: string;
}

export interface AttachmentMeta {
  attachment_id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  width: number;
  height: number;
  sha256_hex: string;
  expires_at_iso: string;
  preview_url: string;
}

export interface EvalCategoryMetric {
  category: string;
  total: number;
  naive_vector_recall: number;
  sentinel_rrf_recall: number;
  faithfulness: number;
  pass_rate: number;
  gate_passed: boolean;
}

export interface EvalReport {
  status: string;
  message?: string;
  generated_at_iso?: string;
  mode?: string;
  summary?: {
    total_cases: number;
    naive_vector_recall: number;
    sentinel_rrf_recall: number;
    faithfulness: number;
    refusal_accuracy: number;
    security_block_rate: number;
    all_gates_passed: boolean;
  } | null;
  categories?: EvalCategoryMetric[];
  cases?: Array<{
    case_id: string;
    category: string;
    question: string;
    passed: boolean;
    naive_hit: boolean;
    hybrid_hit: boolean;
    faithfulness: number;
    notes: string;
  }>;
}

export interface PinnedContext {
  incident_id: string | null;
  host_id: string | null;
  lookback_minutes: number;
  title?: string;
}

export interface InvestigationStreamParams {
  question: string;
  incident_id: string | null;
  host_id: string | null;
  lookback_minutes: number;
  language: Language;
  attachment_id: string | null;
  mode_override?: LLMMode;
}
