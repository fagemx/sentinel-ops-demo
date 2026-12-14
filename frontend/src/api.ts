import type {
  ActionProposal,
  AttachmentMeta,
  AuditEntry,
  AuditVerifyResult,
  AuthProviders,
  DevicePolicy,
  EvalReport,
  Incident,
  InvestigationRecord,
  InvestigationStreamParams,
  LLMMode,
  OutboxEvent,
  ProposalDecisionResult,
  Role,
  RunbookChunk,
  SessionState,
  SystemStatus,
  TelemetryOverview,
} from "./types";

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly traceId?: string;

  constructor(status: number, code: string, message: string, traceId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.traceId = traceId;
  }
}

function makeIdempotencyKey(prefix: string): string {
  const rand =
    typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `${prefix}-${rand}`;
}

async function handleJsonResponse<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let code = "HTTP_ERROR";
    let message = `Request failed (${resp.status})`;
    let traceId: string | undefined;
    try {
      const parsed = (await resp.json()) as {
        error?: { code?: string; message?: string; trace_id?: string };
      };
      if (parsed?.error) {
        code = parsed.error.code || code;
        message = parsed.error.message || message;
        traceId = parsed.error.trace_id;
      }
    } catch {
      // Ignore non-JSON error bodies
    }
    throw new ApiError(resp.status, code, message, traceId);
  }
  return (await resp.json()) as T;
}

export class SentinelApiClient {
  private csrfToken = "";

  setCsrfToken(token: string): void {
    this.csrfToken = token;
  }

  getCsrfToken(): string {
    return this.csrfToken;
  }

  private headers(extra: Record<string, string> = {}, isMutation = false): Record<string, string> {
    const base: Record<string, string> = { ...extra };
    if (isMutation && this.csrfToken) {
      base["X-CSRF-Token"] = this.csrfToken;
    }
    return base;
  }

  async getAuthProviders(): Promise<AuthProviders> {
    const resp = await fetch("/api/v1/auth/providers", { credentials: "include" });
    return handleJsonResponse<AuthProviders>(resp);
  }

  async loginWithPassword(username: string, password: string): Promise<SessionState> {
    const resp = await fetch("/api/v1/auth/login", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await handleJsonResponse<SessionState>(resp);
    this.csrfToken = data.csrf_token;
    return data;
  }

  async logout(): Promise<void> {
    const resp = await fetch("/api/v1/auth/logout", {
      method: "POST",
      credentials: "include",
      headers: this.headers({}, true),
    });
    await handleJsonResponse<{ logged_out: boolean }>(resp);
    this.csrfToken = "";
  }

  async switchPersona(persona: Role): Promise<SessionState> {
    const resp = await fetch("/api/v1/auth/persona", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona, tenant_id: "tenant_alpha" }),
    });
    const data = await handleJsonResponse<SessionState>(resp);
    this.csrfToken = data.csrf_token;
    return data;
  }

  async getMe(): Promise<SessionState> {
    const resp = await fetch("/api/v1/auth/me", { credentials: "include" });
    const data = await handleJsonResponse<SessionState>(resp);
    this.csrfToken = data.csrf_token;
    return data;
  }

  async getSystemStatus(): Promise<SystemStatus> {
    const resp = await fetch("/api/v1/system/status", { credentials: "include" });
    return handleJsonResponse<SystemStatus>(resp);
  }

  async switchLlmMode(llmMode: LLMMode): Promise<SystemStatus> {
    const resp = await fetch("/api/v1/system/mode", {
      method: "POST",
      credentials: "include",
      headers: this.headers({ "Content-Type": "application/json" }, true),
      body: JSON.stringify({ llm_mode: llmMode }),
    });
    return handleJsonResponse<SystemStatus>(resp);
  }

  async listIncidents(): Promise<Incident[]> {
    const resp = await fetch("/api/v1/incidents", { credentials: "include" });
    const data = await handleJsonResponse<{ incidents: Incident[] }>(resp);
    return data.incidents;
  }

  async getTelemetryOverview(
    hostId: string | null,
    lookbackMinutes = 180,
    limit = 60,
  ): Promise<TelemetryOverview> {
    const params = new URLSearchParams({
      lookback_minutes: String(lookbackMinutes),
      limit: String(limit),
    });
    if (hostId) {
      params.set("host_id", hostId);
    }
    const resp = await fetch(`/api/v1/telemetry/overview?${params.toString()}`, {
      credentials: "include",
    });
    return handleJsonResponse<TelemetryOverview>(resp);
  }

  async getRunbookChunk(chunkId: string): Promise<RunbookChunk> {
    const resp = await fetch(`/api/v1/runbooks/${encodeURIComponent(chunkId)}`, {
      credentials: "include",
    });
    const data = await handleJsonResponse<{ chunk: RunbookChunk }>(resp);
    return data.chunk;
  }

  async listPolicies(): Promise<DevicePolicy[]> {
    const resp = await fetch("/api/v1/policies", { credentials: "include" });
    const data = await handleJsonResponse<{ policies: DevicePolicy[] }>(resp);
    return data.policies;
  }

  async listOutboxEvents(limit = 50): Promise<OutboxEvent[]> {
    const resp = await fetch(`/api/v1/outbox?limit=${limit}`, { credentials: "include" });
    const data = await handleJsonResponse<{ outbox_events: OutboxEvent[] }>(resp);
    return data.outbox_events;
  }

  async listProposals(incidentId?: string | null): Promise<ActionProposal[]> {
    const params = new URLSearchParams();
    if (incidentId) {
      params.set("incident_id", incidentId);
    }
    const qs = params.toString() ? `?${params.toString()}` : "";
    const resp = await fetch(`/api/v1/proposals${qs}`, { credentials: "include" });
    const data = await handleJsonResponse<{ proposals: ActionProposal[] }>(resp);
    return data.proposals;
  }

  async listInvestigations(incidentId?: string | null): Promise<InvestigationRecord[]> {
    const params = new URLSearchParams();
    if (incidentId) {
      params.set("incident_id", incidentId);
    }
    const qs = params.toString() ? `?${params.toString()}` : "";
    const resp = await fetch(`/api/v1/copilot/investigations${qs}`, { credentials: "include" });
    const data = await handleJsonResponse<{ investigations: InvestigationRecord[] }>(resp);
    return data.investigations;
  }

  async uploadAttachment(file: File): Promise<AttachmentMeta> {
    const formData = new FormData();
    formData.append("file", file);
    const resp = await fetch("/api/v1/copilot/attachments", {
      method: "POST",
      credentials: "include",
      headers: this.headers({}, true),
      body: formData,
    });
    const data = await handleJsonResponse<{ attachment: AttachmentMeta }>(resp);
    return data.attachment;
  }

  async approveProposal(
    proposalId: string,
    decisionReason = "Approved via SentinelOps Console",
    idempotencyKey?: string,
  ): Promise<ProposalDecisionResult> {
    const resp = await fetch(`/api/v1/proposals/${encodeURIComponent(proposalId)}/approve`, {
      method: "POST",
      credentials: "include",
      headers: this.headers(
        {
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey || makeIdempotencyKey(`approve-${proposalId}`),
        },
        true,
      ),
      body: JSON.stringify({ decision_reason: decisionReason }),
    });
    return handleJsonResponse<ProposalDecisionResult>(resp);
  }

  async rejectProposal(
    proposalId: string,
    decisionReason: string,
    idempotencyKey?: string,
  ): Promise<ProposalDecisionResult> {
    const resp = await fetch(`/api/v1/proposals/${encodeURIComponent(proposalId)}/reject`, {
      method: "POST",
      credentials: "include",
      headers: this.headers(
        {
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey || makeIdempotencyKey(`reject-${proposalId}`),
        },
        true,
      ),
      body: JSON.stringify({ decision_reason: decisionReason }),
    });
    return handleJsonResponse<ProposalDecisionResult>(resp);
  }

  async rollbackProposal(
    proposalId: string,
    decisionReason = "Rolled back via SentinelOps Console",
    idempotencyKey?: string,
  ): Promise<ProposalDecisionResult> {
    const resp = await fetch(`/api/v1/proposals/${encodeURIComponent(proposalId)}/rollback`, {
      method: "POST",
      credentials: "include",
      headers: this.headers(
        {
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey || makeIdempotencyKey(`rollback-${proposalId}`),
        },
        true,
      ),
      body: JSON.stringify({ decision_reason: decisionReason }),
    });
    return handleJsonResponse<ProposalDecisionResult>(resp);
  }

  async getAuditLedger(limit = 200): Promise<AuditEntry[]> {
    const resp = await fetch(`/api/v1/audit/ledger?limit=${limit}`, { credentials: "include" });
    const data = await handleJsonResponse<{ entries: AuditEntry[] }>(resp);
    return data.entries;
  }

  async verifyAuditChain(): Promise<AuditVerifyResult> {
    const resp = await fetch("/api/v1/audit/verify", { credentials: "include" });
    return handleJsonResponse<AuditVerifyResult>(resp);
  }

  async getLatestEvalReport(): Promise<EvalReport> {
    const resp = await fetch("/api/v1/evals/latest", { credentials: "include" });
    return handleJsonResponse<EvalReport>(resp);
  }

  async streamInvestigation(
    params: InvestigationStreamParams,
    onEvent: (eventName: string, payload: Record<string, unknown>) => void,
    signal: AbortSignal,
  ): Promise<void> {
    const resp = await fetch("/api/v1/copilot/investigate", {
      method: "POST",
      credentials: "include",
      headers: this.headers({ "Content-Type": "application/json", Accept: "text/event-stream" }, true),
      body: JSON.stringify(params),
      signal,
    });
    if (!resp.ok) {
      await handleJsonResponse(resp);
      return;
    }
    if (!resp.body) {
      throw new ApiError(500, "STREAM_UNSUPPORTED", "Readable stream unavailable in response.");
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    const flushBlocks = () => {
      const parts = buffer.split("\n\n");
      buffer = parts.pop() || "";
      for (const block of parts) {
        if (!block.trim()) continue;
        let eventName = "message";
        const dataLines: string[] = [];
        for (const line of block.split("\n")) {
          if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trim());
          }
        }
        if (dataLines.length > 0) {
          try {
            const parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
            onEvent(eventName, parsed);
          } catch {
            // Skip malformed frame cleanly
          }
        }
      }
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        flushBlocks();
      }
      buffer += decoder.decode();
      flushBlocks();
    } finally {
      reader.releaseLock();
    }
  }
}

export const defaultApiClient = new SentinelApiClient();
