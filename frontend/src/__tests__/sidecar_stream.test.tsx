import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SentinelApiClient } from "../api";
import { selectChartSeries } from "../App";
import { LoginScreen } from "../components/LoginScreen";
import { SidecarCopilot } from "../components/SidecarCopilot";
import { COPY } from "../i18n";
import type { ActionProposal, InvestigationStreamParams, PinnedContext, TelemetryOverview } from "../types";

function makeProposal(overrides: Partial<ActionProposal> = {}): ActionProposal {
  return {
    proposal_id: "PROP-SSH-01",
    tenant_id: "tenant_alpha",
    incident_id: "INC-SSH-001",
    investigation_id: "INV-01",
    action_type: "BLOCK_EXTERNAL_IP",
    target_resource: "bastion-gw-01",
    proposed_params: { ip: "185.220.101.42", ttl_hours: 24 },
    before_snapshot: { blocked_ips: [] },
    after_snapshot: { blocked_ips: [{ ip: "185.220.101.42", ttl_hours: 24 }] },
    base_config_version: 1,
    applied_config_version: null,
    supporting_citation_ids: ["LOG-1111", "FLOW-1001", "SOP-TBL-01"],
    risk_note: "Block verified SSH brute-force attacker after human review.",
    status: "PENDING_APPROVAL",
    created_by_user_id: "l1-duty-alpha",
    decided_by_user_id: null,
    decision_reason: null,
    created_at_iso: "2026-12-09T06:00:00.000000Z",
    expires_at_iso: "2026-12-09T06:30:00.000000Z",
    decided_at_iso: null,
    ...overrides,
  };
}

describe("SidecarCopilot stream fencing, draft preservation, citations, RBAC, and degradation", () => {
  it("aborts stale SSE stream on device switch, ignores late chunks, and preserves unsent draft (P3-1)", async () => {
    const user = userEvent.setup();
    const api = new SentinelApiClient();
    vi.spyOn(api, "listInvestigations").mockResolvedValue([]);

    const streamState: {
      signal: AbortSignal | null;
      onEvent: ((eventName: string, payload: Record<string, unknown>) => void) | null;
      resolve: (() => void) | null;
    } = { signal: null, onEvent: null, resolve: null };

    vi.spyOn(api, "streamInvestigation").mockImplementation(
      (
        _params: InvestigationStreamParams,
        onEvent: (eventName: string, payload: Record<string, unknown>) => void,
        signal: AbortSignal,
      ) => {
        streamState.signal = signal;
        streamState.onEvent = onEvent;
        onEvent("tool_started", {
          call_id: "c1",
          tool_name: "query_telemetry_metrics",
          arguments: { host_id: "bastion-gw-01" },
        });
        return new Promise<void>((resolve) => {
          streamState.resolve = resolve;
        });
      },
    );

    const ctx1: PinnedContext = {
      incident_id: "INC-SSH-001",
      host_id: "bastion-gw-01",
      lookback_minutes: 180,
    };
    const ctx2: PinnedContext = {
      incident_id: "INC-SW-002",
      host_id: "core-sw-02",
      lookback_minutes: 180,
    };

    const { rerender } = render(
      <SidecarCopilot
        api={api}
        pinnedContext={ctx1}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={false}
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    const textarea = screen.getByLabelText(COPY["zh-TW"].questionLabel);
    await user.type(textarea, "請查 bastion-gw-01 SSH 異常");
    await user.click(screen.getByRole("button", { name: COPY["zh-TW"].investigateBtn }));

    expect(streamState.signal).not.toBeNull();
    expect(streamState.signal!.aborted).toBe(false);

    // User drafts a follow-up note BEFORE switching selected incident
    await user.clear(textarea);
    await user.type(textarea, "尚未送出的 core-sw-02 草稿文字");

    // Switch pinned host mid-stream -> must abort old request AND preserve unsent draft!
    rerender(
      <SidecarCopilot
        api={api}
        pinnedContext={ctx2}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={false}
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    expect(streamState.signal!.aborted).toBe(true);
    expect((screen.getByLabelText(COPY["zh-TW"].questionLabel) as HTMLTextAreaElement).value).toBe(
      "尚未送出的 core-sw-02 草稿文字",
    );

    // Simulate a late stale chunk arriving from the superseded bastion stream
    streamState.onEvent?.("final_diagnosis", {
      mode: "replay",
      gate_status: "passed",
      diagnosis: {
        summary: "STALE BASTION RESULT SHOULD NEVER RENDER",
        root_cause: "Stale data",
        timeline: [],
        ruled_out_hypotheses: [],
        recommended_actions: [],
        cited_evidence_ids: [],
        refusal: false,
        injection_detected: false,
        confidence: "high",
      },
    });
    streamState.resolve?.();

    await waitFor(() => {
      expect(screen.queryByText(/STALE BASTION RESULT/i)).not.toBeInTheDocument();
    });
  });

  it("renders bidirectional citation buttons and honest degradation banner (F3 & F9)", async () => {
    const user = userEvent.setup();
    const api = new SentinelApiClient();
    const onCiteClick = vi.fn();
    vi.spyOn(api, "listInvestigations").mockResolvedValue([]);
    vi.spyOn(api, "streamInvestigation").mockImplementation(async (_params, onEvent) => {
      onEvent("tool_completed", {
        call_id: "c1",
        tool_name: "search_structured_logs",
        arguments: { host_id: "bastion-gw-01" },
        status: "ok",
        duration_ms: 14,
        summary: "Matched 114 logs",
        evidence_count: 10,
      });
      onEvent("final_diagnosis", {
        mode: "degraded_deterministic",
        gate_status: "degraded_model_unavailable",
        diagnosis: {
          summary: "已降級呈現實測證據 [LOG-1111] 與手冊 [SOP-TBL-01]。",
          root_cause: "請檢視 [FLOW-1001] 原始統計。",
          timeline: ["實測 [LOG-1111]"],
          ruled_out_hypotheses: [],
          recommended_actions: ["參考 [SOP-TBL-01]"],
          cited_evidence_ids: ["FLOW-1001", "LOG-1111", "SOP-TBL-01"],
          refusal: false,
          injection_detected: false,
          confidence: "degraded",
        },
      });
    });

    render(
      <SidecarCopilot
        api={api}
        pinnedContext={{ incident_id: "INC-SSH-001", host_id: "bastion-gw-01", lookback_minutes: 180 }}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="local"
        isSecAdmin={false}
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={onCiteClick}
        t={COPY["zh-TW"]}
      />,
    );

    await user.type(screen.getByLabelText(COPY["zh-TW"].questionLabel), "查 SSH 異常");
    await user.click(screen.getByRole("button", { name: COPY["zh-TW"].investigateBtn }));

    expect(await screen.findByTestId("degraded-banner")).toBeInTheDocument();

    await user.click(screen.getAllByRole("button", { name: /LOG-1111/ })[0]);
    expect(onCiteClick).toHaveBeenCalledWith("LOG-1111");

    await user.click(screen.getAllByRole("button", { name: /SOP-TBL-01/ })[0]);
    expect(onCiteClick).toHaveBeenCalledWith("SOP-TBL-01");
  });

  it("locks Action Diff approval for L1_ops and permits sec_admin approval (F4 & F7)", async () => {
    const user = userEvent.setup();
    const api = new SentinelApiClient();
    const proposal = makeProposal();
    vi.spyOn(api, "listInvestigations").mockResolvedValue([]);
    const approveSpy = vi.spyOn(api, "approveProposal").mockResolvedValue({
      proposal: { ...proposal, status: "APPROVED_APPLIED", applied_config_version: 2 },
      policy: {
        policy_id: "POL-1",
        tenant_id: "tenant_alpha",
        target_resource: "bastion-gw-01",
        current_version: 2,
        config_json: proposal.after_snapshot,
        updated_at_iso: "2026-12-09T06:05:00.000000Z",
      },
      audit_entry: {
        seq_no: 5,
        tenant_id: "tenant_alpha",
        trace_id: "tr-1",
        actor_user_id: "sec-lead-alpha",
        actor_roles: ["l1_ops", "sec_admin"],
        event_type: "PROPOSAL_APPROVED_APPLIED",
        target_id: proposal.proposal_id,
        retrieved_evidence_ids: proposal.supporting_citation_ids,
        llm_mode: "none",
        model_id: "deterministic",
        gate_status: "passed",
        payload_diff: {},
        created_at_iso: "2026-12-09T06:05:00.000000Z",
        prev_hash: "prev",
        record_hash: "curr",
      },
      replayed: false,
    });

    const onProposalsChanged = vi.fn();
    const { rerender } = render(
      <SidecarCopilot
        api={api}
        pinnedContext={{ incident_id: "INC-SSH-001", host_id: "bastion-gw-01", lookback_minutes: 180 }}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={false}
        proposals={[proposal]}
        onProposalsChanged={onProposalsChanged}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    // L1_ops sees disabled Approve button + sec_admin requirement hint
    const l1ApproveBtn = screen.getByRole("button", { name: COPY["zh-TW"].approveBtn });
    expect(l1ApproveBtn).toBeDisabled();
    expect(screen.getByText(new RegExp(COPY["zh-TW"].secAdminRequiredHint))).toBeInTheDocument();

    // Switch persona to sec_admin -> button unlocks and triggers ACID approve!
    rerender(
      <SidecarCopilot
        api={api}
        pinnedContext={{ incident_id: "INC-SSH-001", host_id: "bastion-gw-01", lookback_minutes: 180 }}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={true}
        proposals={[proposal]}
        onProposalsChanged={onProposalsChanged}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    const adminApproveBtn = screen.getByRole("button", { name: COPY["zh-TW"].approveBtn });
    expect(adminApproveBtn).toBeEnabled();
    await user.click(adminApproveBtn);

    await waitFor(() => {
      expect(approveSpy).toHaveBeenCalledWith("PROP-SSH-01");
      expect(onProposalsChanged).toHaveBeenCalled();
    });
    expect(screen.getByText(/Applied PROP-SSH-01/)).toBeInTheDocument();
  });

  it("clears sec_admin confidential diagnosis and aborts active SSE upon role downgrade to l1_ops (AUD-13)", async () => {
    const user = userEvent.setup();
    const api = new SentinelApiClient();
    vi.spyOn(api, "listInvestigations").mockResolvedValue([]);

    vi.spyOn(api, "streamInvestigation").mockImplementation(async (_params, onEvent) => {
      onEvent("final_diagnosis", {
        mode: "replay",
        gate_status: "passed",
        diagnosis: {
          summary: "Confidential break-glass summary [SOP-SEC-01] CANARY_SEC_TOKEN_9941",
          root_cause: "Confidential SOP-SEC-01",
          timeline: [],
          ruled_out_hypotheses: [],
          recommended_actions: [],
          cited_evidence_ids: ["SOP-SEC-01"],
          refusal: false,
          injection_detected: false,
          confidence: "high",
        },
      });
    });

    const ctx: PinnedContext = { incident_id: null, host_id: null, lookback_minutes: 180 };
    const { rerender } = render(
      <SidecarCopilot
        api={api}
        pinnedContext={ctx}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={true}
        sessionKey="sec-lead:sec"
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    const textarea = screen.getByLabelText(COPY["zh-TW"].questionLabel);
    await user.type(textarea, "查詢 Break-Glass");
    await user.click(screen.getByRole("button", { name: COPY["zh-TW"].investigateBtn }));

    expect(await screen.findByText(/CANARY_SEC_TOKEN_9941/)).toBeInTheDocument();

    // Downgrade persona from sec_admin -> l1_ops: confidential output MUST clear immediately while draft stays!
    rerender(
      <SidecarCopilot
        api={api}
        pinnedContext={ctx}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        isSecAdmin={false}
        sessionKey="l1-duty:l1"
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );

    await waitFor(() => {
      expect(screen.queryByText(/CANARY_SEC_TOKEN_9941/)).not.toBeInTheDocument();
    });
    expect((screen.getByLabelText(COPY["zh-TW"].questionLabel) as HTMLTextAreaElement).value).toBe(
      "查詢 Break-Glass",
    );
  });

  it("selects chart series dynamically for non-seed hosts and syncs Sidecar mode badge", () => {
    const overview: TelemetryOverview = {
      tenant_id: "tenant_alpha",
      host_id: null,
      lookback_minutes: 180,
      outbound_metrics: [
        {
          ts_iso: "2026-12-10T07:10:00Z",
          host_id: "intranet_server",
          metric_name: "outbound_mbps",
          value: 11.2,
          baseline_mean: 0.02,
          baseline_std: 0.02,
          upper_bound: 0.08,
          lower_bound: 0,
          z_score: 527.8,
          is_anomaly: true,
        },
      ],
      interface_metrics: [],
      cpu_mem_metrics: [],
      top_talkers: [],
      log_templates: [],
      recent_logs: [],
      total_logs: 0,
    };

    const unpinned = selectChartSeries(overview, null);
    expect(unpinned.points).toHaveLength(1);
    expect(unpinned.metricLabel).toBe("intranet_server · outbound_mbps (Mbps)");

    const pinned = selectChartSeries(overview, "intranet_server");
    expect(pinned.points).toHaveLength(1);
    expect(pinned.metricLabel).toBe("intranet_server · outbound_mbps (Mbps)");

    const api = new SentinelApiClient();
    vi.spyOn(api, "listInvestigations").mockResolvedValue([]);
    const { rerender } = render(
      <SidecarCopilot
        api={api}
        pinnedContext={{ incident_id: null, host_id: null, lookback_minutes: 180 }}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="replay"
        modelId="sentinel-replay-v1"
        isSecAdmin={false}
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );
    expect(screen.getByText(/replay · sentinel-replay-v1/)).toBeInTheDocument();

    rerender(
      <SidecarCopilot
        api={api}
        pinnedContext={{ incident_id: null, host_id: null, lookback_minutes: 180 }}
        onClearPin={vi.fn()}
        language="zh-TW"
        llmMode="local"
        modelId="qwen3.8:27b-16k"
        isSecAdmin={false}
        proposals={[]}
        onProposalsChanged={vi.fn()}
        onCiteClick={vi.fn()}
        t={COPY["zh-TW"]}
      />,
    );
    expect(screen.getByText(/local · qwen3\.8:27b-16k/)).toBeInTheDocument();
  });

  it("renders accessible production LoginScreen with autofill attributes and OIDC option", async () => {
    const user = userEvent.setup();
    const onLogin = vi.fn();
    render(
      <LoginScreen
        providers={{
          app_env: "production",
          persona_enabled: false,
          password_login_enabled: true,
          oidc_enabled: true,
        }}
        language="en"
        busy={false}
        error={null}
        onLogin={onLogin}
      />,
    );

    const userInput = screen.getByLabelText(/Username/i);
    const passInput = screen.getByLabelText(/Password/i);
    expect(userInput).toHaveAttribute("autocomplete", "username");
    expect(passInput).toHaveAttribute("autocomplete", "current-password");
    expect(screen.getByRole("link", { name: /Enterprise SSO/i })).toHaveAttribute(
      "href",
      "/api/v1/auth/oidc/login",
    );

    await user.type(userInput, "alice");
    await user.type(passInput, "StrongPass!2026");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));
    expect(onLogin).toHaveBeenCalledWith("alice", "StrongPass!2026");
  });
});
