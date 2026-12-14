import { useEffect, useId, useRef, useState } from "react";
import type { SentinelApiClient } from "../api";
import { ApiError } from "../api";
import type { UIStrings } from "../i18n";
import type {
  ActionProposal,
  AttachmentMeta,
  DiagnosisOutput,
  Language,
  LLMMode,
  OutboxEvent,
  PinnedContext,
  ToolTraceItem,
} from "../types";
import { ActionDiffCard } from "./ActionDiffCard";
import { CitationText } from "./CitationText";

interface SidecarCopilotProps {
  api: SentinelApiClient;
  pinnedContext: PinnedContext;
  onClearPin: () => void;
  language: Language;
  llmMode: LLMMode;
  modelId?: string;
  quickPrompts?: string[];
  isSecAdmin: boolean;
  sessionKey?: string;
  proposals: ActionProposal[];
  outboxEvents?: OutboxEvent[];
  onProposalsChanged: () => void;
  onCiteClick: (citationId: string) => void;
  t: UIStrings;
}

export function SidecarCopilot({
  api,
  pinnedContext,
  onClearPin,
  language,
  llmMode,
  modelId,
  quickPrompts,
  isSecAdmin,
  sessionKey = "",
  proposals,
  outboxEvents = [],
  onProposalsChanged,
  onCiteClick,
  t,
}: SidecarCopilotProps) {
  // Draft state is strictly isolated from context switches so unsent user text is NEVER wiped (P3-1)
  const [draft, setDraft] = useState("");
  const [attachment, setAttachment] = useState<AttachmentMeta | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);

  const [streaming, setStreaming] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [activeMode, setActiveMode] = useState<string>(llmMode);
  const [gateStatus, setGateStatus] = useState<string | null>(null);
  const [toolTraces, setToolTraces] = useState<ToolTraceItem[]>([]);
  const [diagnosis, setDiagnosis] = useState<DiagnosisOutput | null>(null);
  const [liveProposals, setLiveProposals] = useState<ActionProposal[]>([]);
  const [busyProposalId, setBusyProposalId] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const activeRequestIdRef = useRef<number>(0);
  const promptInputId = useId();
  const fileInputId = useId();

  useEffect(() => {
    if (!streaming && !diagnosis) {
      setActiveMode(llmMode);
    }
  }, [llmMode, streaming, diagnosis]);

  // P3-1 / AUD-13 Stream Fencing & Role-Downgrade Clearing:
  // Switching selected device/incident OR persona/user immediately aborts stale SSE,
  // drops late chunks, and clears privileged diagnosis/toolTraces/attachment WITHOUT wiping `draft`.
  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    activeRequestIdRef.current += 1;
    const hydrationReqId = activeRequestIdRef.current;

    setStreaming(false);
    setStreamError(null);
    setActionMessage(null);
    setAttachment(null);
    setUploadError(null);
    setLiveProposals([]);
    setToolTraces([]);
    setDiagnosis(null);
    setGateStatus(null);

    if (pinnedContext.incident_id) {
      api
        .listInvestigations(pinnedContext.incident_id)
        .then((records) => {
          if (hydrationReqId !== activeRequestIdRef.current) return;
          const latest = records[0];
          if (latest && latest.diagnosis_json && latest.diagnosis_json.summary) {
            setActiveMode(latest.mode);
            setToolTraces(latest.tool_trace_json || []);
            setDiagnosis(latest.diagnosis_json);
            setGateStatus(latest.status === "DEGRADED" ? "degraded_deterministic" : "passed");
          }
        })
        .catch(() => {
          // Ignore hydration errors silently; user can start a fresh investigation
        });
    }

    return () => {
      abortRef.current?.abort();
    };
  }, [api, pinnedContext.incident_id, pinnedContext.host_id, isSecAdmin, sessionKey]);

  const handleFileSelect = async (file: File | null) => {
    if (!file) return;
    setUploadError(null);
    setUploading(true);
    try {
      const uploaded = await api.uploadAttachment(file);
      setAttachment(uploaded);
    } catch (err) {
      if (err instanceof ApiError) {
        setUploadError(`[${err.code}] ${err.message}`);
      } else {
        setUploadError("Screenshot upload failed.");
      }
    } finally {
      setUploading(false);
    }
  };

  const runInvestigation = async (questionText: string) => {
    const cleanQ = questionText.trim();
    if (cleanQ.length < 2) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    activeRequestIdRef.current += 1;
    const requestId = activeRequestIdRef.current;

    setStreaming(true);
    setStreamError(null);
    setActionMessage(null);
    setToolTraces([]);
    setDiagnosis(null);
    setGateStatus(null);
    setActiveMode(llmMode);

    try {
      await api.streamInvestigation(
        {
          question: cleanQ,
          incident_id: pinnedContext.incident_id,
          host_id: pinnedContext.host_id,
          lookback_minutes: pinnedContext.lookback_minutes,
          language,
          attachment_id: attachment?.attachment_id ?? null,
        },
        (eventName, payload) => {
          // Strict request_id fencing (P3-1): ignore any event from superseded/aborted streams!
          if (requestId !== activeRequestIdRef.current) return;

          if (eventName === "tool_started") {
            const callId = String(payload.call_id || Math.random());
            setToolTraces((prev) => [
              ...prev,
              {
                call_id: callId,
                tool_name: String(payload.tool_name || "tool"),
                arguments: (payload.arguments as Record<string, unknown>) || {},
                status: "running",
              },
            ]);
          } else if (eventName === "tool_completed") {
            const callId = String(payload.call_id || "");
            setToolTraces((prev) => {
              const exists = prev.some((item) => item.call_id === callId);
              const updated: ToolTraceItem = {
                call_id: callId,
                tool_name: String(payload.tool_name || "tool"),
                arguments: (payload.arguments as Record<string, unknown>) || {},
                status: (payload.status as ToolTraceItem["status"]) || "ok",
                duration_ms: Number(payload.duration_ms ?? 0),
                summary: String(payload.summary || ""),
                error_code: (payload.error_code as string | null) ?? null,
                evidence_count: Number(payload.evidence_count ?? 0),
                evidence_ids: (payload.evidence_ids as string[]) || [],
                proposal_id: (payload.proposal_id as string | null) ?? null,
              };
              if (!exists) return [...prev, updated];
              return prev.map((item) => (item.call_id === callId ? updated : item));
            });
          } else if (eventName === "proposal_created") {
            const prop = payload as unknown as ActionProposal;
            setLiveProposals((prev) => [
              prop,
              ...prev.filter((p) => p.proposal_id !== prop.proposal_id),
            ]);
            onProposalsChanged();
          } else if (eventName === "gate_checked") {
            setGateStatus(String(payload.gate_status || "passed"));
            setActiveMode(String(payload.mode || llmMode));
          } else if (eventName === "final_diagnosis") {
            setActiveMode(String(payload.mode || llmMode));
            setGateStatus(String(payload.gate_status || "passed"));
            if (payload.diagnosis) {
              setDiagnosis(payload.diagnosis as DiagnosisOutput);
            }
            if (Array.isArray(payload.proposals)) {
              const emitted = payload.proposals as ActionProposal[];
              setLiveProposals((prev) => {
                const map = new Map<string, ActionProposal>();
                for (const p of [...emitted, ...prev]) map.set(p.proposal_id, p);
                return [...map.values()];
              });
            }
            onProposalsChanged();
          } else if (eventName === "error") {
            setStreamError(`[${String(payload.code || "ERROR")}] ${String(payload.message || "Stream error")}`);
          }
        },
        controller.signal,
      );
    } catch (err) {
      if (requestId !== activeRequestIdRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError) {
        setStreamError(`[${err.code}] ${err.message}`);
      } else {
        setStreamError("Unable to reach investigation stream.");
      }
    } finally {
      if (requestId === activeRequestIdRef.current) {
        setStreaming(false);
      }
    }
  };

  const handleApprove = async (proposalId: string) => {
    setBusyProposalId(proposalId);
    setActionMessage(null);
    try {
      const res = await api.approveProposal(proposalId);
      setActionMessage(
        `✓ Applied ${res.proposal.proposal_id} → ${res.proposal.target_resource} v${res.policy?.current_version ?? "?"} (Audit #${res.audit_entry.seq_no})`,
      );
      onProposalsChanged();
    } catch (err) {
      setActionMessage(err instanceof ApiError ? `✕ [${err.code}] ${err.message}` : "Approval failed.");
    } finally {
      setBusyProposalId(null);
    }
  };

  const handleReject = async (proposalId: string, reason: string) => {
    setBusyProposalId(proposalId);
    setActionMessage(null);
    try {
      const res = await api.rejectProposal(proposalId, reason);
      setActionMessage(`Rejected ${res.proposal.proposal_id} (Audit #${res.audit_entry.seq_no})`);
      onProposalsChanged();
    } catch (err) {
      setActionMessage(err instanceof ApiError ? `✕ [${err.code}] ${err.message}` : "Reject failed.");
    } finally {
      setBusyProposalId(null);
    }
  };

  const handleRollback = async (proposalId: string) => {
    setBusyProposalId(proposalId);
    setActionMessage(null);
    try {
      const res = await api.rollbackProposal(proposalId);
      setActionMessage(
        `↺ Rolled back ${res.proposal.proposal_id} → v${res.policy?.current_version ?? "?"} (Audit #${res.audit_entry.seq_no})`,
      );
      onProposalsChanged();
    } catch (err) {
      setActionMessage(err instanceof ApiError ? `✕ [${err.code}] ${err.message}` : "Rollback failed.");
    } finally {
      setBusyProposalId(null);
    }
  };

  // Merge live proposals + server-persisted proposals deduplicated by proposal_id
  const mergedProposals = (() => {
    const map = new Map<string, ActionProposal>();
    for (const p of proposals) map.set(p.proposal_id, p);
    for (const p of liveProposals) {
      if (!map.has(p.proposal_id)) map.set(p.proposal_id, p);
    }
    return [...map.values()].filter(
      (p) => !pinnedContext.incident_id || p.incident_id === pinnedContext.incident_id || !p.incident_id,
    );
  })();

  const isDegraded =
    activeMode === "degraded_deterministic" || diagnosis?.confidence === "degraded";

  return (
    <aside className="sidecar-drawer" aria-label={t.sidecarTitle}>
      <div className="sidecar-header">
        <h2>{t.sidecarTitle}</h2>
        <span className={`badge ${isDegraded ? "badge-warn" : "badge-neutral"}`}>
          {modelId && activeMode === llmMode && !isDegraded ? `${activeMode} · ${modelId}` : activeMode}
        </span>
      </div>

      {/* Pinned Context Pill Bar */}
      <div className="context-pin-bar" data-testid="pinned-context-bar">
        <span className="tiny muted">{t.pinnedContext}:</span>
        {pinnedContext.incident_id || pinnedContext.host_id ? (
          <div className="pill-row">
            {pinnedContext.incident_id ? (
              <span className="badge badge-critical">{pinnedContext.incident_id}</span>
            ) : null}
            {pinnedContext.host_id ? (
              <span className="badge badge-neutral mono">{pinnedContext.host_id}</span>
            ) : null}
            <span className="badge badge-neutral">{pinnedContext.lookback_minutes}m</span>
            <button type="button" className="btn-link tiny" onClick={onClearPin}>
              {t.clearPin}
            </button>
          </div>
        ) : (
          <span className="small muted">{t.noPinnedContext}</span>
        )}
      </div>

      {/* Prompt & Screenshot Upload Form */}
      <form
        className="sidecar-form"
        onSubmit={(e) => {
          e.preventDefault();
          void runInvestigation(draft);
        }}
      >
        <label htmlFor={promptInputId} className="field-label">
          {t.questionLabel}
        </label>
        <textarea
          id={promptInputId}
          rows={3}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={t.questionPlaceholder}
          className="prompt-textarea"
        />

        <div className="quick-prompts">
          {(quickPrompts && quickPrompts.length > 0 ? quickPrompts : t.quickPrompts).map((qp, idx) => (
            <button
              key={idx}
              type="button"
              className="quick-chip"
              onClick={() => {
                setDraft(qp);
              }}
            >
              {qp.slice(0, 32)}…
            </button>
          ))}
        </div>

        {/* Screenshot Drag/Drop & Picker */}
        <div
          className="upload-dropzone"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const f = e.dataTransfer.files?.[0] ?? null;
            void handleFileSelect(f);
          }}
        >
          <label htmlFor={fileInputId} className="upload-label">
            📎 {uploading ? "Validating..." : t.uploadScreenshot}
          </label>
          <input
            id={fileInputId}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            className="visually-hidden"
            onChange={(e) => void handleFileSelect(e.target.files?.[0] ?? null)}
          />
          {attachment ? (
            <div className="pill-row">
              <span className="badge badge-ok">
                {attachment.filename} ({attachment.width}×{attachment.height})
              </span>
              <button
                type="button"
                className="btn-link tiny"
                onClick={() => setAttachment(null)}
              >
                ✕
              </button>
            </div>
          ) : null}
        </div>

        {uploadError ? (
          <div role="alert" className="status-banner banner-danger small">
            {uploadError}
          </div>
        ) : null}

        <button
          type="submit"
          className="btn-neutral full-width"
          disabled={streaming || draft.trim().length < 2}
        >
          {streaming ? t.streamingBtn : t.investigateBtn}
        </button>
      </form>

      {streamError ? (
        <div role="alert" className="status-banner banner-danger small">
          {streamError}
        </div>
      ) : null}

      <div className="sidecar-facts">
        {/* Live Tool Execution Capsules */}
        {toolTraces.length > 0 ? (
          <section className="sidecar-section" aria-label={t.toolTraceTitle}>
            <h3 className="section-mini-title">{t.toolTraceTitle}</h3>
            <ul className="tool-capsule-list">
              {toolTraces.map((tr) => (
                <li key={tr.call_id} className={`tool-capsule tool-${tr.status}`}>
                  <div className="tool-capsule-top">
                    <span className="mono small">{tr.tool_name}</span>
                    <span className="muted tiny">
                      {tr.status === "running"
                        ? "running…"
                        : `${tr.status.toUpperCase()} · ${tr.duration_ms ?? 0}ms · ${tr.evidence_count ?? 0} ev`}
                    </span>
                  </div>
                  <div className="mono tiny muted">
                    {JSON.stringify(tr.arguments)}
                  </div>
                  {tr.summary ? <p className="tiny tool-summary">{tr.summary}</p> : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}

        {/* Degraded / Prompt Injection / Refusal Banners */}
        {isDegraded ? (
          <div role="status" aria-live="polite" className="status-banner banner-warn small" data-testid="degraded-banner">
            ⚠ {t.degradedBanner}
          </div>
        ) : null}

        {diagnosis?.injection_detected ? (
          <div role="alert" className="status-banner banner-danger small" data-testid="injection-banner">
            🛡 {t.injectionBanner}
          </div>
        ) : null}

        {diagnosis?.refusal ? (
          <div role="status" className="status-banner banner-neutral small" data-testid="refusal-banner">
            ℹ {t.refusalBanner}
          </div>
        ) : null}

        {/* Grounded Diagnosis */}
        {diagnosis ? (
          <section className="sidecar-section diagnosis-box" aria-label={t.diagnosisTitle} data-testid="diagnosis-box">
            <div className="panel-header-row">
              <h3 className="section-mini-title">{t.diagnosisTitle}</h3>
              {gateStatus ? <span className="badge badge-neutral tiny">gate: {gateStatus}</span> : null}
            </div>

            <p className="diagnosis-summary">
              <CitationText text={diagnosis.summary} onCiteClick={onCiteClick} />
            </p>

            <div className="diag-block">
              <h4>{t.rootCauseLabel}</h4>
              <p className="small">
                <CitationText text={diagnosis.root_cause} onCiteClick={onCiteClick} />
              </p>
            </div>

            {diagnosis.timeline.length > 0 ? (
              <div className="diag-block">
                <h4>{t.timelineLabel}</h4>
                <ol className="diag-list small">
                  {diagnosis.timeline.map((step, i) => (
                    <li key={i}>
                      <CitationText text={step} onCiteClick={onCiteClick} />
                    </li>
                  ))}
                </ol>
              </div>
            ) : null}

            {diagnosis.ruled_out_hypotheses.length > 0 ? (
              <div className="diag-block">
                <h4>{t.ruledOutLabel}</h4>
                <ul className="diag-list small ruled-out-list">
                  {diagnosis.ruled_out_hypotheses.map((hyp, i) => (
                    <li key={i}>
                      <CitationText text={hyp} onCiteClick={onCiteClick} />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {diagnosis.recommended_actions.length > 0 ? (
              <div className="diag-block">
                <h4>{t.recommendedLabel}</h4>
                <ul className="diag-list small">
                  {diagnosis.recommended_actions.map((act, i) => (
                    <li key={i}>
                      <CitationText text={act} onCiteClick={onCiteClick} />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>
        ) : null}

      </div>

      <section className="sidecar-decision" aria-label={t.proposalsTitle}>
        <h3 className="section-mini-title">
          {t.proposalsTitle} ({mergedProposals.length})
        </h3>
        {actionMessage ? (
          <div role="status" aria-live="polite" className="status-banner banner-ok small">
            {actionMessage}
          </div>
        ) : null}
        {mergedProposals.length === 0 ? <p className="muted small">{t.noProposals}</p> : null}
        <div className="stack-gap-sm">
          {mergedProposals.map((proposal) => {
            const latestOutbox = outboxEvents.find((ev) => ev.proposal_id === proposal.proposal_id);
            return (
              <ActionDiffCard
                key={proposal.proposal_id}
                proposal={proposal}
                outboxEvent={latestOutbox}
                isSecAdmin={isSecAdmin}
                busyProposalId={busyProposalId}
                onApprove={(id) => void handleApprove(id)}
                onReject={(id, reason) => void handleReject(id, reason)}
                onRollback={(id) => void handleRollback(id)}
                onCiteClick={onCiteClick}
                t={t}
              />
            );
          })}
        </div>
      </section>
    </aside>
  );
}
