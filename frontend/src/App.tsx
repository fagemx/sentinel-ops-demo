import { useCallback, useEffect, useState } from "react";
import { ApiError, defaultApiClient, type SentinelApiClient } from "./api";
import { AuditLedgerPanel } from "./components/AuditLedgerPanel";
import { DynamicThresholdChart } from "./components/DynamicThresholdChart";
import { EvalScorecardPanel } from "./components/EvalScorecardPanel";
import { LoginScreen } from "./components/LoginScreen";
import { RunbookViewer } from "./components/RunbookViewer";
import { SidecarCopilot } from "./components/SidecarCopilot";
import { COPY } from "./i18n";
import type {
  ActionProposal,
  AuditEntry,
  AuditVerifyResult,
  AuthProviders,
  AuthUser,
  DevicePolicy,
  EvalReport,
  Incident,
  Language,
  LLMMode,
  OutboxEvent,
  PinnedContext,
  Role,
  RunbookChunk,
  SystemStatus,
  TelemetryOverview,
  TelemetryPoint,
} from "./types";

type ActiveTab = "operations" | "audit" | "evals";

function pickPeakHost(points: TelemetryPoint[]): string | null {
  let bestHost: string | null = null;
  let bestZ = -1;
  for (const p of points) {
    const absZ = Math.abs(p.z_score);
    if (bestHost === null || absZ > bestZ) {
      bestHost = p.host_id;
      bestZ = absZ;
    }
  }
  return bestHost;
}

/** Dynamically select the most informative telemetry series without hardcoding seed host names. */
export function selectChartSeries(
  overview: TelemetryOverview | null,
  pinnedHostId: string | null,
): { points: TelemetryPoint[]; metricLabel: string } {
  const outbound = overview?.outbound_metrics || [];
  const ifaceDrops = (overview?.interface_metrics || []).filter(
    (p) => p.metric_name === "interface_drop_pct",
  );

  if (pinnedHostId) {
    const hostOutbound = outbound.filter((p) => p.host_id === pinnedHostId);
    const hostDrops = ifaceDrops.filter((p) => p.host_id === pinnedHostId);
    const hasDropAnomaly = hostDrops.some((p) => p.is_anomaly);
    const hasOutboundAnomaly = hostOutbound.some((p) => p.is_anomaly);
    if (hostDrops.length > 0 && hasDropAnomaly && !hasOutboundAnomaly) {
      return { points: hostDrops, metricLabel: `${pinnedHostId} · interface_drop_pct (%)` };
    }
    if (hostOutbound.length > 0) {
      return { points: hostOutbound, metricLabel: `${pinnedHostId} · outbound_mbps (Mbps)` };
    }
    if (hostDrops.length > 0) {
      return { points: hostDrops, metricLabel: `${pinnedHostId} · interface_drop_pct (%)` };
    }
  }

  const peakOutboundHost = pickPeakHost(outbound);
  if (peakOutboundHost) {
    return {
      points: outbound.filter((p) => p.host_id === peakOutboundHost),
      metricLabel: `${peakOutboundHost} · outbound_mbps (Mbps)`,
    };
  }
  const peakDropHost = pickPeakHost(ifaceDrops);
  if (peakDropHost) {
    return {
      points: ifaceDrops.filter((p) => p.host_id === peakDropHost),
      metricLabel: `${peakDropHost} · interface_drop_pct (%)`,
    };
  }
  return {
    points: [],
    metricLabel: `${pinnedHostId || "all-hosts"} · outbound_mbps (Mbps)`,
  };
}

function buildQuickPrompts(
  incidents: Incident[],
  pinnedContext: PinnedContext,
  language: Language,
  fallback: string[],
): string[] {
  if (incidents.length === 0 || incidents.some((inc) => inc.incident_id === "INC-SSH-001")) {
    return fallback;
  }
  const focusInc =
    incidents.find((inc) => inc.incident_id === pinnedContext.incident_id) || incidents[0];
  const host = pinnedContext.host_id || focusInc.primary_host_id;
  const incId = focusInc.incident_id;
  if (language === "en") {
    return [
      `Analyze ${incId} on ${host}: identify the attacker IP, attack kill chain, and propose remediation.`,
      `Correlate ${host} NetFlow Top Talkers with IDS/Web/Auth logs over the last 3 hours.`,
      `Check authorized runbooks for ${host} containment and whether BLOCK_EXTERNAL_IP is justified.`,
    ];
  }
  if (language === "ja") {
    return [
      `${host} の ${incId} について、攻撃元IP・攻撃手順・推奨対策を分析してください。`,
      `直近3時間の ${host} のNetFlow異常通信とIDS/Web/認証ログを突き合わせて調査してください。`,
      `${host} の封じ込め手順書を確認し、BLOCK_EXTERNAL_IP 提案の妥当性を評価してください。`,
    ];
  }
  return [
    `請分析 ${incId}（${host}）的異常來源 IP、攻擊鏈與處置建議，必要時建立封鎖提案單。`,
    `請交叉比對 ${host} 過去 3 小時的 NetFlow 異常外傳流量、IDS 告警與主機日誌。`,
    `請查詢 ${host} 對應的資安應變手冊，確認是否符合單一外部公網 IP 封鎖條件。`,
  ];
}

interface AppProps {
  api?: SentinelApiClient;
}

export function App({ api = defaultApiClient }: AppProps) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authProviders, setAuthProviders] = useState<AuthProviders>({
    app_env: "development",
    persona_enabled: true,
    password_login_enabled: true,
    oidc_enabled: false,
  });
  const [requiresLogin, setRequiresLogin] = useState(false);
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [language, setLanguage] = useState<Language>("zh-TW");
  const [activeTab, setActiveTab] = useState<ActiveTab>("operations");
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [globalError, setGlobalError] = useState<string | null>(null);

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [overview, setOverview] = useState<TelemetryOverview | null>(null);
  const [policies, setPolicies] = useState<DevicePolicy[]>([]);
  const [proposals, setProposals] = useState<ActionProposal[]>([]);
  const [outboxEvents, setOutboxEvents] = useState<OutboxEvent[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [evalReport, setEvalReport] = useState<EvalReport | null>(null);

  const [pinnedContext, setPinnedContext] = useState<PinnedContext>({
    incident_id: null,
    host_id: null,
    lookback_minutes: 180,
  });

  // Bidirectional highlighting state (Feature F3)
  const [highlightedLogId, setHighlightedLogId] = useState<string | null>(null);
  const [highlightedFlowId, setHighlightedFlowId] = useState<string | null>(null);
  const [activeRunbook, setActiveRunbook] = useState<RunbookChunk | null>(null);

  const t = COPY[language];
  const isSecAdmin = Boolean(user?.roles.includes("sec_admin"));

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  const refreshAllData = useCallback(
    async (hostId: string | null) => {
      try {
        const [sys, incs, ov, pols, props, outbox, ledger, verify] = await Promise.all([
          api.getSystemStatus(),
          api.listIncidents(),
          api.getTelemetryOverview(hostId, 180, 60),
          api.listPolicies(),
          api.listProposals(null),
          api.listOutboxEvents(50).catch(() => [] as OutboxEvent[]),
          api.getAuditLedger(200),
          api.verifyAuditChain(),
        ]);
        setStatus(sys);
        setIncidents(incs);
        setOverview(ov);
        setPolicies(pols);
        setProposals(props);
        setOutboxEvents(outbox);
        setAuditEntries(ledger);
        setAuditVerify(verify);
        setGlobalError(null);
      } catch (err) {
        setGlobalError(err instanceof ApiError ? `[${err.code}] ${err.message}` : "Failed to refresh console data.");
      }
    },
    [api],
  );

  // Bootstrap session: try existing cookie -> dev persona (when enabled) -> production LoginScreen
  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      try {
        const providers = await api.getAuthProviders().catch(() => ({
          app_env: "development",
          persona_enabled: true,
          password_login_enabled: true,
          oidc_enabled: false,
        }));
        if (!active) return;
        setAuthProviders(providers);

        let session;
        try {
          session = await api.getMe();
        } catch {
          if (!providers.persona_enabled) {
            if (active) setRequiresLogin(true);
            return;
          }
          session = await api.switchPersona("l1_ops");
        }
        if (!active) return;
        setRequiresLogin(false);
        setUser(session.user);
        await refreshAllData(null);
        const ev = await api.getLatestEvalReport();
        if (active) setEvalReport(ev);
      } catch (err) {
        if (active) {
          setGlobalError(
            err instanceof Error ? err.message : "Backend API unreachable on /api/v1.",
          );
        }
      }
    };
    void bootstrap();
    return () => {
      active = false;
    };
  }, [api, refreshAllData]);

  const handlePasswordLogin = async (username: string, password: string) => {
    setLoginBusy(true);
    setLoginError(null);
    try {
      const session = await api.loginWithPassword(username, password);
      setUser(session.user);
      setRequiresLogin(false);
      await refreshAllData(null);
      const ev = await api.getLatestEvalReport();
      setEvalReport(ev);
    } catch (err) {
      setLoginError(
        err instanceof ApiError ? `[${err.code}] ${err.message}` : "Sign-in failed.",
      );
    } finally {
      setLoginBusy(false);
    }
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Clear local UI state even if session was already revoked
    }
    setUser(null);
    setRequiresLogin(true);
  };

  // Refresh telemetry overview whenever pinned host changes (AUD-13: race cancellation guard)
  useEffect(() => {
    if (!user) return;
    let cancelled = false;
    void api
      .getTelemetryOverview(pinnedContext.host_id, pinnedContext.lookback_minutes, 60)
      .then((ov) => {
        if (!cancelled) setOverview(ov);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [api, user, pinnedContext.host_id, pinnedContext.lookback_minutes]);

  // Live streaming auto-refresh when background correlator or actuation outbox is enabled
  useEffect(() => {
    if (!user || (!status?.correlator_enabled && !status?.actuation_enabled)) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void refreshAllData(pinnedContext.host_id);
      }
    }, 4000);
    return () => {
      window.clearInterval(timer);
    };
  }, [user, status?.correlator_enabled, status?.actuation_enabled, pinnedContext.host_id, refreshAllData]);

  const handlePersonaChange = async (persona: Role) => {
    try {
      const session = await api.switchPersona(persona);
      setUser(session.user);
      setActiveRunbook(null);
      await refreshAllData(pinnedContext.host_id);
    } catch (err) {
      setGlobalError(err instanceof ApiError ? `[${err.code}] ${err.message}` : "Role switch failed.");
    }
  };

  const handleModeChange = async (mode: LLMMode) => {
    try {
      const updated = await api.switchLlmMode(mode);
      setStatus((prev) => (prev ? { ...prev, ...updated } : prev));
      setGlobalError(null);
    } catch (err) {
      setGlobalError(err instanceof ApiError ? `[${err.code}] ${err.message}` : "Model mode switch blocked.");
    }
  };

  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const [verify, ledger] = await Promise.all([
        api.verifyAuditChain(),
        api.getAuditLedger(200),
      ]);
      setAuditVerify(verify);
      setAuditEntries(ledger);
    } finally {
      setVerifyingChain(false);
    }
  };

  // Feature F3: Bidirectional highlight from Sidecar citation chip -> Console row / SOP table!
  const handleCitationClick = async (citationId: string) => {
    setActiveTab("operations");
    if (citationId.startsWith("SOP-")) {
      try {
        const chunk = await api.getRunbookChunk(citationId);
        setActiveRunbook(chunk);
      } catch (err) {
        setGlobalError(
          err instanceof ApiError ? `[${err.code}] ${err.message}` : `Runbook ${citationId} unavailable.`,
        );
      }
      return;
    }
    if (citationId.startsWith("FLOW-")) {
      setHighlightedFlowId(citationId);
      setHighlightedLogId(null);
      const el = document.getElementById(`row-${citationId}`);
      el?.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (citationId.startsWith("LOG-")) {
      setHighlightedLogId(citationId);
      setHighlightedFlowId(null);
      const el = document.getElementById(`row-${citationId}`);
      el?.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const order: ActiveTab[] = ["operations", "audit", "evals"];
    const curIdx = order.indexOf(activeTab);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setActiveTab(order[(curIdx + 1) % order.length]);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setActiveTab(order[(curIdx - 1 + order.length) % order.length]);
    }
  };

  const { points: chartPoints, metricLabel: chartMetricLabel } = selectChartSeries(
    overview,
    pinnedContext.host_id,
  );
  const quickPrompts = buildQuickPrompts(incidents, pinnedContext, language, t.quickPrompts);
  const pinnedIncident =
    incidents.find((inc) => inc.incident_id === pinnedContext.incident_id) ?? null;
  const liveFeed = Boolean(status?.correlator_enabled || status?.actuation_enabled);

  if (requiresLogin && !user) {
    return (
      <LoginScreen
        providers={authProviders}
        language={language}
        busy={loginBusy}
        error={loginError}
        onLogin={(u, p) => void handlePasswordLogin(u, p)}
      />
    );
  }

  return (
    <div className="app-shell">
      <a href="#main-console" className="skip-link visually-hidden">
        {t.skipToMain}
      </a>

      {/* Top Global Control Bar */}
      <header className="top-bar">
        <h1 className="brand-title">
          <span className="brand-lamp" aria-hidden="true" />
          SentinelOps
        </h1>

        <div className="top-controls">
          {authProviders.persona_enabled ? (
            <div className="control-group">
              <label htmlFor="persona-select" className="control-label">
                {t.personaLabel}
              </label>
              <select
                id="persona-select"
                value={isSecAdmin ? "sec_admin" : "l1_ops"}
                onChange={(e) => void handlePersonaChange(e.target.value as Role)}
                className="control-select"
              >
                <option value="l1_ops">{t.l1Ops}</option>
                <option value="sec_admin">{t.secAdmin}</option>
              </select>
            </div>
          ) : (
            <div className="control-group">
              <span className="situation-identity mono">
                {user?.user_id} ({isSecAdmin ? "sec_admin" : "l1_ops"})
              </span>
              <button type="button" className="btn-ghost tiny" onClick={() => void handleLogout()}>
                Sign Out
              </button>
            </div>
          )}

          <button
            type="button"
            className={`chain-pill ${auditVerify?.chain_valid === false ? "chain-bad" : "chain-ok"}`}
            onClick={() => {
              setActiveTab("audit");
              void handleVerifyChain();
            }}
          >
            <span className="status-dot" aria-hidden="true" />
            {auditVerify?.chain_valid === false
              ? t.chainBroken
              : `${t.chainValid} (#${auditVerify?.checked_count ?? 0})`}
          </button>

          <span
            className={liveFeed ? "situation-live" : "situation-idle"}
            title={status?.actuation_enabled ? "Live ingestion and outbox actuation" : undefined}
          >
            {liveFeed ? t.liveStatus : t.standbyStatus}
            {status?.actuation_enabled ? " · OUTBOX" : ""}
          </span>

          {pinnedContext.incident_id ? (
            <a className="situation-pin" href="#evidence-anchor">
              <span className="mono">{pinnedContext.incident_id}</span>
            </a>
          ) : (
            <span className="situation-pin is-empty">{t.noPinStatus}</span>
          )}

          <details className="situation-menu">
            <summary>{t.settingsLabel}</summary>
            <div className="situation-menu-panel">
              <div className="control-group">
                <label htmlFor="lang-select" className="control-label">
                  {t.langLabel}
                </label>
                <select
                  id="lang-select"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value as Language)}
                  className="control-select"
                >
                  <option value="zh-TW">繁體中文</option>
                  <option value="en">English</option>
                  <option value="ja">日本語</option>
                </select>
              </div>
              <div className="control-group">
                <label htmlFor="mode-select" className="control-label">
                  {t.modelModeLabel}
                </label>
                <select
                  id="mode-select"
                  value={status?.llm_mode || "replay"}
                  onChange={(e) => void handleModeChange(e.target.value as LLMMode)}
                  className="control-select"
                >
                  <option value="replay">Replay (Deterministic)</option>
                  <option value="local">Local On-Prem (Ollama/vLLM)</option>
                  <option value="cloud" disabled={!status?.allow_cloud_egress}>
                    Cloud {!status?.allow_cloud_egress ? "(Locked)" : "(Scrubbed)"}
                  </option>
                </select>
              </div>
            </div>
          </details>
        </div>
      </header>

      {globalError ? (
        <div role="alert" className="global-alert">
          <span>{globalError}</span>
          <button type="button" className="btn-link" onClick={() => setGlobalError(null)}>
            ✕
          </button>
        </div>
      ) : null}

      {/* Dual-Pane Workspace: Left Operations Stage + Right Sidecar Copilot Drawer */}
      <div className="workspace-grid">
        <main id="main-console" tabIndex={-1} className="main-stage">
          {/* Accessible Tab Bar */}
          <div
            role="tablist"
            aria-label="Console views"
            className="tab-list"
            onKeyDown={handleTabKeyDown}
          >
            <button
              type="button"
              role="tab"
              id="tab-operations"
              aria-selected={activeTab === "operations"}
              className="tab-btn"
              onClick={() => setActiveTab("operations")}
            >
              {t.tabOperations}
            </button>
            <button
              type="button"
              role="tab"
              id="tab-audit"
              aria-selected={activeTab === "audit"}
              className="tab-btn"
              onClick={() => {
                setActiveTab("audit");
                void handleVerifyChain();
              }}
            >
              {t.tabAudit}
            </button>
            <button
              type="button"
              role="tab"
              id="tab-evals"
              aria-selected={activeTab === "evals"}
              className="tab-btn"
              onClick={() => {
                setActiveTab("evals");
                void api.getLatestEvalReport().then(setEvalReport).catch(() => {});
              }}
            >
              {t.tabEvals}
            </button>
          </div>

          {/* Tab Panel 1: Operations & Tri-Source Telemetry */}
          <div role="tabpanel" aria-labelledby="tab-operations" hidden={activeTab !== "operations"}>
            <div className="stack-gap">
              {/* Needs Attention Correlated Incidents */}
              <section aria-label={t.needsAttention} className="stack-gap-sm">
                <h2 className="section-title">{t.needsAttention}</h2>
                {incidents.length === 0 ? (
                  <p className="muted small">{t.noIncidents}</p>
                ) : (
                  <div className="incident-list">
                    {incidents.map((inc) => {
                      const isPinned = pinnedContext.incident_id === inc.incident_id;
                      return (
                        <article
                          key={inc.incident_id}
                          className={`incident-row severity-${inc.severity.toLowerCase()}${isPinned ? " is-pinned" : ""}`}
                        >
                          <div className="incident-copy">
                            <div className="incident-kicker">
                              <span className={`badge badge-${inc.severity.toLowerCase()}`}>
                                {inc.severity}
                              </span>
                              <span className="mono tiny">{inc.primary_host_id}</span>
                              <span className="mono tiny">Z={inc.anomaly_z_score.toFixed(2)}</span>
                              <span className="muted tiny">
                                {inc.alert_count} {t.alertsUnit}
                              </span>
                              <span
                                className={`badge ${inc.status === "MITIGATED" || inc.status === "RESOLVED" ? "badge-ok" : "badge-neutral"}`}
                              >
                                {inc.status}
                              </span>
                            </div>
                            <h3 className="incident-title">{inc.title}</h3>
                            {isPinned ? <p className="incident-summary">{inc.summary}</p> : null}
                          </div>
                          <button
                            type="button"
                            className={`incident-pin-btn ${isPinned ? "btn-ghost" : "btn-primary"}`}
                            onClick={() =>
                              setPinnedContext({
                                incident_id: inc.incident_id,
                                host_id: inc.primary_host_id,
                                lookback_minutes: 180,
                                title: inc.title,
                              })
                            }
                          >
                            {t.pinAndInvestigate}
                          </button>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>

              <section id="evidence-anchor" className="evidence-anchor" aria-labelledby="evidence-heading">
                <header className="evidence-head">
                  <h2 id="evidence-heading" className="evidence-title">
                    {pinnedIncident ? pinnedIncident.title : t.evidenceTitle}
                  </h2>
                  {pinnedIncident ? (
                    <p className="evidence-meta">
                      <span className="mono">{pinnedIncident.incident_id}</span>
                      <span className="mono">{pinnedIncident.primary_host_id}</span>
                    </p>
                  ) : (
                    <p className="evidence-meta">{t.unpinnedEvidence}</p>
                  )}
                </header>

              {activeRunbook ? (
                <RunbookViewer
                  chunk={activeRunbook}
                  title={t.runbookPreviewTitle}
                  closeLabel={t.closePreview}
                  onClose={() => setActiveRunbook(null)}
                />
              ) : null}

              <DynamicThresholdChart
                title={t.dynamicThresholdTitle}
                points={chartPoints}
                metricLabel={chartMetricLabel}
              />

              {/* Active Device Policy Versions */}
              <section className="panel-card" aria-label={t.policyVersionTitle}>
                <h3>{t.policyVersionTitle}</h3>
                <div className="policy-strip">
                  {policies.map((pol) => {
                    const blocked = Array.isArray(pol.config_json.blocked_ips)
                      ? (pol.config_json.blocked_ips as Array<{ ip?: string }>)
                      : [];
                    return (
                      <div key={pol.policy_id} className="policy-pill-card">
                        <div className="pill-row">
                          <strong className="mono">{pol.target_resource}</strong>
                          <span className="badge badge-neutral">v{pol.current_version}</span>
                        </div>
                        <span className="tiny muted">
                          Blocked IPs: {blocked.length > 0 ? blocked.map((b) => b.ip).join(", ") : "None"}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </section>

              {/* Drain3 Templates & NetFlow Top Talkers */}
              <div className="two-col-grid">
                <section className="panel-card">
                  <h3>{t.drainTemplatesTitle}</h3>
                  <div tabIndex={0} role="region" aria-labelledby="drain-cap" className="table-wrapper compact-table">
                    <table className="data-table">
                      <caption id="drain-cap" className="visually-hidden">
                        {t.drainTemplatesTitle}
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Count</th>
                          <th scope="col">Sev</th>
                          <th scope="col">Drain Template Pattern</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(overview?.log_templates || []).map((tpl) => (
                          <tr key={tpl.template_id}>
                            <th scope="row" className="mono">
                              {tpl.count}
                            </th>
                            <td>
                              <span className={`badge badge-${tpl.severity.toLowerCase()}`}>
                                {tpl.severity}
                              </span>
                            </td>
                            <td className="mono tiny">{tpl.pattern}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>

                <section className="panel-card">
                  <h3>{t.netflowTitle}</h3>
                  <div tabIndex={0} role="region" aria-labelledby="nf-cap" className="table-wrapper compact-table">
                    <table className="data-table">
                      <caption id="nf-cap" className="visually-hidden">
                        {t.netflowTitle}
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Flow ID</th>
                          <th scope="col">Route</th>
                          <th scope="col">MB Out</th>
                          <th scope="col">Z-Score</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(overview?.top_talkers || []).map((nf) => (
                          <tr
                            key={nf.flow_id}
                            id={`row-${nf.flow_id}`}
                            className={highlightedFlowId === nf.flow_id ? "row-highlighted" : ""}
                          >
                            <th scope="row" className="mono tiny">
                              {nf.flow_id}
                            </th>
                            <td className="mono tiny">
                              {nf.src_ip} → {nf.dst_ip}:{nf.dst_port}
                            </td>
                            <td className="mono tiny">{(nf.bytes_out / 1_000_000).toFixed(1)}</td>
                            <td className="mono tiny">
                              <span className={Math.abs(nf.z_score) >= 3 ? "text-danger" : "muted"}>
                                {nf.z_score.toFixed(2)}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>

              {/* Raw Syslog Table with Bidirectional [LOG-*] Highlighting */}
              <section className="panel-card">
                <div className="panel-header-row">
                  <h3>{t.rawSyslogTitle}</h3>
                  <span className="muted tiny">Total matched: {overview?.total_logs ?? 0}</span>
                </div>
                <div tabIndex={0} role="region" aria-labelledby="syslog-cap" className="table-wrapper">
                  <table className="data-table">
                    <caption id="syslog-cap" className="visually-hidden">
                      {t.rawSyslogTitle}
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Log ID</th>
                        <th scope="col">Host</th>
                        <th scope="col">Severity</th>
                        <th scope="col">Source IP</th>
                        <th scope="col">Message</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(overview?.recent_logs || []).map((log) => (
                        <tr
                          key={log.log_id}
                          id={`row-${log.log_id}`}
                          className={highlightedLogId === log.log_id ? "row-highlighted" : ""}
                        >
                          <th scope="row" className="mono tiny">
                            {log.log_id}
                          </th>
                          <td className="mono tiny">{log.host_id}</td>
                          <td>
                            <span className={`badge badge-${log.severity.toLowerCase()}`}>
                              {log.severity}
                            </span>
                          </td>
                          <td className="mono tiny">{log.src_ip || "—"}</td>
                          <td className="mono tiny">{log.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
              </section>
            </div>
          </div>

          {/* Tab Panel 2: Audit Ledger */}
          <div role="tabpanel" aria-labelledby="tab-audit" hidden={activeTab !== "audit"}>
            <AuditLedgerPanel
              entries={auditEntries}
              verifyResult={auditVerify}
              verifying={verifyingChain}
              onVerify={() => void handleVerifyChain()}
              t={t}
            />
          </div>

          {/* Tab Panel 3: 25-Case Golden Eval Scorecard */}
          <div role="tabpanel" aria-labelledby="tab-evals" hidden={activeTab !== "evals"}>
            <EvalScorecardPanel
              report={evalReport}
              onRefresh={() => void api.getLatestEvalReport().then(setEvalReport).catch(() => {})}
              t={t}
            />
          </div>
        </main>

        {/* Right Embedded Context-Aware Sidecar Copilot Drawer */}
        <SidecarCopilot
          api={api}
          pinnedContext={pinnedContext}
          onClearPin={() =>
            setPinnedContext({ incident_id: null, host_id: null, lookback_minutes: 180 })
          }
          language={language}
          llmMode={status?.llm_mode || "replay"}
          modelId={status?.model_id}
          quickPrompts={quickPrompts}
          isSecAdmin={isSecAdmin}
          sessionKey={`${user?.user_id || "anon"}:${isSecAdmin ? "sec" : "l1"}`}
          proposals={proposals}
          outboxEvents={outboxEvents}
          onProposalsChanged={() => void refreshAllData(pinnedContext.host_id)}
          onCiteClick={(cid) => void handleCitationClick(cid)}
          t={t}
        />
      </div>
    </div>
  );
}

export default App;
