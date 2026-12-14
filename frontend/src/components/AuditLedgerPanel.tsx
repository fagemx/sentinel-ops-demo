import type { UIStrings } from "../i18n";
import type { AuditEntry, AuditVerifyResult } from "../types";

interface AuditLedgerPanelProps {
  entries: AuditEntry[];
  verifyResult: AuditVerifyResult | null;
  verifying: boolean;
  onVerify: () => void;
  t: UIStrings;
}

export function AuditLedgerPanel({
  entries,
  verifyResult,
  verifying,
  onVerify,
  t,
}: AuditLedgerPanelProps) {
  return (
    <div className="stack-gap">
      <div className="panel-card">
        <div className="panel-header-row">
          <div>
            <h2>{t.auditLedgerTitle}</h2>
            <p className="muted small">
              SHA-256(prev_hash | canonical_json) · Append-Only · Verbatim UTC Timestamp
            </p>
          </div>
          <button type="button" className="btn-ghost" onClick={onVerify} disabled={verifying}>
            {verifying ? "..." : t.verifyChainBtn}
          </button>
        </div>

        {verifyResult ? (
          <div
            role={verifyResult.chain_valid ? "status" : "alert"}
            aria-live="polite"
            className={`status-banner ${verifyResult.chain_valid ? "banner-ok" : "banner-danger"}`}
          >
            <strong>
              {verifyResult.chain_valid
                ? `✓ ${t.chainValid} (${verifyResult.checked_count} records verified)`
                : `✕ ${t.chainBroken} (seq #${verifyResult.broken_seq_no})`}
            </strong>
            {verifyResult.reason ? <span> — {verifyResult.reason}</span> : null}
          </div>
        ) : null}

        <div tabIndex={0} role="region" aria-labelledby="audit-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="audit-caption" className="visually-hidden">
              {t.auditLedgerTitle}
            </caption>
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">UTC Time</th>
                <th scope="col">Actor</th>
                <th scope="col">Event</th>
                <th scope="col">Target</th>
                <th scope="col">Mode / Gate</th>
                <th scope="col">Record Hash</th>
              </tr>
            </thead>
            <tbody>
              {[...entries].reverse().map((entry) => (
                <tr key={`${entry.tenant_id}-${entry.seq_no}`}>
                  <th scope="row" className="mono">
                    {entry.seq_no}
                  </th>
                  <td className="mono small">{entry.created_at_iso.slice(0, 19)}Z</td>
                  <td>
                    <span className="mono">{entry.actor_user_id}</span>
                    <div className="muted tiny">{entry.actor_roles.join(", ")}</div>
                  </td>
                  <td>
                    <span className="badge badge-neutral">{entry.event_type}</span>
                  </td>
                  <td className="mono">{entry.target_id}</td>
                  <td className="small">
                    <span>{entry.llm_mode}</span> · <span className="muted">{entry.gate_status}</span>
                  </td>
                  <td className="mono tiny" title={`prev: ${entry.prev_hash}\ncurr: ${entry.record_hash}`}>
                    {entry.record_hash.slice(0, 16)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
