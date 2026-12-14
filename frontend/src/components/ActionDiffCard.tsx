import { useId, useState } from "react";
import type { UIStrings } from "../i18n";
import type { ActionProposal, OutboxEvent } from "../types";

interface ActionDiffCardProps {
  proposal: ActionProposal;
  outboxEvent?: OutboxEvent;
  isSecAdmin: boolean;
  busyProposalId: string | null;
  onApprove: (proposalId: string) => void;
  onReject: (proposalId: string, reason: string) => void;
  onRollback: (proposalId: string) => void;
  onCiteClick: (citationId: string) => void;
  t: UIStrings;
}

function statusClass(status: ActionProposal["status"]): string {
  switch (status) {
    case "APPROVED_APPLIED":
      return "badge-ok";
    case "PENDING_APPROVAL":
      return "badge-warn";
    case "REJECTED":
    case "EXPIRED":
      return "badge-critical";
    default:
      return "badge-neutral";
  }
}

function outboxClass(status: OutboxEvent["status"]): string {
  switch (status) {
    case "DISPATCHED":
      return "badge-ok";
    case "PENDING":
      return "badge-warn";
    case "FAILED_COMPENSATED":
      return "badge-critical";
    default:
      return "badge-neutral";
  }
}

export function ActionDiffCard({
  proposal,
  outboxEvent,
  isSecAdmin,
  busyProposalId,
  onApprove,
  onReject,
  onRollback,
  onCiteClick,
  t,
}: ActionDiffCardProps) {
  const [rejectReason, setRejectReason] = useState("");
  const [showRejectBox, setShowRejectBox] = useState(false);
  const lockHintId = useId();
  const rejectInputId = useId();
  const isBusy = busyProposalId === proposal.proposal_id;

  return (
    <article
      className={`diff-card${proposal.status === "PENDING_APPROVAL" ? " is-pending" : ""}`}
      data-testid={`proposal-card-${proposal.proposal_id}`}
      aria-label={`Action proposal ${proposal.proposal_id}`}
    >
      <div className="diff-card-header">
        <div className="pill-row">
          <span className="badge badge-neutral">{proposal.action_type}</span>
          <span className="mono small">{proposal.target_resource}</span>
          <span className="muted tiny">
            base v{proposal.base_config_version}
            {proposal.applied_config_version ? ` → v${proposal.applied_config_version}` : ""}
          </span>
        </div>
        <div className="pill-row">
          <span className={`badge ${statusClass(proposal.status)}`}>{proposal.status}</span>
          {outboxEvent ? (
            <span
              className={`badge ${outboxClass(outboxEvent.status)}`}
              title={outboxEvent.last_error || `${outboxEvent.outbox_id} (attempts=${outboxEvent.attempts})`}
            >
              OUTBOX {outboxEvent.operation}: {outboxEvent.status}
            </span>
          ) : null}
        </div>
      </div>

      <p className="small diff-risk-note">{proposal.risk_note}</p>

      <div className="diff-grid">
        <div className="diff-pane diff-before">
          <div className="diff-pane-label">{t.beforeLabel}</div>
          <pre className="mono tiny">{JSON.stringify(proposal.before_snapshot, null, 2)}</pre>
        </div>
        <div className="diff-pane diff-after">
          <div className="diff-pane-label">{t.afterLabel}</div>
          <pre className="mono tiny">{JSON.stringify(proposal.after_snapshot, null, 2)}</pre>
        </div>
      </div>

      <div className="pill-row citation-strip">
        {proposal.supporting_citation_ids.map((cid) => (
          <button
            key={cid}
            type="button"
            className={`citation-chip citation-${cid.startsWith("SOP-") ? "sop" : cid.startsWith("FLOW-") ? "flow" : "log"}`}
            onClick={() => onCiteClick(cid)}
          >
            [{cid}]
          </button>
        ))}
      </div>

      {proposal.status === "PENDING_APPROVAL" ? (
        <div className="diff-actions">
          {!isSecAdmin ? (
            <p id={lockHintId} className="rbac-lock-hint" role="note">
              🔒 {t.secAdminRequiredHint}
            </p>
          ) : null}

          <div className="action-btn-row">
            <button
              type="button"
              className="btn-approve"
              disabled={!isSecAdmin || isBusy}
              aria-describedby={!isSecAdmin ? lockHintId : undefined}
              onClick={() => onApprove(proposal.proposal_id)}
            >
              {isBusy ? "..." : t.approveBtn}
            </button>
            <button
              type="button"
              className="btn-danger-ghost"
              disabled={!isSecAdmin || isBusy}
              aria-describedby={!isSecAdmin ? lockHintId : undefined}
              onClick={() => setShowRejectBox((v) => !v)}
            >
              {t.rejectBtn}
            </button>
          </div>

          {showRejectBox && isSecAdmin ? (
            <form
              className="reject-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (rejectReason.trim().length >= 2) {
                  onReject(proposal.proposal_id, rejectReason.trim());
                  setShowRejectBox(false);
                  setRejectReason("");
                }
              }}
            >
              <label htmlFor={rejectInputId} className="visually-hidden">
                Rejection reason
              </label>
              <input
                id={rejectInputId}
                type="text"
                value={rejectReason}
                onChange={(e) => setRejectReason(e.target.value)}
                placeholder="輸入駁回原因（寫入稽核與回饋訊號）…"
                required
                minLength={2}
              />
              <button type="submit" className="btn-danger" disabled={isBusy}>
                Confirm
              </button>
            </form>
          ) : null}
        </div>
      ) : null}

      {proposal.status === "APPROVED_APPLIED" ? (
        <div className="diff-actions">
          <div className="action-btn-row">
            <button
              type="button"
              className="btn-warn-ghost"
              disabled={!isSecAdmin || isBusy}
              aria-describedby={!isSecAdmin ? lockHintId : undefined}
              onClick={() => onRollback(proposal.proposal_id)}
            >
              ↺ {t.rollbackBtn}
            </button>
            {proposal.decided_by_user_id ? (
              <span className="muted tiny">Applied by {proposal.decided_by_user_id}</span>
            ) : null}
          </div>
          {!isSecAdmin ? (
            <p id={lockHintId} className="rbac-lock-hint">
              🔒 {t.secAdminRequiredHint}
            </p>
          ) : null}
        </div>
      ) : null}
    </article>
  );
}
