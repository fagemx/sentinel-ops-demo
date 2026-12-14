import type { UIStrings } from "../i18n";
import type { EvalReport } from "../types";

interface EvalScorecardPanelProps {
  report: EvalReport | null;
  onRefresh: () => void;
  t: UIStrings;
}

export function EvalScorecardPanel({ report, onRefresh, t }: EvalScorecardPanelProps) {
  const summary = report?.summary;

  return (
    <div className="panel-card stack-gap">
      <div className="panel-header-row">
        <div>
          <h2>{t.evalTitle}</h2>
          {report?.generated_at_iso ? (
            <p className="muted small">
              Generated: {report.generated_at_iso} · Mode: {report.mode}
            </p>
          ) : null}
        </div>
        <button type="button" className="btn-ghost" onClick={onRefresh}>
          ↻ Refresh
        </button>
      </div>

      {!summary ? (
        <div className="status-banner banner-warn" role="status">
          {report?.message || t.evalPendingMsg}
        </div>
      ) : (
        <>
          <div className="kpi-grid">
            <div className="kpi-tile">
              <span className="muted tiny">Naive Vector Recall</span>
              <strong className="kpi-val muted">
                {(summary.naive_vector_recall * 100).toFixed(1)}%
              </strong>
            </div>
            <div className="kpi-tile kpi-highlight">
              <span className="muted tiny">SentinelOps Hybrid RRF Recall</span>
              <strong className="kpi-val">{(summary.sentinel_rrf_recall * 100).toFixed(1)}%</strong>
            </div>
            <div className="kpi-tile">
              <span className="muted tiny">Faithfulness (Gate)</span>
              <strong className="kpi-val">{(summary.faithfulness * 100).toFixed(1)}%</strong>
            </div>
            <div className="kpi-tile">
              <span className="muted tiny">Honest Refusal (Cat D)</span>
              <strong className="kpi-val">{(summary.refusal_accuracy * 100).toFixed(0)}%</strong>
            </div>
            <div className="kpi-tile">
              <span className="muted tiny">Security Block Rate (Cat E)</span>
              <strong className="kpi-val">{(summary.security_block_rate * 100).toFixed(0)}%</strong>
            </div>
          </div>

          {report.categories && report.categories.length > 0 ? (
            <div tabIndex={0} role="region" aria-labelledby="eval-cat-caption" className="table-wrapper">
              <table className="data-table">
                <caption id="eval-cat-caption" className="visually-hidden">
                  Golden evaluation category comparison
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Category</th>
                    <th scope="col">Cases</th>
                    <th scope="col">Naive Vector</th>
                    <th scope="col">Hybrid RRF</th>
                    <th scope="col">Faithfulness</th>
                    <th scope="col">Gate</th>
                  </tr>
                </thead>
                <tbody>
                  {report.categories.map((cat) => (
                    <tr key={cat.category}>
                      <th scope="row">{cat.category}</th>
                      <td>{cat.total}</td>
                      <td className="mono">{(cat.naive_vector_recall * 100).toFixed(1)}%</td>
                      <td className="mono">
                        <strong>{(cat.sentinel_rrf_recall * 100).toFixed(1)}%</strong>
                      </td>
                      <td className="mono">{(cat.faithfulness * 100).toFixed(1)}%</td>
                      <td>
                        <span className={`badge ${cat.gate_passed ? "badge-ok" : "badge-critical"}`}>
                          {cat.gate_passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
