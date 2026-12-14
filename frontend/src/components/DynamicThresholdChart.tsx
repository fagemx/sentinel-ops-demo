import type { TelemetryPoint } from "../types";

interface DynamicThresholdChartProps {
  title: string;
  points: TelemetryPoint[];
  metricLabel: string;
}

export function DynamicThresholdChart({
  title,
  points,
  metricLabel,
}: DynamicThresholdChartProps) {
  if (points.length === 0) {
    return (
      <div className="panel-card chart-empty">
        <h3>{title}</h3>
        <p className="muted">No telemetry samples in selected window.</p>
      </div>
    );
  }

  const width = 640;
  const height = 210;
  const padL = 48;
  const padR = 16;
  const padT = 18;
  const padB = 30;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const allY = points.flatMap((p) => [p.value, p.upper_bound, p.lower_bound, p.baseline_mean]);
  const maxY = Math.max(...allY, 1) * 1.1;
  const minY = Math.min(...allY, 0);
  const spanY = Math.max(maxY - minY, 1);

  const xAt = (idx: number) =>
    padL + (points.length === 1 ? plotW / 2 : (idx / (points.length - 1)) * plotW);
  const yAt = (v: number) => padT + plotH - ((v - minY) / spanY) * plotH;

  const valueLine = points.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.value).toFixed(1)}`).join(" ");
  const baselineLine = points
    .map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.baseline_mean).toFixed(1)}`)
    .join(" ");

  const upperCoords = points.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.upper_bound).toFixed(1)}`);
  const lowerCoords = [...points]
    .reverse()
    .map((p, revIdx) => {
      const origIdx = points.length - 1 - revIdx;
      return `${xAt(origIdx).toFixed(1)},${yAt(p.lower_bound).toFixed(1)}`;
    });
  const bandPolygon = [...upperCoords, ...lowerCoords].join(" ");

  const anomalies = points.filter((p) => p.is_anomaly);
  const peakPoint = points.reduce((best, cur) =>
    Math.abs(cur.z_score) > Math.abs(best.z_score) ? cur : best,
  );

  return (
    <figure className="panel-card chart-card">
      <div className="panel-header-row">
        <h3>{title}</h3>
        <div className="chart-legend" aria-hidden="true">
          <span className="legend-item">
            <span className="legend-swatch swatch-actual" /> {metricLabel}
          </span>
          <span className="legend-item">
            <span className="legend-swatch swatch-band" /> ±3σ Dynamic Band
          </span>
          <span className="legend-item">
            <span className="legend-swatch swatch-anomaly" /> Anomaly ({anomalies.length})
          </span>
        </div>
      </div>

      <svg
        role="img"
        aria-label={`${title}: ${points.length} samples, ${anomalies.length} breaches, peak Z-score ${peakPoint.z_score}`}
        viewBox={`0 0 ${width} ${height}`}
        className="trend-svg"
      >
        <title>
          {`${title} (${metricLabel}): ${anomalies.length} dynamic-threshold breaches, peak Z=${peakPoint.z_score}`}
        </title>

        {/* Horizontal gridlines */}
        {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
          const val = minY + ratio * spanY;
          const y = yAt(val);
          return (
            <g key={ratio}>
              <line
                x1={padL}
                y1={y}
                x2={width - padR}
                y2={y}
                stroke="rgba(139, 152, 168, 0.22)"
                strokeDasharray="3 4"
              />
              <text
                x={padL - 8}
                y={y + 4}
                textAnchor="end"
                fontSize="10"
                fill="#8b98a8"
              >
                {val >= 100 ? Math.round(val) : val.toFixed(1)}
              </text>
            </g>
          );
        })}

        {/* Seasonal Dynamic Threshold Band */}
        <polygon points={bandPolygon} fill="rgba(213, 221, 230, 0.14)" />

        {/* Baseline Mean */}
        <polyline
          fill="none"
          stroke="#64748b"
          strokeWidth="1.4"
          strokeDasharray="4 4"
          points={baselineLine}
        />

        {/* Actual Metric Line */}
        <polyline
          fill="none"
          stroke="#d5dde6"
          strokeWidth="2.2"
          strokeLinejoin="round"
          strokeLinecap="round"
          points={valueLine}
        />

        {/* Anomaly Markers */}
        {points.map((p, idx) =>
          p.is_anomaly ? (
            <circle
              key={`${p.ts_iso}-${idx}`}
              cx={xAt(idx)}
              cy={yAt(p.value)}
              r="4.5"
              fill="#f87171"
              stroke="#101418"
              strokeWidth="1.5"
            >
              <title>{`${p.ts_iso.slice(11, 19)} UTC | ${p.metric_name}=${p.value} (Z=${p.z_score})`}</title>
            </circle>
          ) : null,
        )}

        {/* X-Axis start/mid/end UTC labels */}
        {[0, Math.floor((points.length - 1) / 2), points.length - 1].map((idx, pos) => (
          <text
            key={`${idx}-${pos}`}
            x={xAt(idx)}
            y={height - 8}
            textAnchor={pos === 0 ? "start" : pos === 2 ? "end" : "middle"}
            fontSize="10"
            fill="#8b98a8"
          >
            {points[idx].ts_iso.slice(11, 16)}Z
          </text>
        ))}
      </svg>

      <figcaption className="chart-caption">
        {metricLabel} · Peak |Z| = <strong>{Math.abs(peakPoint.z_score).toFixed(2)}</strong> ·{" "}
        {anomalies.length} breaches above seasonal ±3σ upper bound.
      </figcaption>
    </figure>
  );
}
