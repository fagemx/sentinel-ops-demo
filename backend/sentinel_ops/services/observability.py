"""LLMOps Observability: Prometheus Exposition Metrics & OpenTelemetry Tracing.

Tracks real-time production AI & AIOps telemetry with bounded memory:
- LLM inference request volume, outcomes (`ok`, `timeout`, `unavailable`, `rate_limited`),
  latency histograms (P50 / P95 / P99), in-flight concurrency, and prompt/completion tokens.
- Capability Tool execution latency & security-guard block counts.
- Runtime Verification Gate pass/retry/degradation/hallucination-intercept counters.
- Two-stage Reranker latency & call counts.
- Optional OpenTelemetry span emission (`opentelemetry.trace`) with zero-overhead no-op fallback.

Security: NEVER exposes tenant IDs, usernames, prompts, or secrets in Prometheus labels.
"""
from __future__ import annotations

import statistics
import threading
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

try:
    from opentelemetry import trace as _otel_trace
except ImportError:  # pragma: no cover - optional in ultra-minimal runtimes
    _otel_trace = None

_LATENCY_BUCKETS_MS: tuple[float, ...] = (
    10.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
    12000.0,
    30000.0,
    60000.0,
)
_MAX_ROLLING_SAMPLES = 500


@contextmanager
def start_span(name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]:
    """Emit an OpenTelemetry span when opentelemetry-api is available; otherwise no-op."""
    if _otel_trace is None:
        yield None
        return
    tracer = _otel_trace.get_tracer("sentinel_ops")
    with tracer.start_as_current_span(name) as span:
        if attributes:
            for key, val in attributes.items():
                if val is not None:
                    span.set_attribute(key, val)
        yield span


def _escape_prom_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


class _HistogramAccumulator:
    """Bounded-memory Prometheus histogram + rolling percentile tracker."""

    def __init__(self, buckets: tuple[float, ...] = _LATENCY_BUCKETS_MS) -> None:
        self.buckets = buckets
        self.bucket_counts = [0 for _ in buckets]
        self.total_count = 0
        self.total_sum = 0.0
        self.rolling: deque[float] = deque(maxlen=_MAX_ROLLING_SAMPLES)

    def observe(self, value_ms: float) -> None:
        val = max(0.0, float(value_ms))
        self.total_count += 1
        self.total_sum += val
        self.rolling.append(val)
        for idx, bound in enumerate(self.buckets):
            if val <= bound:
                self.bucket_counts[idx] += 1

    def percentiles(self) -> dict[str, float]:
        vals = list(self.rolling)
        if not vals:
            return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "mean_ms": 0.0, "count": 0}
        return {
            "p50_ms": _percentile(vals, 50),
            "p95_ms": _percentile(vals, 95),
            "p99_ms": _percentile(vals, 99),
            "mean_ms": round(statistics.mean(vals), 2),
            "count": self.total_count,
        }


class LLMOpsMetricsRegistry:
    """Thread-safe aggregate metrics registry exporting Prometheus text & JSON summaries."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._llm_requests: dict[tuple[str, str], int] = {}
        self._llm_tokens: dict[tuple[str, str], int] = {}
        self._llm_latency = _HistogramAccumulator()

        self._tool_calls: dict[tuple[str, str], int] = {}
        self._tool_latency = _HistogramAccumulator()

        self._gate_outcomes: dict[str, int] = {}
        self._reranker_calls: dict[str, int] = {}
        self._reranker_latency = _HistogramAccumulator()
        self._proposal_events: dict[tuple[str, str], int] = {}

    def record_llm_call(
        self,
        *,
        mode: str,
        outcome: str,
        latency_ms: float,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
    ) -> None:
        with self._lock:
            key = (mode, outcome)
            self._llm_requests[key] = self._llm_requests.get(key, 0) + 1
            self._llm_latency.observe(latency_ms)
            if prompt_tokens > 0:
                pk = (mode, "prompt")
                self._llm_tokens[pk] = self._llm_tokens.get(pk, 0) + int(prompt_tokens)
            if completion_tokens > 0:
                ck = (mode, "completion")
                self._llm_tokens[ck] = self._llm_tokens.get(ck, 0) + int(completion_tokens)

    def record_tool_call(self, *, tool_name: str, status: str, duration_ms: float) -> None:
        with self._lock:
            key = (tool_name, status)
            self._tool_calls[key] = self._tool_calls.get(key, 0) + 1
            self._tool_latency.observe(duration_ms)

    def record_gate_outcome(self, *, gate_status: str) -> None:
        with self._lock:
            self._gate_outcomes[gate_status] = self._gate_outcomes.get(gate_status, 0) + 1

    def record_reranker_call(self, *, provider: str, duration_ms: float) -> None:
        with self._lock:
            self._reranker_calls[provider] = self._reranker_calls.get(provider, 0) + 1
            self._reranker_latency.observe(duration_ms)

    def record_proposal_event(self, *, action_type: str, event: str) -> None:
        with self._lock:
            key = (action_type, event)
            self._proposal_events[key] = self._proposal_events.get(key, 0) + 1

    def snapshot(self, *, inflight_llm: int = 0) -> dict[str, Any]:
        with self._lock:
            total_gate = sum(self._gate_outcomes.values())
            degraded_gate = sum(
                cnt for status, cnt in self._gate_outcomes.items() if status.startswith("degraded")
            )
            citation_intercepts = self._gate_outcomes.get("degraded_citation_mismatch", 0) + self._gate_outcomes.get(
                "passed_after_retry", 0
            )
            return {
                "llm": {
                    "inflight": inflight_llm,
                    "requests": {f"{m}:{o}": c for (m, o), c in sorted(self._llm_requests.items())},
                    "tokens": {f"{m}:{d}": c for (m, d), c in sorted(self._llm_tokens.items())},
                    "latency": self._llm_latency.percentiles(),
                },
                "tools": {
                    "calls": {f"{t}:{s}": c for (t, s), c in sorted(self._tool_calls.items())},
                    "latency": self._tool_latency.percentiles(),
                },
                "runtime_gate": {
                    "outcomes": dict(sorted(self._gate_outcomes.items())),
                    "total_investigations": total_gate,
                    "degraded_count": degraded_gate,
                    "degradation_rate": round(degraded_gate / total_gate, 4) if total_gate else 0.0,
                    "citation_intercept_or_retry_count": citation_intercepts,
                },
                "reranker": {
                    "calls": dict(sorted(self._reranker_calls.items())),
                    "latency": self._reranker_latency.percentiles(),
                },
                "proposals": {f"{a}:{e}": c for (a, e), c in sorted(self._proposal_events.items())},
            }

    def render_prometheus(self, *, inflight_llm: int = 0) -> str:
        """Render Prometheus exposition format (text/plain; version=0.0.4)."""
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP sentinelops_llm_inflight_requests Current in-flight LLM calls guarded by semaphore.")
            lines.append("# TYPE sentinelops_llm_inflight_requests gauge")
            lines.append(f"sentinelops_llm_inflight_requests {int(inflight_llm)}")

            lines.append("# HELP sentinelops_llm_requests_total Total LLM inference requests by mode and outcome.")
            lines.append("# TYPE sentinelops_llm_requests_total counter")
            for (mode, outcome), count in sorted(self._llm_requests.items()):
                lines.append(
                    f'sentinelops_llm_requests_total{{mode="{_escape_prom_label(mode)}",outcome="{_escape_prom_label(outcome)}"}} {count}'
                )

            lines.append("# HELP sentinelops_llm_tokens_total Total LLM prompt and completion tokens.")
            lines.append("# TYPE sentinelops_llm_tokens_total counter")
            for (mode, direction), count in sorted(self._llm_tokens.items()):
                lines.append(
                    f'sentinelops_llm_tokens_total{{mode="{_escape_prom_label(mode)}",direction="{_escape_prom_label(direction)}"}} {count}'
                )

            self._append_histogram(
                lines,
                metric_name="sentinelops_llm_latency_ms",
                help_text="LLM inference latency distribution in milliseconds.",
                hist=self._llm_latency,
            )

            lines.append("# HELP sentinelops_tool_calls_total Total capability tool calls by tool and status.")
            lines.append("# TYPE sentinelops_tool_calls_total counter")
            for (tool_name, status), count in sorted(self._tool_calls.items()):
                lines.append(
                    f'sentinelops_tool_calls_total{{tool_name="{_escape_prom_label(tool_name)}",status="{_escape_prom_label(status)}"}} {count}'
                )

            self._append_histogram(
                lines,
                metric_name="sentinelops_tool_latency_ms",
                help_text="Capability tool execution latency distribution in milliseconds.",
                hist=self._tool_latency,
            )

            lines.append("# HELP sentinelops_runtime_gate_outcomes_total Runtime Verification Gate outcomes.")
            lines.append("# TYPE sentinelops_runtime_gate_outcomes_total counter")
            for gate_status, count in sorted(self._gate_outcomes.items()):
                lines.append(
                    f'sentinelops_runtime_gate_outcomes_total{{gate_status="{_escape_prom_label(gate_status)}"}} {count}'
                )

            lines.append("# HELP sentinelops_reranker_calls_total Two-stage RAG reranker invocations.")
            lines.append("# TYPE sentinelops_reranker_calls_total counter")
            for provider, count in sorted(self._reranker_calls.items()):
                lines.append(
                    f'sentinelops_reranker_calls_total{{provider="{_escape_prom_label(provider)}"}} {count}'
                )

            self._append_histogram(
                lines,
                metric_name="sentinelops_reranker_latency_ms",
                help_text="Two-stage RAG reranker latency distribution in milliseconds.",
                hist=self._reranker_latency,
            )

            lines.append("# HELP sentinelops_proposal_events_total Action Diff proposal lifecycle counters.")
            lines.append("# TYPE sentinelops_proposal_events_total counter")
            for (action_type, event), count in sorted(self._proposal_events.items()):
                lines.append(
                    f'sentinelops_proposal_events_total{{action_type="{_escape_prom_label(action_type)}",event="{_escape_prom_label(event)}"}} {count}'
                )

        return "\n".join(lines) + "\n"

    @staticmethod
    def _append_histogram(
        lines: list[str], *, metric_name: str, help_text: str, hist: _HistogramAccumulator
    ) -> None:
        lines.append(f"# HELP {metric_name} {help_text}")
        lines.append(f"# TYPE {metric_name} histogram")
        for bound, count in zip(hist.buckets, hist.bucket_counts, strict=True):
            lines.append(f'{metric_name}_bucket{{le="{bound:g}"}} {count}')
        lines.append(f'{metric_name}_bucket{{le="+Inf"}} {hist.total_count}')
        lines.append(f"{metric_name}_sum {hist.total_sum:.2f}")
        lines.append(f"{metric_name}_count {hist.total_count}")
