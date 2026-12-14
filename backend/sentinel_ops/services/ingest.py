"""Bounded live telemetry ingestion service with auto-citation IDs and rolling baselines.

Bridges external collectors (Vector.dev, Fluent Bit, GoFlow2, Telegraf, or live lab
simulators) into SentinelOps's columnar TelemetryStore while preserving all invariants:
- `tenant_id` is supplied ONLY by server-verified `X-Ingest-Key` binding (never client body).
- Raw logs & NetFlows without IDs receive canonical `LOG-LIVE-*` / `FLOW-LIVE-*` IDs
  compatible with `RuntimeVerificationGate` and bidirectional Console citations.
- Missing baselines are computed from robust non-anomalous rolling history so live
  attack spikes trigger accurate `|Z-Score| >= 3.0` breaches without poisoning the baseline.
- Newly observed hosts automatically receive a default `v1` `DevicePolicy` record so
  human-approved remediations work immediately on zero-seed live deployments.
"""
from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Sequence
from typing import Any

from sentinel_ops.domain.audit_crypto import format_utc_iso, parse_utc_iso, utc_now
from sentinel_ops.domain.errors import ValidationFailedError
from sentinel_ops.domain.models import (
    AuthContext,
    DevicePolicy,
    IngestLogItem,
    IngestMetricItem,
    IngestNetFlowItem,
    Role,
)
from sentinel_ops.ports.state_audit import StateAndAuditStore
from sentinel_ops.ports.telemetry import TelemetryStore


def _normalize_ts(ts_iso: str | None) -> tuple[str, float]:
    if not ts_iso:
        now = utc_now()
        return format_utc_iso(now), now.timestamp()
    try:
        dt = parse_utc_iso(ts_iso)
    except ValueError as exc:
        raise ValidationFailedError(f"Invalid ISO-8601 timestamp: '{ts_iso}'.") from exc
    return format_utc_iso(dt), dt.timestamp()


def _normalize_ip(raw_ip: str, *, field_name: str) -> str:
    try:
        return ipaddress.ip_address(raw_ip.strip()).compressed
    except ValueError as exc:
        raise ValidationFailedError(f"Invalid IP address in '{field_name}': '{raw_ip}'.") from exc


def _mint_id(prefix: str, ts_iso: str) -> str:
    compact = ts_iso[:19].replace("-", "").replace(":", "").replace("T", "")
    return f"{prefix}-LIVE-{compact}-{uuid.uuid4().hex[:8].upper()}"


class TelemetryIngestService:
    """Validates, normalizes, enriches, and persists bounded live telemetry batches."""

    def __init__(
        self,
        *,
        telemetry_store: TelemetryStore,
        state_store: StateAndAuditStore | None = None,
    ) -> None:
        self._telemetry = telemetry_store
        self._state = state_store
        self._known_policy_hosts: set[tuple[str, str]] = set()

    async def _ensure_host_policies(self, tenant_id: str, host_ids: set[str]) -> None:
        if self._state is None or not host_ids:
            return
        missing = [h for h in sorted(host_ids) if (tenant_id, h) not in self._known_policy_hosts]
        if not missing:
            return
        sys_auth = AuthContext(
            user_id="system-ingest",
            tenant_id=tenant_id,
            roles=frozenset({Role.L1_OPS}),
        )
        now_iso = format_utc_iso(utc_now())
        for host_id in missing:
            existing = await self._state.get_device_policy(sys_auth, host_id)
            if existing is None:
                await self._state.upsert_device_policy(
                    DevicePolicy(
                        policy_id=f"POL-{host_id}"[:80],
                        tenant_id=tenant_id,
                        target_resource=host_id,
                        current_version=1,
                        config_json={
                            "blocked_ips": [],
                            "dynamic_threshold": {"enabled": False},
                            "open_tickets": [],
                        },
                        updated_at_iso=now_iso,
                    )
                )
            self._known_policy_hosts.add((tenant_id, host_id))

    async def ingest_metrics(
        self, tenant_id: str, items: Sequence[IngestMetricItem]
    ) -> dict[str, Any]:
        baseline_cache: dict[tuple[str, str], tuple[float, float] | None] = {}
        rows: list[dict[str, Any]] = []
        hosts: set[str] = set()

        for item in items:
            ts_iso, ts_epoch = _normalize_ts(item.ts_iso)
            hosts.add(item.host_id)
            b_mean = item.baseline_mean
            b_std = item.baseline_std
            if b_mean is None or b_std is None:
                cache_key = (item.host_id, item.metric_name)
                if cache_key not in baseline_cache:
                    bl = await self._telemetry.get_metric_baseline(
                        tenant_id,
                        host_id=item.host_id,
                        metric_name=item.metric_name,
                    )
                    baseline_cache[cache_key] = (bl.mean, bl.std) if bl is not None else None
                cached = baseline_cache[cache_key]
                if cached is not None:
                    b_mean = cached[0] if b_mean is None else b_mean
                    b_std = cached[1] if b_std is None else b_std
                else:
                    # Cold start: seed baseline from the initial observation
                    b_mean = item.value if b_mean is None else b_mean
                    b_std = max(abs(b_mean) * 0.15, 0.02) if b_std is None else b_std
            rows.append(
                {
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": item.host_id,
                    "metric_name": item.metric_name,
                    "value": float(item.value),
                    "baseline_mean": float(b_mean),
                    "baseline_std": max(float(b_std), 1e-4),
                }
            )

        count = await self._telemetry.ingest_metrics(tenant_id, rows)
        await self._ensure_host_policies(tenant_id, hosts)
        return {"ingested": count, "hosts": sorted(hosts)}

    async def ingest_netflow(
        self, tenant_id: str, items: Sequence[IngestNetFlowItem]
    ) -> dict[str, Any]:
        baseline_cache: dict[str, tuple[float, float] | None] = {}
        rows: list[dict[str, Any]] = []
        hosts: set[str] = set()
        generated_ids: list[str] = []

        for item in items:
            ts_iso, ts_epoch = _normalize_ts(item.ts_iso)
            src_ip = _normalize_ip(item.src_ip, field_name="src_ip")
            dst_ip = _normalize_ip(item.dst_ip, field_name="dst_ip")
            flow_id = item.flow_id or _mint_id("FLOW", ts_iso)
            hosts.add(item.host_id)
            generated_ids.append(flow_id)

            b_out = item.baseline_bytes_out
            b_std = item.baseline_std
            if b_out is None or b_std is None:
                if item.host_id not in baseline_cache:
                    bl = await self._telemetry.get_netflow_baseline(
                        tenant_id, host_id=item.host_id
                    )
                    baseline_cache[item.host_id] = (bl.mean, bl.std) if bl is not None else None
                cached = baseline_cache[item.host_id]
                if cached is not None:
                    b_out = cached[0] if b_out is None else b_out
                    b_std = cached[1] if b_std is None else b_std
                else:
                    b_out = float(max(item.bytes_out, 1024)) if b_out is None else b_out
                    b_std = max(abs(b_out) * 0.25, 1024.0) if b_std is None else b_std

            rows.append(
                {
                    "flow_id": flow_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": item.host_id,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": int(item.dst_port),
                    "protocol": item.protocol.strip().upper(),
                    "bytes_out": int(item.bytes_out),
                    "bytes_in": int(item.bytes_in),
                    "packets": int(item.packets),
                    "baseline_bytes_out": float(b_out),
                    "baseline_std": max(float(b_std), 1.0),
                }
            )

        count = await self._telemetry.ingest_netflow(tenant_id, rows)
        await self._ensure_host_policies(tenant_id, hosts)
        return {
            "ingested": count,
            "hosts": sorted(hosts),
            "sample_flow_ids": generated_ids[:10],
        }

    async def ingest_logs(
        self, tenant_id: str, items: Sequence[IngestLogItem]
    ) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        hosts: set[str] = set()
        generated_ids: list[str] = []

        for item in items:
            ts_iso, ts_epoch = _normalize_ts(item.ts_iso)
            src_ip = (
                _normalize_ip(item.src_ip, field_name="src_ip")
                if item.src_ip is not None
                else None
            )
            log_id = item.log_id or _mint_id("LOG", ts_iso)
            hosts.add(item.host_id)
            generated_ids.append(log_id)
            rows.append(
                {
                    "log_id": log_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": item.host_id,
                    "severity": item.severity.value,
                    "src_ip": src_ip,
                    "facility": item.facility.strip().lower(),
                    "message": item.message,
                }
            )

        count = await self._telemetry.ingest_logs(tenant_id, rows)
        await self._ensure_host_policies(tenant_id, hosts)
        return {
            "ingested": count,
            "hosts": sorted(hosts),
            "sample_log_ids": generated_ids[:10],
        }
