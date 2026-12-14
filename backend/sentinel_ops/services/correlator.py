"""Deterministic alert-storm Incident Correlator for live streaming telemetry.

Scans bounded read-only telemetry windows (OLAP metrics, NetFlow Top Talkers,
and ERROR/CRITICAL Syslog templates) and deterministically upserts/deduplicates
correlated Incident cards in PostgreSQL/SQLite — zero LLM required.

Also detects live post-mitigation recovery: once a previously breaching host's
most recent telemetry samples return inside `±2.5σ` and attack logs subside
(e.g. after a human approves `BLOCK_EXTERNAL_IP` and the perimeter firewall cuts
off the attacker), the incident automatically transitions `OPEN -> MITIGATED`
(and re-opens to `OPEN` if the attack resumes after a rollback).
"""
from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict
from datetime import timedelta

from sentinel_ops.domain.audit_crypto import format_utc_iso, parse_utc_iso, utc_now
from sentinel_ops.domain.models import (
    AuthContext,
    Incident,
    IncidentStatus,
    LogRecord,
    MetricType,
    NetFlowRecord,
    Role,
    Severity,
    TelemetryPoint,
)
from sentinel_ops.domain.network_guard import validate_external_block_ip
from sentinel_ops.ports.state_audit import StateAndAuditStore
from sentinel_ops.ports.telemetry import TelemetryStore

logger = logging.getLogger("sentinel_ops.correlator")

_ID_SAFE_RE = re.compile(r"[^A-Z0-9]+")


def _safe_host_tag(host_id: str) -> str:
    tag = _ID_SAFE_RE.sub("-", host_id.upper()).strip("-")
    return (tag[:20].rstrip("-")) or "HOST"


def _is_public_blockable(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        validate_external_block_ip(ip)
        return True
    except Exception:
        return False


class IncidentCorrelator:
    """Deterministic multi-source alert correlator (`TelemetryStore` -> `StateAndAuditStore`)."""

    def __init__(
        self,
        *,
        telemetry_store: TelemetryStore,
        state_store: StateAndAuditStore,
        lookback_minutes: int = 30,
        z_threshold: float = 3.0,
        recovery_z_threshold: float = 2.5,
        recovery_quiet_seconds: int = 12,
    ) -> None:
        self._telemetry = telemetry_store
        self._state = state_store
        self._lookback_minutes = max(5, min(lookback_minutes, 180))
        self._z_threshold = z_threshold
        self._recovery_z_threshold = recovery_z_threshold
        self._recovery_quiet_seconds = recovery_quiet_seconds

    async def correlate_tenant(self, tenant_id: str) -> list[Incident]:
        """Scan recent telemetry for `tenant_id` and upsert correlated incidents."""
        auth = AuthContext(
            user_id="system-correlator",
            tenant_id=tenant_id,
            roles=frozenset({Role.L1_OPS}),
        )
        outbound = await self._telemetry.query_telemetry_metrics(
            auth,
            host_id=None,
            metric_type=MetricType.OUTBOUND_SPIKE,
            lookback_minutes=self._lookback_minutes,
        )
        iface = await self._telemetry.query_telemetry_metrics(
            auth,
            host_id=None,
            metric_type=MetricType.INTERFACE_DROP,
            lookback_minutes=self._lookback_minutes,
        )
        logs = await self._telemetry.search_structured_logs(
            auth,
            severity_min=Severity.ERROR,
            lookback_minutes=self._lookback_minutes,
            limit=100,
        )

        outbound_by_host: dict[str, list[TelemetryPoint]] = defaultdict(list)
        for pt in outbound.points:
            outbound_by_host[pt.host_id].append(pt)

        flows_by_host: dict[str, list[NetFlowRecord]] = defaultdict(list)
        for fl in outbound.top_talkers:
            flows_by_host[fl.host_id].append(fl)

        iface_by_host: dict[str, list[TelemetryPoint]] = defaultdict(list)
        for pt in iface.points:
            iface_by_host[pt.host_id].append(pt)

        logs_by_host: dict[str, list[LogRecord]] = defaultdict(list)
        for rec in logs.records:
            logs_by_host[rec.host_id].append(rec)

        candidate_hosts = sorted(
            set(outbound_by_host) | set(flows_by_host) | set(iface_by_host) | set(logs_by_host)
        )
        now = utc_now()
        now_iso = format_utc_iso(now)
        upserted: list[Incident] = []

        for host_id in candidate_hosts:
            host_outbound = sorted(outbound_by_host.get(host_id, ()), key=lambda p: p.ts_iso)
            host_flows = flows_by_host.get(host_id, [])
            host_iface = sorted(iface_by_host.get(host_id, ()), key=lambda p: p.ts_iso)
            host_logs = logs_by_host.get(host_id, [])

            outbound_breaches = [p for p in host_outbound if abs(p.z_score) >= self._z_threshold]
            anomalous_flows = [f for f in host_flows if abs(f.z_score) >= self._z_threshold]
            iface_breaches = [p for p in host_iface if abs(p.z_score) >= self._z_threshold]
            critical_logs = [r for r in host_logs if r.severity == Severity.CRITICAL]

            has_outbound_or_sec = bool(
                outbound_breaches
                or anomalous_flows
                or len(host_logs) >= 3
                or len(critical_logs) >= 1
            )
            has_iface_only = bool(iface_breaches and not has_outbound_or_sec)
            if not has_outbound_or_sec and not has_iface_only:
                continue

            if has_iface_only:
                incident_id = f"INC-LIVE-{_safe_host_tag(host_id)}-DROP"
                category = "live_interface_drop"
                latest_points = host_iface[-2:]
                all_z = [abs(p.z_score) for p in host_iface]
            else:
                incident_id = f"INC-LIVE-{_safe_host_tag(host_id)}-SEC"
                category = "live_security_anomaly"
                latest_points = host_outbound[-2:]
                all_z = [abs(p.z_score) for p in host_outbound] + [
                    abs(f.z_score) for f in anomalous_flows
                ]

            peak_z = round(max(all_z), 2) if all_z else 0.0
            alert_count = (
                len(host_logs)
                + len(anomalous_flows)
                + len(outbound_breaches)
                + len(iface_breaches)
            )

            # Identify top external attacker IP across anomalous flows & high-severity logs
            ip_counts: Counter[str] = Counter()
            for fl in anomalous_flows:
                if _is_public_blockable(fl.src_ip):
                    ip_counts[fl.src_ip] += 2
            for rec in host_logs:
                if _is_public_blockable(rec.src_ip):
                    ip_counts[str(rec.src_ip)] += 1
            top_attacker_ip = ip_counts.most_common(1)[0][0] if ip_counts else None

            existing = await self._state.get_incident(auth, incident_id)

            # Determine live status: OPEN during active breach, MITIGATED once latest samples
            # return cleanly inside normal band and attack logs have quieted down.
            latest_metric_normal = bool(
                latest_points
                and all(abs(p.z_score) < self._recovery_z_threshold for p in latest_points)
            )
            recent_log_cutoff = now - timedelta(seconds=self._recovery_quiet_seconds)
            has_fresh_attack_log = any(
                parse_utc_iso(r.ts_iso) >= recent_log_cutoff for r in host_logs
            )
            if latest_metric_normal and not has_fresh_attack_log and (outbound_breaches or iface_breaches):
                status = IncidentStatus.MITIGATED
            else:
                status = IncidentStatus.OPEN

            severity = (
                Severity.CRITICAL
                if (critical_logs or peak_z >= 10.0)
                else Severity.ERROR
            )
            if has_iface_only:
                title = f"即時告警聚合：{host_id} 介面掉包與錯包率異常"
                summary = (
                    f"{host_id} 偵測到 {len(iface_breaches)} 次介面掉包基線偏離（Peak |Z|={peak_z}）。"
                    + ("最新採樣已回落至正常區間（已緩解）。" if status == IncidentStatus.MITIGATED else "")
                )
            else:
                title = f"即時告警聚合：{host_id} 異常外部流量與主機入侵事件"
                ip_part = f"主要外部來源 IP：{top_attacker_ip}。" if top_attacker_ip else ""
                status_part = (
                    "最新採樣流量與日誌已回落正常基線（已緩解）。"
                    if status == IncidentStatus.MITIGATED
                    else "攻擊與異常流量持續中，建議立即透過側邊欄調查並評估圍堵。"
                )
                summary = (
                    f"{host_id} 偵測到 {len(host_logs)} 筆高嚴重度日誌與 {len(anomalous_flows)} 筆異常 NetFlow"
                    f"（Peak |Z|={peak_z}）。{ip_part}{status_part}"
                )

            incident = Incident(
                incident_id=incident_id,
                tenant_id=tenant_id,
                title=title,
                summary=summary,
                severity=severity,
                status=status,
                primary_host_id=host_id,
                affected_hosts=[host_id],
                alert_count=max(alert_count, 1),
                anomaly_z_score=peak_z,
                category=category,
                created_at_iso=existing.created_at_iso if existing is not None else now_iso,
                updated_at_iso=now_iso,
            )
            await self._state.upsert_incident(incident)
            upserted.append(incident)

        return upserted
