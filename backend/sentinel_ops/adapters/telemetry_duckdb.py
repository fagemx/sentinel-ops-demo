"""DuckDB columnar OLAP TelemetryStore adapter for embedded CI & laptop demo mode.

Implements bounded, tenant-pinned, strictly parameterized SQL queries over
SNMP metrics, NetFlow events, and Syslog records with seasonal dynamic
threshold Z-Score calculation and Drain template aggregation.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

import duckdb

from sentinel_ops.domain.audit_crypto import format_utc_iso, parse_utc_iso, utc_now
from sentinel_ops.domain.drain import extract_log_template
from sentinel_ops.domain.errors import ValidationFailedError
from sentinel_ops.domain.models import (
    SEVERITY_ORDER,
    AuthContext,
    LogRecord,
    LogSearchResult,
    LogTemplateStat,
    MetricType,
    NetFlowRecord,
    Severity,
    TelemetryBaseline,
    TelemetryPoint,
    TelemetrySummary,
)

_HOST_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
MAX_LOOKBACK_MINUTES = 4320
MIN_LOOKBACK_MINUTES = 5
MAX_LOG_LIMIT = 200

_METRIC_NAME_MAP: dict[MetricType, tuple[str, ...]] = {
    MetricType.CPU_MEM: ("cpu_pct", "mem_pct"),
    MetricType.INTERFACE_DROP: ("interface_drop_pct", "crc_errors_per_min"),
    MetricType.OUTBOUND_SPIKE: ("outbound_mbps",),
    MetricType.NETFLOW_TOP_TALKERS: ("outbound_mbps",),
}


def validate_telemetry_bounds(
    *,
    host_id: str | None = None,
    lookback_minutes: int = 180,
    limit: int = 50,
    src_ip: str | None = None,
    keyword: str | None = None,
) -> tuple[str | None, int, int, str | None, str | None]:
    """Validate bounded query parameters and IP/keyword safety (RT-09)."""
    if lookback_minutes < MIN_LOOKBACK_MINUTES or lookback_minutes > MAX_LOOKBACK_MINUTES:
        raise ValidationFailedError(
            f"lookback_minutes must be between {MIN_LOOKBACK_MINUTES} and {MAX_LOOKBACK_MINUTES}."
        )
    if limit < 1 or limit > MAX_LOG_LIMIT:
        raise ValidationFailedError(f"limit must be between 1 and {MAX_LOG_LIMIT}.")

    clean_host: str | None = None
    if host_id is not None and host_id.strip():
        clean_host = host_id.strip()
        if not _HOST_ID_RE.match(clean_host):
            raise ValidationFailedError(f"Invalid host_id format: '{clean_host}'.")

    clean_ip: str | None = None
    if src_ip is not None and src_ip.strip():
        raw_ip = src_ip.strip()
        try:
            clean_ip = ipaddress.ip_address(raw_ip).compressed
        except ValueError as exc:
            raise ValidationFailedError(f"Invalid src_ip address: '{raw_ip}'.") from exc

    clean_kw: str | None = None
    if keyword is not None and keyword.strip():
        clean_kw = keyword.strip()
        if len(clean_kw) > 80:
            raise ValidationFailedError("keyword length must be <= 80 characters.")

    return clean_host, lookback_minutes, limit, clean_ip, clean_kw


class DuckDBTelemetryStore:
    """In-process columnar OLAP store backed by DuckDB."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = duckdb.connect(database=db_path)
        self._lock = asyncio.Lock()
        self._bootstrap_schema()

    def _bootstrap_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snmp_metrics (
                tenant_id VARCHAR NOT NULL,
                ts_iso VARCHAR NOT NULL,
                ts_epoch DOUBLE NOT NULL,
                host_id VARCHAR NOT NULL,
                metric_name VARCHAR NOT NULL,
                value DOUBLE NOT NULL,
                baseline_mean DOUBLE NOT NULL,
                baseline_std DOUBLE NOT NULL
            );

            CREATE TABLE IF NOT EXISTS netflow_events (
                flow_id VARCHAR NOT NULL,
                tenant_id VARCHAR NOT NULL,
                ts_iso VARCHAR NOT NULL,
                ts_epoch DOUBLE NOT NULL,
                host_id VARCHAR NOT NULL,
                src_ip VARCHAR NOT NULL,
                dst_ip VARCHAR NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol VARCHAR NOT NULL,
                bytes_out BIGINT NOT NULL,
                bytes_in BIGINT NOT NULL,
                packets BIGINT NOT NULL,
                baseline_bytes_out DOUBLE NOT NULL,
                baseline_std DOUBLE NOT NULL
            );

            CREATE TABLE IF NOT EXISTS syslog_events (
                log_id VARCHAR NOT NULL,
                tenant_id VARCHAR NOT NULL,
                ts_iso VARCHAR NOT NULL,
                ts_epoch DOUBLE NOT NULL,
                host_id VARCHAR NOT NULL,
                severity VARCHAR NOT NULL,
                severity_rank INTEGER NOT NULL,
                src_ip VARCHAR,
                facility VARCHAR NOT NULL,
                template_id VARCHAR NOT NULL,
                template_pattern VARCHAR NOT NULL,
                message VARCHAR NOT NULL
            );
            """
        )

    def close(self) -> None:
        self._conn.close()

    async def ping(self) -> bool:
        async with self._lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)

    def _bulk_insert_json(
        self,
        table: str,
        col_specs: Sequence[tuple[str, str]],
        records: list[dict[str, Any]],
    ) -> None:
        """Bulk insert via DuckDB native C++ `from_json(?, ?)` (2 params total, <10ms/batch).

        Avoids DuckDB Python per-element optional-dependency sniffing while keeping
        100% parameterized SQL binding and strict column typing.
        """
        if not records:
            return
        col_names = ", ".join(name for name, _ in col_specs)
        select_exprs = ", ".join(f"r.{name}" for name, _ in col_specs)
        schema_json = json.dumps([{name: dtype for name, dtype in col_specs}])
        payload_json = json.dumps(records, ensure_ascii=False)
        self._conn.execute(
            f"INSERT INTO {table} ({col_names}) SELECT {select_exprs} "
            "FROM (SELECT unnest(from_json(?, ?)) AS r)",
            [payload_json, schema_json],
        )

    async def ingest_metrics(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        payload = []
        for row in rows:
            ts_iso = str(row.get("ts_iso") or format_utc_iso(utc_now()))
            ts_epoch = float(row.get("ts_epoch") or parse_utc_iso(ts_iso).timestamp())
            payload.append(
                {
                    "tenant_id": tenant_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": str(row["host_id"]),
                    "metric_name": str(row["metric_name"]),
                    "value": float(row["value"]),
                    "baseline_mean": float(row.get("baseline_mean", row["value"])),
                    "baseline_std": max(float(row.get("baseline_std", 1.0)), 1e-4),
                }
            )
        async with self._lock:
            self._bulk_insert_json(
                "snmp_metrics",
                (
                    ("tenant_id", "VARCHAR"),
                    ("ts_iso", "VARCHAR"),
                    ("ts_epoch", "DOUBLE"),
                    ("host_id", "VARCHAR"),
                    ("metric_name", "VARCHAR"),
                    ("value", "DOUBLE"),
                    ("baseline_mean", "DOUBLE"),
                    ("baseline_std", "DOUBLE"),
                ),
                payload,
            )
        return len(payload)

    async def ingest_netflow(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        payload = []
        for row in rows:
            ts_iso = str(row.get("ts_iso") or format_utc_iso(utc_now()))
            ts_epoch = float(row.get("ts_epoch") or parse_utc_iso(ts_iso).timestamp())
            payload.append(
                {
                    "flow_id": str(row["flow_id"]),
                    "tenant_id": tenant_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": str(row["host_id"]),
                    "src_ip": str(row["src_ip"]),
                    "dst_ip": str(row["dst_ip"]),
                    "dst_port": int(row["dst_port"]),
                    "protocol": str(row.get("protocol", "TCP")),
                    "bytes_out": int(row["bytes_out"]),
                    "bytes_in": int(row.get("bytes_in", 0)),
                    "packets": int(row.get("packets", 1)),
                    "baseline_bytes_out": float(row.get("baseline_bytes_out", 1024.0)),
                    "baseline_std": max(float(row.get("baseline_std", 512.0)), 1.0),
                }
            )
        async with self._lock:
            self._bulk_insert_json(
                "netflow_events",
                (
                    ("flow_id", "VARCHAR"),
                    ("tenant_id", "VARCHAR"),
                    ("ts_iso", "VARCHAR"),
                    ("ts_epoch", "DOUBLE"),
                    ("host_id", "VARCHAR"),
                    ("src_ip", "VARCHAR"),
                    ("dst_ip", "VARCHAR"),
                    ("dst_port", "INTEGER"),
                    ("protocol", "VARCHAR"),
                    ("bytes_out", "BIGINT"),
                    ("bytes_in", "BIGINT"),
                    ("packets", "BIGINT"),
                    ("baseline_bytes_out", "DOUBLE"),
                    ("baseline_std", "DOUBLE"),
                ),
                payload,
            )
        return len(payload)

    async def ingest_logs(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        payload = []
        for row in rows:
            ts_iso = str(row.get("ts_iso") or format_utc_iso(utc_now()))
            ts_epoch = float(row.get("ts_epoch") or parse_utc_iso(ts_iso).timestamp())
            sev = Severity(str(row.get("severity", "INFO")).upper())
            message = str(row["message"])
            tpl_id = row.get("template_id")
            tpl_pat = row.get("template_pattern")
            if not tpl_id or not tpl_pat:
                tpl_id, tpl_pat = extract_log_template(message)
            raw_src_ip = row.get("src_ip")
            norm_src_ip = ipaddress.ip_address(str(raw_src_ip)).compressed if raw_src_ip else None
            payload.append(
                {
                    "log_id": str(row["log_id"]),
                    "tenant_id": tenant_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": ts_epoch,
                    "host_id": str(row["host_id"]),
                    "severity": sev.value,
                    "severity_rank": SEVERITY_ORDER[sev],
                    "src_ip": norm_src_ip,
                    "facility": str(row.get("facility", "syslog")),
                    "template_id": str(tpl_id),
                    "template_pattern": str(tpl_pat),
                    "message": message,
                }
            )
        async with self._lock:
            self._bulk_insert_json(
                "syslog_events",
                (
                    ("log_id", "VARCHAR"),
                    ("tenant_id", "VARCHAR"),
                    ("ts_iso", "VARCHAR"),
                    ("ts_epoch", "DOUBLE"),
                    ("host_id", "VARCHAR"),
                    ("severity", "VARCHAR"),
                    ("severity_rank", "INTEGER"),
                    ("src_ip", "VARCHAR"),
                    ("facility", "VARCHAR"),
                    ("template_id", "VARCHAR"),
                    ("template_pattern", "VARCHAR"),
                    ("message", "VARCHAR"),
                ),
                payload,
            )
        return len(payload)

    async def query_telemetry_metrics(
        self,
        auth: AuthContext,
        *,
        host_id: str | None,
        metric_type: MetricType,
        lookback_minutes: int,
    ) -> TelemetrySummary:
        clean_host, lb_mins, _, _, _ = validate_telemetry_bounds(
            host_id=host_id, lookback_minutes=lookback_minutes, limit=50
        )
        cutoff_epoch = (utc_now() - timedelta(minutes=lb_mins)).timestamp()
        metric_names = _METRIC_NAME_MAP[metric_type]

        async with self._lock:
            # Parameterized placeholders for static metric_name enum members
            in_placeholders = ", ".join("?" for _ in metric_names)
            m_params: list[Any] = [auth.tenant_id, cutoff_epoch, *metric_names]
            host_clause = ""
            if clean_host is not None:
                host_clause = " AND host_id = ?"
                m_params.append(clean_host)

            metric_sql = f"""
                SELECT
                    ts_iso,
                    host_id,
                    metric_name,
                    value,
                    baseline_mean,
                    baseline_std,
                    baseline_mean + 3.0 * baseline_std AS upper_bound,
                    GREATEST(0.0, baseline_mean - 3.0 * baseline_std) AS lower_bound,
                    (value - baseline_mean) / GREATEST(baseline_std, 0.0001) AS z_score
                FROM snmp_metrics
                WHERE tenant_id = ?
                  AND ts_epoch >= ?
                  AND metric_name IN ({in_placeholders})
                  {host_clause}
                ORDER BY ts_epoch ASC
                LIMIT 200
            """
            metric_rows = self._conn.execute(metric_sql, m_params).fetchall()

            nf_params: list[Any] = [auth.tenant_id, cutoff_epoch]
            nf_host_clause = ""
            if clean_host is not None:
                nf_host_clause = " AND host_id = ?"
                nf_params.append(clean_host)

            netflow_sql = f"""
                SELECT
                    flow_id,
                    tenant_id,
                    ts_iso,
                    host_id,
                    src_ip,
                    dst_ip,
                    dst_port,
                    protocol,
                    bytes_out,
                    bytes_in,
                    packets,
                    baseline_bytes_out,
                    (CAST(bytes_out AS DOUBLE) - baseline_bytes_out) / GREATEST(baseline_std, 1.0) AS z_score
                FROM netflow_events
                WHERE tenant_id = ?
                  AND ts_epoch >= ?
                  {nf_host_clause}
                ORDER BY bytes_out DESC, z_score DESC
                LIMIT 25
            """
            nf_rows = self._conn.execute(netflow_sql, nf_params).fetchall()

        points: list[TelemetryPoint] = []
        for r in metric_rows:
            z_val = round(float(r[8]), 2)
            points.append(
                TelemetryPoint(
                    ts_iso=str(r[0]),
                    host_id=str(r[1]),
                    metric_name=str(r[2]),
                    value=round(float(r[3]), 3),
                    baseline_mean=round(float(r[4]), 3),
                    baseline_std=round(float(r[5]), 3),
                    upper_bound=round(float(r[6]), 3),
                    lower_bound=round(float(r[7]), 3),
                    z_score=z_val,
                    is_anomaly=abs(z_val) >= 3.0,
                )
            )

        top_talkers: list[NetFlowRecord] = [
            NetFlowRecord(
                flow_id=str(r[0]),
                tenant_id=str(r[1]),
                ts_iso=str(r[2]),
                host_id=str(r[3]),
                src_ip=str(r[4]),
                dst_ip=str(r[5]),
                dst_port=int(r[6]),
                protocol=str(r[7]),
                bytes_out=int(r[8]),
                bytes_in=int(r[9]),
                packets=int(r[10]),
                baseline_bytes_out=round(float(r[11]), 2),
                z_score=round(float(r[12]), 2),
            )
            for r in nf_rows
        ]

        anomaly_count = sum(1 for p in points if p.is_anomaly)
        flow_anomalies = sum(1 for f in top_talkers if abs(f.z_score) >= 3.0)
        all_z = [abs(p.z_score) for p in points] + [abs(f.z_score) for f in top_talkers]
        max_z = round(max(all_z), 2) if all_z else 0.0
        evidence_ids = [f.flow_id for f in top_talkers]

        scope = clean_host or "all-hosts"
        summary_text = (
            f"Telemetry ({metric_type.value}) for {scope} over last {lb_mins}m: "
            f"{len(points)} metric samples ({anomaly_count} dynamic-threshold breaches), "
            f"{len(top_talkers)} NetFlow records ({flow_anomalies} anomalous flows), peak |Z|={max_z}."
        )
        return TelemetrySummary(
            host_id=clean_host,
            metric_type=metric_type,
            lookback_minutes=lb_mins,
            points=points,
            top_talkers=top_talkers,
            anomaly_count=anomaly_count + flow_anomalies,
            max_z_score=max_z,
            summary_text=summary_text,
            evidence_ids=evidence_ids,
        )

    async def search_structured_logs(
        self,
        auth: AuthContext,
        *,
        host_id: str | None = None,
        severity_min: Severity | None = None,
        src_ip: str | None = None,
        keyword: str | None = None,
        lookback_minutes: int = 180,
        limit: int = 50,
    ) -> LogSearchResult:
        clean_host, lb_mins, clean_limit, clean_ip, clean_kw = validate_telemetry_bounds(
            host_id=host_id,
            lookback_minutes=lookback_minutes,
            limit=limit,
            src_ip=src_ip,
            keyword=keyword,
        )
        cutoff_epoch = (utc_now() - timedelta(minutes=lb_mins)).timestamp()

        clauses = ["tenant_id = ?", "ts_epoch >= ?"]
        params: list[Any] = [auth.tenant_id, cutoff_epoch]

        if clean_host is not None:
            clauses.append("host_id = ?")
            params.append(clean_host)
        if severity_min is not None:
            clauses.append("severity_rank >= ?")
            params.append(SEVERITY_ORDER[severity_min])
        if clean_ip is not None:
            clauses.append("src_ip = ?")
            params.append(clean_ip)
        if clean_kw is not None:
            # RT-09: Literal case-insensitive substring check only (never LIKE/regex)
            clauses.append("contains(lower(message), lower(?))")
            params.append(clean_kw)

        where_sql = " AND ".join(clauses)

        async with self._lock:
            count_row = self._conn.execute(
                f"SELECT COUNT(*) FROM syslog_events WHERE {where_sql}",
                params,
            ).fetchone()
            total_matched = int(count_row[0]) if count_row else 0

            tpl_rows = self._conn.execute(
                f"""
                SELECT
                    template_id,
                    template_pattern,
                    COUNT(*) AS cnt,
                    MIN(log_id) AS sample_log_id,
                    ANY_VALUE(severity) AS sev
                FROM syslog_events
                WHERE {where_sql}
                GROUP BY template_id, template_pattern
                ORDER BY cnt DESC, template_id ASC
                LIMIT 15
                """,
                params,
            ).fetchall()

            log_rows = self._conn.execute(
                f"""
                SELECT
                    log_id, tenant_id, ts_iso, host_id, severity, src_ip,
                    facility, template_id, template_pattern, message
                FROM syslog_events
                WHERE {where_sql}
                ORDER BY ts_epoch DESC, log_id DESC
                LIMIT ?
                """,
                [*params, clean_limit],
            ).fetchall()

        templates = [
            LogTemplateStat(
                template_id=str(r[0]),
                pattern=str(r[1]),
                count=int(r[2]),
                sample_log_id=str(r[3]),
                severity=Severity(str(r[4])),
            )
            for r in tpl_rows
        ]
        records = [
            LogRecord(
                log_id=str(r[0]),
                tenant_id=str(r[1]),
                ts_iso=str(r[2]),
                host_id=str(r[3]),
                severity=Severity(str(r[4])),
                src_ip=str(r[5]) if r[5] is not None else None,
                facility=str(r[6]),
                template_id=str(r[7]),
                template_pattern=str(r[8]),
                message=str(r[9]),
            )
            for r in log_rows
        ]
        return LogSearchResult(
            total_matched=total_matched,
            templates=templates,
            records=records,
            evidence_ids=[r.log_id for r in records],
        )

    async def get_overview_stats(
        self,
        auth: AuthContext,
        *,
        host_id: str | None = None,
        lookback_minutes: int = 180,
        limit: int = 50,
    ) -> dict[str, Any]:
        outbound = await self.query_telemetry_metrics(
            auth,
            host_id=host_id,
            metric_type=MetricType.OUTBOUND_SPIKE,
            lookback_minutes=lookback_minutes,
        )
        iface = await self.query_telemetry_metrics(
            auth,
            host_id=host_id,
            metric_type=MetricType.INTERFACE_DROP,
            lookback_minutes=lookback_minutes,
        )
        cpu = await self.query_telemetry_metrics(
            auth,
            host_id=host_id,
            metric_type=MetricType.CPU_MEM,
            lookback_minutes=lookback_minutes,
        )
        logs = await self.search_structured_logs(
            auth,
            host_id=host_id,
            lookback_minutes=lookback_minutes,
            limit=limit,
        )
        return {
            "tenant_id": auth.tenant_id,
            "host_id": host_id,
            "lookback_minutes": lookback_minutes,
            "outbound_metrics": [p.model_dump() for p in outbound.points],
            "interface_metrics": [p.model_dump() for p in iface.points],
            "cpu_mem_metrics": [p.model_dump() for p in cpu.points],
            "top_talkers": [f.model_dump() for f in outbound.top_talkers],
            "log_templates": [t.model_dump() for t in logs.templates],
            "recent_logs": [r.model_dump() for r in logs.records],
            "total_logs": logs.total_matched,
        }

    async def get_metric_baseline(
        self,
        tenant_id: str,
        *,
        host_id: str,
        metric_name: str,
        lookback_minutes: int = 180,
    ) -> TelemetryBaseline | None:
        """Compute robust non-anomalous rolling baseline so attack spikes do not poison mean/std."""
        cutoff_epoch = (utc_now() - timedelta(minutes=min(max(lookback_minutes, 5), MAX_LOOKBACK_MINUTES))).timestamp()
        async with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    count(*)::BIGINT,
                    avg(value)::DOUBLE,
                    coalesce(stddev_pop(value), 0.0)::DOUBLE
                FROM snmp_metrics
                WHERE tenant_id = ?
                  AND host_id = ?
                  AND metric_name = ?
                  AND ts_epoch >= ?
                  AND abs(value - baseline_mean) / greatest(baseline_std, 0.0001) < 3.0
                """,
                [tenant_id, host_id, metric_name, cutoff_epoch],
            ).fetchone()
        if not row or not row[0] or int(row[0]) == 0:
            return None
        cnt = int(row[0])
        mean_val = float(row[1])
        raw_std = float(row[2] or 0.0)
        std_val = max(raw_std, abs(mean_val) * 0.15, 0.02)
        return TelemetryBaseline(mean=round(mean_val, 4), std=round(std_val, 4), sample_count=cnt)

    async def get_netflow_baseline(
        self,
        tenant_id: str,
        *,
        host_id: str,
        lookback_minutes: int = 180,
    ) -> TelemetryBaseline | None:
        """Compute robust non-anomalous NetFlow bytes_out baseline over recent benign flows."""
        cutoff_epoch = (utc_now() - timedelta(minutes=min(max(lookback_minutes, 5), MAX_LOOKBACK_MINUTES))).timestamp()
        async with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    count(*)::BIGINT,
                    avg(CAST(bytes_out AS DOUBLE))::DOUBLE,
                    coalesce(stddev_pop(CAST(bytes_out AS DOUBLE)), 0.0)::DOUBLE
                FROM netflow_events
                WHERE tenant_id = ?
                  AND host_id = ?
                  AND ts_epoch >= ?
                  AND abs(CAST(bytes_out AS DOUBLE) - baseline_bytes_out) / greatest(baseline_std, 1.0) < 3.0
                """,
                [tenant_id, host_id, cutoff_epoch],
            ).fetchone()
        if not row or not row[0] or int(row[0]) == 0:
            return None
        cnt = int(row[0])
        mean_val = float(row[1])
        raw_std = float(row[2] or 0.0)
        std_val = max(raw_std, abs(mean_val) * 0.25, 1024.0)
        return TelemetryBaseline(mean=round(mean_val, 2), std=round(std_val, 2), sample_count=cnt)
