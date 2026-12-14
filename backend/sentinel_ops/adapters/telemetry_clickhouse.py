"""ClickHouse HTTP OLAP TelemetryStore adapter for microservice Docker mode.

Enforces RT-01 least-privilege split:
- `sentinel_ingest` credentials are used ONLY for schema bootstrap and ingest_*.
- `sentinel_ro` credentials (engine-enforced readonly=1, allow_ddl=0, 128MB cap)
  are used exclusively for all read / AI Tool Calling queries.
Uses native ClickHouse HTTP query parameters (`param_*`) with zero SQL string
interpolation, and `positionCaseInsensitive` for literal substring matching (RT-09).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

import httpx

from sentinel_ops.adapters.telemetry_duckdb import (
    _METRIC_NAME_MAP,
    validate_telemetry_bounds,
)
from sentinel_ops.domain.audit_crypto import format_utc_iso, parse_utc_iso, utc_now
from sentinel_ops.domain.drain import extract_log_template
from sentinel_ops.domain.errors import StorageUnavailableError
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

logger = logging.getLogger("sentinel_ops.clickhouse")


class ClickHouseTelemetryStore:
    """Production ClickHouse OLAP store with strict ingest vs readonly credential separation."""

    def __init__(
        self,
        *,
        http_url: str,
        database: str,
        ingest_user: str,
        ingest_password: str,
        ro_user: str,
        ro_password: str,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._http_url = http_url.rstrip("/")
        self._database = database
        self._ingest_auth = (ingest_user, ingest_password)
        self._ro_auth = (ro_user, ro_password)
        self._timeout = timeout_seconds
        self._ingest_client: httpx.AsyncClient | None = None
        self._ro_client: httpx.AsyncClient | None = None

    def _get_client(self, *, use_ingest: bool) -> httpx.AsyncClient:
        """Lazily create separate Keep-Alive pools for ingest vs readonly roles."""
        limits = httpx.Limits(max_connections=16, max_keepalive_connections=8)
        if use_ingest:
            if self._ingest_client is None or self._ingest_client.is_closed:
                self._ingest_client = httpx.AsyncClient(timeout=self._timeout, limits=limits)
            return self._ingest_client
        if self._ro_client is None or self._ro_client.is_closed:
            self._ro_client = httpx.AsyncClient(timeout=self._timeout, limits=limits)
        return self._ro_client

    async def close(self) -> None:
        if self._ingest_client is not None and not self._ingest_client.is_closed:
            await self._ingest_client.aclose()
        if self._ro_client is not None and not self._ro_client.is_closed:
            await self._ro_client.aclose()

    async def _post_query(
        self,
        sql: str,
        *,
        use_ingest: bool = False,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
    ) -> str:
        auth = self._ingest_auth if use_ingest else self._ro_auth
        query_params: dict[str, str] = {"database": self._database}
        if params:
            for key, value in params.items():
                query_params[f"param_{key}"] = str(value)

        client = self._get_client(use_ingest=use_ingest)
        try:
            if data is not None:
                query_params["query"] = sql
                resp = await client.post(
                    f"{self._http_url}/",
                    params=query_params,
                    content=data,
                    auth=auth,
                )
            else:
                resp = await client.post(
                    f"{self._http_url}/",
                    params=query_params,
                    content=sql.encode("utf-8"),
                    auth=auth,
                )
        except httpx.HTTPError as exc:
            logger.warning("ClickHouse HTTP transport failure (use_ingest=%s): %s", use_ingest, exc)
            raise StorageUnavailableError("Telemetry OLAP store is temporarily unreachable.") from exc

        if resp.status_code >= 400:
            logger.warning(
                "ClickHouse query rejected HTTP %s (use_ingest=%s): %s",
                resp.status_code,
                use_ingest,
                resp.text[:400],
            )
            raise StorageUnavailableError(
                f"Telemetry OLAP query rejected (HTTP {resp.status_code})."
            )
        return resp.text

    async def execute_ro_query(self, sql: str, params: dict[str, Any] | None = None) -> str:
        """Execute a query strictly under the engine-enforced `sentinel_ro` account."""
        return await self._post_query(sql, use_ingest=False, params=params)

    async def ping(self) -> bool:
        try:
            body = await self._post_query("SELECT 1 FORMAT TabSeparated", use_ingest=False)
            return body.strip() == "1"
        except StorageUnavailableError:
            return False

    async def bootstrap_schema(self) -> None:
        """Create MergeTree partitioned tables using `sentinel_ingest`."""
        ddls = [
            """
            CREATE TABLE IF NOT EXISTS snmp_metrics (
                tenant_id LowCardinality(String),
                ts_iso String,
                ts_epoch Float64,
                host_id LowCardinality(String),
                metric_name LowCardinality(String),
                value Float64,
                baseline_mean Float64,
                baseline_std Float64
            ) ENGINE = MergeTree()
            PARTITION BY toYYYYMMDD(toDateTime(toInt64(ts_epoch)))
            ORDER BY (tenant_id, host_id, metric_name, ts_epoch)
            TTL toDateTime(toInt64(ts_epoch)) + INTERVAL 30 DAY DELETE
            """,
            """
            CREATE TABLE IF NOT EXISTS netflow_events (
                flow_id String,
                tenant_id LowCardinality(String),
                ts_iso String,
                ts_epoch Float64,
                host_id LowCardinality(String),
                src_ip String,
                dst_ip String,
                dst_port UInt16,
                protocol LowCardinality(String),
                bytes_out UInt64,
                bytes_in UInt64,
                packets UInt64,
                baseline_bytes_out Float64,
                baseline_std Float64
            ) ENGINE = MergeTree()
            PARTITION BY toYYYYMMDD(toDateTime(toInt64(ts_epoch)))
            ORDER BY (tenant_id, host_id, ts_epoch, flow_id)
            TTL toDateTime(toInt64(ts_epoch)) + INTERVAL 30 DAY DELETE
            """,
            """
            CREATE TABLE IF NOT EXISTS syslog_events (
                log_id String,
                tenant_id LowCardinality(String),
                ts_iso String,
                ts_epoch Float64,
                host_id LowCardinality(String),
                severity LowCardinality(String),
                severity_rank UInt8,
                src_ip Nullable(String),
                facility LowCardinality(String),
                template_id LowCardinality(String),
                template_pattern String,
                message String
            ) ENGINE = MergeTree()
            PARTITION BY toYYYYMMDD(toDateTime(toInt64(ts_epoch)))
            ORDER BY (tenant_id, host_id, ts_epoch, log_id)
            TTL toDateTime(toInt64(ts_epoch)) + INTERVAL 30 DAY DELETE
            """,
        ]
        for ddl in ddls:
            await self._post_query(ddl, use_ingest=True)

    async def ingest_metrics(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        lines = []
        for row in rows:
            ts_iso = str(row.get("ts_iso") or format_utc_iso(utc_now()))
            ts_epoch = float(row.get("ts_epoch") or parse_utc_iso(ts_iso).timestamp())
            lines.append(
                json.dumps(
                    {
                        "tenant_id": tenant_id,
                        "ts_iso": ts_iso,
                        "ts_epoch": ts_epoch,
                        "host_id": str(row["host_id"]),
                        "metric_name": str(row["metric_name"]),
                        "value": float(row["value"]),
                        "baseline_mean": float(row.get("baseline_mean", row["value"])),
                        "baseline_std": max(float(row.get("baseline_std", 1.0)), 1e-4),
                    },
                    ensure_ascii=False,
                )
            )
        await self._post_query(
            "INSERT INTO snmp_metrics FORMAT JSONEachRow",
            use_ingest=True,
            data="\n".join(lines).encode("utf-8"),
        )
        return len(lines)

    async def ingest_netflow(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        lines = []
        for row in rows:
            ts_iso = str(row.get("ts_iso") or format_utc_iso(utc_now()))
            ts_epoch = float(row.get("ts_epoch") or parse_utc_iso(ts_iso).timestamp())
            lines.append(
                json.dumps(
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
                    },
                    ensure_ascii=False,
                )
            )
        await self._post_query(
            "INSERT INTO netflow_events FORMAT JSONEachRow",
            use_ingest=True,
            data="\n".join(lines).encode("utf-8"),
        )
        return len(lines)

    async def ingest_logs(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int:
        if not rows:
            return 0
        lines = []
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
            lines.append(
                json.dumps(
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
                    },
                    ensure_ascii=False,
                )
            )
        await self._post_query(
            "INSERT INTO syslog_events FORMAT JSONEachRow",
            use_ingest=True,
            data="\n".join(lines).encode("utf-8"),
        )
        return len(lines)

    @staticmethod
    def _parse_json_lines(raw: str) -> list[dict[str, Any]]:
        return [json.loads(line) for line in raw.splitlines() if line.strip()]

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

        params: dict[str, Any] = {
            "tenant_id": auth.tenant_id,
            "cutoff_epoch": cutoff_epoch,
        }
        name_clauses = []
        for idx, mname in enumerate(metric_names):
            key = f"mname_{idx}"
            params[key] = mname
            name_clauses.append(f"{{{key}:String}}")
        host_clause = ""
        if clean_host is not None:
            params["host_id"] = clean_host
            host_clause = " AND host_id = {host_id:String}"

        metric_sql = f"""
            SELECT
                ts_iso, host_id, metric_name, value, baseline_mean, baseline_std,
                baseline_mean + 3.0 * baseline_std AS upper_bound,
                greatest(0.0, baseline_mean - 3.0 * baseline_std) AS lower_bound,
                (value - baseline_mean) / greatest(baseline_std, 0.0001) AS z_score
            FROM snmp_metrics
            WHERE tenant_id = {{tenant_id:String}}
              AND ts_epoch >= {{cutoff_epoch:Float64}}
              AND metric_name IN ({", ".join(name_clauses)})
              {host_clause}
            ORDER BY ts_epoch ASC
            LIMIT 200
            FORMAT JSONEachRow
        """
        nf_sql = f"""
            SELECT
                flow_id, tenant_id, ts_iso, host_id, src_ip, dst_ip, dst_port,
                protocol, bytes_out, bytes_in, packets, baseline_bytes_out,
                (toFloat64(bytes_out) - baseline_bytes_out) / greatest(baseline_std, 1.0) AS z_score
            FROM netflow_events
            WHERE tenant_id = {{tenant_id:String}}
              AND ts_epoch >= {{cutoff_epoch:Float64}}
              {host_clause}
            ORDER BY bytes_out DESC, z_score DESC
            LIMIT 25
            FORMAT JSONEachRow
        """
        m_raw, nf_raw = await asyncio.gather(
            self._post_query(metric_sql, use_ingest=False, params=params),
            self._post_query(nf_sql, use_ingest=False, params=params),
        )

        points = []
        for r in self._parse_json_lines(m_raw):
            z_val = round(float(r["z_score"]), 2)
            points.append(
                TelemetryPoint(
                    ts_iso=str(r["ts_iso"]),
                    host_id=str(r["host_id"]),
                    metric_name=str(r["metric_name"]),
                    value=round(float(r["value"]), 3),
                    baseline_mean=round(float(r["baseline_mean"]), 3),
                    baseline_std=round(float(r["baseline_std"]), 3),
                    upper_bound=round(float(r["upper_bound"]), 3),
                    lower_bound=round(float(r["lower_bound"]), 3),
                    z_score=z_val,
                    is_anomaly=abs(z_val) >= 3.0,
                )
            )
        top_talkers = [
            NetFlowRecord(
                flow_id=str(r["flow_id"]),
                tenant_id=str(r["tenant_id"]),
                ts_iso=str(r["ts_iso"]),
                host_id=str(r["host_id"]),
                src_ip=str(r["src_ip"]),
                dst_ip=str(r["dst_ip"]),
                dst_port=int(r["dst_port"]),
                protocol=str(r["protocol"]),
                bytes_out=int(r["bytes_out"]),
                bytes_in=int(r["bytes_in"]),
                packets=int(r["packets"]),
                baseline_bytes_out=round(float(r["baseline_bytes_out"]), 2),
                z_score=round(float(r["z_score"]), 2),
            )
            for r in self._parse_json_lines(nf_raw)
        ]
        anomaly_count = sum(1 for p in points if p.is_anomaly) + sum(
            1 for f in top_talkers if abs(f.z_score) >= 3.0
        )
        all_z = [abs(p.z_score) for p in points] + [abs(f.z_score) for f in top_talkers]
        max_z = round(max(all_z), 2) if all_z else 0.0
        scope = clean_host or "all-hosts"
        return TelemetrySummary(
            host_id=clean_host,
            metric_type=metric_type,
            lookback_minutes=lb_mins,
            points=points,
            top_talkers=top_talkers,
            anomaly_count=anomaly_count,
            max_z_score=max_z,
            summary_text=(
                f"Telemetry ({metric_type.value}) for {scope} over last {lb_mins}m: "
                f"{len(points)} metric samples, {len(top_talkers)} NetFlow records, peak |Z|={max_z}."
            ),
            evidence_ids=[f.flow_id for f in top_talkers],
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
        clauses = ["tenant_id = {tenant_id:String}", "ts_epoch >= {cutoff_epoch:Float64}"]
        params: dict[str, Any] = {
            "tenant_id": auth.tenant_id,
            "cutoff_epoch": cutoff_epoch,
            "limit": clean_limit,
        }
        if clean_host is not None:
            clauses.append("host_id = {host_id:String}")
            params["host_id"] = clean_host
        if severity_min is not None:
            clauses.append("severity_rank >= {severity_rank:UInt8}")
            params["severity_rank"] = SEVERITY_ORDER[severity_min]
        if clean_ip is not None:
            clauses.append("src_ip = {src_ip:String}")
            params["src_ip"] = clean_ip
        if clean_kw is not None:
            clauses.append("positionCaseInsensitive(message, {keyword:String}) > 0")
            params["keyword"] = clean_kw

        where_sql = " AND ".join(clauses)
        cnt_sql = f"SELECT count() AS cnt FROM syslog_events WHERE {where_sql} FORMAT JSONEachRow"
        tpl_sql = f"""
            SELECT
                template_id, template_pattern, count() AS cnt,
                min(log_id) AS sample_log_id, any(severity) AS sev
            FROM syslog_events
            WHERE {where_sql}
            GROUP BY template_id, template_pattern
            ORDER BY cnt DESC, template_id ASC
            LIMIT 15
            FORMAT JSONEachRow
            """
        log_sql = f"""
            SELECT
                log_id, tenant_id, ts_iso, host_id, severity, src_ip,
                facility, template_id, template_pattern, message
            FROM syslog_events
            WHERE {where_sql}
            ORDER BY ts_epoch DESC, log_id DESC
            LIMIT {{limit:UInt32}}
            FORMAT JSONEachRow
            """
        cnt_raw, tpl_raw, log_raw = await asyncio.gather(
            self._post_query(cnt_sql, use_ingest=False, params=params),
            self._post_query(tpl_sql, use_ingest=False, params=params),
            self._post_query(log_sql, use_ingest=False, params=params),
        )
        cnt_rows = self._parse_json_lines(cnt_raw)
        total_matched = int(cnt_rows[0]["cnt"]) if cnt_rows else 0
        templates = [
            LogTemplateStat(
                template_id=str(r["template_id"]),
                pattern=str(r["template_pattern"]),
                count=int(r["cnt"]),
                sample_log_id=str(r["sample_log_id"]),
                severity=Severity(str(r["sev"])),
            )
            for r in self._parse_json_lines(tpl_raw)
        ]
        records = [
            LogRecord(
                log_id=str(r["log_id"]),
                tenant_id=str(r["tenant_id"]),
                ts_iso=str(r["ts_iso"]),
                host_id=str(r["host_id"]),
                severity=Severity(str(r["severity"])),
                src_ip=str(r["src_ip"]) if r.get("src_ip") is not None else None,
                facility=str(r["facility"]),
                template_id=str(r["template_id"]),
                template_pattern=str(r["template_pattern"]),
                message=str(r["message"]),
            )
            for r in self._parse_json_lines(log_raw)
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
        """Compute robust non-anomalous rolling baseline under `sentinel_ro`."""
        cutoff_epoch = (utc_now() - timedelta(minutes=min(max(lookback_minutes, 5), 4320))).timestamp()
        raw = await self._post_query(
            """
            SELECT
                count() AS cnt,
                avg(value) AS mean_val,
                stddevPop(value) AS std_val
            FROM snmp_metrics
            WHERE tenant_id = {tenant_id:String}
              AND host_id = {host_id:String}
              AND metric_name = {metric_name:String}
              AND ts_epoch >= {cutoff_epoch:Float64}
              AND abs(value - baseline_mean) / greatest(baseline_std, 0.0001) < 3.0
            FORMAT JSONEachRow
            """,
            use_ingest=False,
            params={
                "tenant_id": tenant_id,
                "host_id": host_id,
                "metric_name": metric_name,
                "cutoff_epoch": cutoff_epoch,
            },
        )
        rows = self._parse_json_lines(raw)
        if not rows or int(rows[0].get("cnt", 0)) == 0:
            return None
        cnt = int(rows[0]["cnt"])
        mean_val = float(rows[0]["mean_val"])
        raw_std = float(rows[0].get("std_val") or 0.0)
        std_val = max(raw_std, abs(mean_val) * 0.15, 0.02)
        return TelemetryBaseline(mean=round(mean_val, 4), std=round(std_val, 4), sample_count=cnt)

    async def get_netflow_baseline(
        self,
        tenant_id: str,
        *,
        host_id: str,
        lookback_minutes: int = 180,
    ) -> TelemetryBaseline | None:
        """Compute robust non-anomalous NetFlow bytes_out baseline under `sentinel_ro`."""
        cutoff_epoch = (utc_now() - timedelta(minutes=min(max(lookback_minutes, 5), 4320))).timestamp()
        raw = await self._post_query(
            """
            SELECT
                count() AS cnt,
                avg(toFloat64(bytes_out)) AS mean_val,
                stddevPop(toFloat64(bytes_out)) AS std_val
            FROM netflow_events
            WHERE tenant_id = {tenant_id:String}
              AND host_id = {host_id:String}
              AND ts_epoch >= {cutoff_epoch:Float64}
              AND abs(toFloat64(bytes_out) - baseline_bytes_out) / greatest(baseline_std, 1.0) < 3.0
            FORMAT JSONEachRow
            """,
            use_ingest=False,
            params={
                "tenant_id": tenant_id,
                "host_id": host_id,
                "cutoff_epoch": cutoff_epoch,
            },
        )
        rows = self._parse_json_lines(raw)
        if not rows or int(rows[0].get("cnt", 0)) == 0:
            return None
        cnt = int(rows[0]["cnt"])
        mean_val = float(rows[0]["mean_val"])
        raw_std = float(rows[0].get("std_val") or 0.0)
        std_val = max(raw_std, abs(mean_val) * 0.25, 1024.0)
        return TelemetryBaseline(mean=round(mean_val, 2), std=round(std_val, 2), sample_count=cnt)
