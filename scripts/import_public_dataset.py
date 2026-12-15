#!/usr/bin/env python3
"""Load a small AIT log slice and UQ NetFlow slice into the embedded stores.

The script lives outside the request path. It time-shifts old timestamps into
the last few hours, maps attack sources onto one blockable public IP, and
writes baselines from benign samples. CI keeps using the built-in seed.

Flows default to the AIT netflow set for the same russellmitchell testbed
(about 21 MB). Pass --flow-csv to use a locally downloaded UQ CSV instead;
the UQ portal currently requires a browser session.

`--replace` is a development/lab tool, not a product operation: it deletes the embedded SQLite and DuckDB files,
or TRUNCATEs every PostgreSQL OLTP table including `audit_ledger` (and the ClickHouse telemetry tables),
and leaves no audit record. Never run it against a kept production database. The product has no reset:
resetting means starting it on a new, empty database.

Example:
  python scripts/import_public_dataset.py --replace
  $env:SEED_ON_STARTUP="false"
  $env:DUCKDB_PATH="data/runtime/lab.duckdb"
  $env:SQLITE_PATH="data/runtime/lab.sqlite3"
  $env:LLM_MODE="local"
  uvicorn sentinel_ops.main:app --port 8000
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import ipaddress
import math
import re
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
if str(_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(_ROOT / "backend"))

from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.telemetry_clickhouse import ClickHouseTelemetryStore  # noqa: E402
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore  # noqa: E402
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now  # noqa: E402
from sentinel_ops.domain.config import Settings  # noqa: E402
from sentinel_ops.domain.models import (  # noqa: E402
    AuthContext,
    DevicePolicy,
    Incident,
    IncidentStatus,
    MetricType,
    Role,
    RunbookChunk,
    Severity,
)
from sentinel_ops.domain.network_guard import validate_external_block_ip  # noqa: E402
from sentinel_ops.ports.knowledge import KnowledgeStore  # noqa: E402
from sentinel_ops.ports.state_audit import StateAndAuditStore  # noqa: E402
from sentinel_ops.ports.telemetry import TelemetryStore  # noqa: E402

TENANT_ID = "tenant_alpha"
ATTACKER_PUBLIC_IP = "185.220.101.50"
FLOW_HOST_ID = "edge-fw-01"
AIT_ZIP_URL = (
    "https://zenodo.org/api/records/19483937/files/russellmitchell_no-pcaps.zip/content"
)
AIT_NETFLOW_URL = (
    "https://zenodo.org/api/records/13168643/files/russellmitchell_netflows.zip/content"
)
WINDOW = timedelta(hours=6)
BUCKET_SECONDS = 300
_BATCH = 5000

_WANTED_LOG_NAMES = frozenset({"auth.log", "syslog", "secure", "messages"})
_BSD_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<msg>.*)$"
)
_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<msg>.*)$"
)
_SURICATA_RE = re.compile(
    r"^(?P<mon>\d{2})/(?P<day>\d{2})/(?P<year>\d{4})-(?P<hms>\d{2}:\d{2}:\d{2})(?:\.(?P<us>\d+))?\s+(?P<msg>.*)$"
)
_APACHE_RE = re.compile(
    r"^(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+\S+\s+\S+\s+"
    r"\[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<tz>[+-]\d{4})\]\s+"
    r"(?P<rest>.*)$"
)
_SURICATA_SRC_RE = re.compile(r"\}\s+((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\s*->")
_FROM_IP_RE = re.compile(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MONTHS = {
    name: index
    for index, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}
_BENIGN_LABEL_PARTS = (
    "benign",
    "browsing",
    "update",
    "https",
    "http",
    "mail",
    "proxy",
    "monitoring",
    "dns",
    "share",
    "intra",
    "dmz",
    "background",
    "normal",
)
_ATTACK_LABEL_PARTS = (
    "scan",
    "crack",
    "rce",
    "discover",
    "webshell",
    "exfil",
    "attack",
    "brute",
    "dos",
    "infiltration",
    "bot",
    "wpscan",
    "dirb",
)
_ATTACK_WORDS = (
    "failed password",
    "invalid user",
    "authentication failure",
    "failed publickey",
    "break-in",
    "refused connect",
    "nmap",
    "wpscan",
    "dirb",
    "wp_meta=",
    "wp-content/uploads/",
    "et scan",
    "web application attack",
    "priority: 1",
    "successful su for",
    "/etc/shadow",
    "attack",
)
_CRITICAL_WORDS = (
    "priority: 1",
    "web application attack",
    "wp_meta=",
    "upload_rce_shell",
    "successful su for",
    "/etc/shadow",
)


@dataclass
class ParsedLog:
    ts: datetime
    host_id: str
    message: str
    src_ip: str | None
    attack: bool
    facility: str


@dataclass
class ParsedFlow:
    ts: datetime | None
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_out: int
    bytes_in: int
    packets: int
    attack: bool
    label: str = ""


@dataclass
class ImportBundle:
    logs: list[dict[str, Any]] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    attacker_ip: str = ATTACKER_PUBLIC_IP
    primary_host_id: str = FLOW_HOST_ID
    alert_count: int = 0
    max_z: float = 0.0
    flow_labels: list[str] = field(default_factory=list)


def is_blockable_ip(raw_ip: str) -> bool:
    try:
        validate_external_block_ip(raw_ip)
    except Exception:
        return False
    return True


def sanitize_host(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "-", raw.strip())[:64].strip("-")
    return cleaned or FLOW_HOST_ID


def host_from_member(name: str) -> str:
    parts = name.replace("\\", "/").split("/")
    if "gather" in parts:
        idx = parts.index("gather")
        if idx + 1 < len(parts):
            return sanitize_host(parts[idx + 1])
    return sanitize_host(Path(name).parent.name or FLOW_HOST_ID)


def _aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def parse_syslog_timestamp(line: str, *, default_year: int) -> tuple[datetime, str] | None:
    stripped = line.strip()
    suri = _SURICATA_RE.match(stripped)
    if suri:
        hh, mm, ss = (int(part) for part in suri.group("hms").split(":"))
        us = int((suri.group("us") or "0")[:6].ljust(6, "0"))
        try:
            stamp = datetime(
                int(suri.group("year")),
                int(suri.group("mon")),
                int(suri.group("day")),
                hh,
                mm,
                ss,
                us,
                tzinfo=UTC,
            )
        except ValueError:
            return None
        return stamp, suri.group("msg")
    apache = _APACHE_RE.match(stripped)
    if apache:
        month = _MONTHS.get(apache.group("mon"))
        if month is None:
            return None
        hh, mm, ss = (int(part) for part in apache.group("hms").split(":"))
        tz_raw = apache.group("tz")
        try:
            stamp = datetime.fromisoformat(
                f"{apache.group('year')}-{month:02d}-{int(apache.group('day')):02d}"
                f"T{hh:02d}:{mm:02d}:{ss:02d}{tz_raw[:3]}:{tz_raw[3:]}"
            ).astimezone(UTC)
        except ValueError:
            return None
        return stamp, f"{apache.group('ip')} {apache.group('rest')}"
    iso = _ISO_RE.match(stripped)
    if iso:
        raw = iso.group("ts").replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        elif re.search(r"[+-]\d{4}$", raw):
            raw = raw[:-5] + raw[-5:-2] + ":" + raw[-2:]
        try:
            return _aware(datetime.fromisoformat(raw)), iso.group("msg")
        except ValueError:
            return None
    bsd = _BSD_RE.match(stripped)
    if not bsd:
        return None
    month = _MONTHS.get(bsd.group("mon"))
    if month is None:
        return None
    hh, mm, ss = (int(part) for part in bsd.group("hms").split(":"))
    try:
        stamp = datetime(default_year, month, int(bsd.group("day")), hh, mm, ss, tzinfo=UTC)
    except ValueError:
        return None
    return stamp, bsd.group("msg")


def message_is_attack(message: str) -> bool:
    lowered = message.lower()
    return any(word in lowered for word in _ATTACK_WORDS)


def message_is_critical(message: str) -> bool:
    lowered = message.lower()
    return any(word in lowered for word in _CRITICAL_WORDS)


def extract_src_ip(message: str) -> str | None:
    suri = _SURICATA_SRC_RE.search(message)
    if suri:
        return suri.group(1)
    found = _FROM_IP_RE.search(message)
    if found:
        return found.group(1)
    for match in _IPV4_RE.finditer(message):
        candidate = match.group(0)
        try:
            octets = [int(part) for part in candidate.split(".")]
        except ValueError:
            continue
        if all(0 <= octet <= 255 for octet in octets):
            return candidate
    return None


def remap_attack_source(message: str, src_ip: str | None, *, attack: bool) -> tuple[str, str | None]:
    if not attack or src_ip is None or is_blockable_ip(src_ip):
        return message, src_ip
    replaced = _FROM_IP_RE.sub(f"from {ATTACKER_PUBLIC_IP}", message, count=1)
    if replaced == message:
        replaced = message.replace(src_ip, ATTACKER_PUBLIC_IP, 1)
    return replaced, ATTACKER_PUBLIC_IP


def parse_log_line(
    line: str,
    *,
    host_id: str,
    facility: str,
    default_year: int,
    labeled_attack: bool = False,
) -> ParsedLog | None:
    parsed = parse_syslog_timestamp(line, default_year=default_year)
    if parsed is None:
        return None
    ts, message = parsed
    message = message.strip()
    if not message:
        return None
    attack = labeled_attack or facility == "attack" or message_is_attack(message)
    src_ip = extract_src_ip(message)
    message, src_ip = remap_attack_source(message, src_ip, attack=attack)
    return ParsedLog(
        ts=ts,
        host_id=host_id,
        message=message[:500],
        src_ip=src_ip,
        attack=attack,
        facility=facility,
    )


def _normalize_header(name: str) -> str:
    return re.sub(r"^#(?:\d+#)?", "", name.strip().lower())


def _column_map(fieldnames: list[str]) -> dict[str, str | None]:
    folded: dict[str, str] = {}
    for name in fieldnames:
        folded.setdefault(_normalize_header(name), name)

    def pick(*names: str) -> str | None:
        for name in names:
            if name in folded:
                return folded[name]
        return None

    return {
        "src": pick("c_ip:1", "ipv4_src_addr", "src_ip", "source_ip", "src"),
        "dst": pick("s_ip:15", "s_ip:10", "ipv4_dst_addr", "dst_ip", "dest_ip", "dst"),
        "dport": pick("s_port:16", "s_port:11", "l4_dst_port", "dst_port", "destination_port"),
        "proto": pick("protocol", "proto"),
        "out": pick(
            "s_bytes_all:23",
            "s_bytes_all:14",
            "out_bytes",
            "bytes_out",
            "c_bytes_all:9",
            "c_bytes_all:5",
            "in_bytes",
        ),
        "in": pick(
            "c_bytes_all:9",
            "c_bytes_all:5",
            "in_bytes",
            "bytes_in",
            "s_bytes_all:23",
            "s_bytes_all:14",
            "out_bytes",
        ),
        "packets": pick("c_pkts_all:3", "c_pkts_all:6", "out_pkts", "in_pkts", "packets"),
        "label": pick("attack", "label"),
        "ts": pick(
            "flow_start_milliseconds",
            "timestamp",
            "ts",
            "time_start",
            "start_time",
            "first_seen",
            "datetime",
        ),
    }


def _as_int(raw: str | None, default: int = 0) -> int:
    if raw is None or raw == "":
        return default
    try:
        return int(float(raw))
    except ValueError:
        return default


def _valid_ip(raw: str) -> str | None:
    try:
        return ipaddress.ip_address(raw.strip()).compressed
    except ValueError:
        return None


def flow_is_attack(label: str) -> bool:
    folded = label.strip().lower()
    if folded in {"", "0"}:
        return False
    if any(part in folded for part in _ATTACK_LABEL_PARTS):
        return True
    if any(part in folded for part in _BENIGN_LABEL_PARTS):
        return False
    return False


def protocol_name(raw: str) -> str:
    value = raw.strip().upper()
    return {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(value, value or "TCP")


def parse_flow_row(row: dict[str, str], columns: dict[str, str]) -> ParsedFlow | None:
    src_key = columns["src"]
    dst_key = columns["dst"]
    if not src_key or not dst_key:
        return None
    src_ip = _valid_ip(row.get(src_key) or "")
    dst_ip = _valid_ip(row.get(dst_key) or "")
    if src_ip is None or dst_ip is None:
        return None
    label = (row.get(columns["label"]) or "") if columns["label"] else ""
    attack = flow_is_attack(label)
    if attack and not is_blockable_ip(src_ip):
        src_ip = ATTACKER_PUBLIC_IP
    out_bytes = _as_int(row.get(columns["out"]) if columns["out"] else None)
    in_bytes = _as_int(row.get(columns["in"]) if columns["in"] else None)
    if attack:
        volume = max(out_bytes, in_bytes, 1)
        out_bytes, in_bytes = volume, min(out_bytes, in_bytes)
    ts: datetime | None = None
    if columns["ts"]:
        raw_ts = (row.get(columns["ts"]) or "").strip()
        if raw_ts:
            ts = _parse_flow_timestamp(raw_ts)
    return ParsedFlow(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=_as_int(row.get(columns["dport"]) if columns["dport"] else None, 443),
        protocol=protocol_name(row.get(columns["proto"]) or "" if columns["proto"] else ""),
        bytes_out=out_bytes,
        bytes_in=in_bytes,
        packets=max(_as_int(row.get(columns["packets"]) if columns["packets"] else None, 1), 1),
        attack=attack,
        label=label.strip() or ("attack" if attack else "Benign"),
    )


def _parse_flow_timestamp(raw: str) -> datetime | None:
    text = raw.strip()
    if re.fullmatch(r"\d+(\.\d+)?", text):
        number = float(text)
        seconds = number / 1000.0 if number > 10_000_000_000 else number
        try:
            return datetime.fromtimestamp(seconds, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    matched = re.fullmatch(
        r"(?P<head>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})?",
        text,
    )
    if matched:
        frac = (matched.group("frac") or "0")[:6].ljust(6, "0")
        tz = matched.group("tz") or "+00:00"
        if tz == "Z":
            tz = "+00:00"
        elif re.fullmatch(r"[+-]\d{4}", tz):
            tz = f"{tz[:3]}:{tz[3:]}"
        text = f"{matched.group('head')}.{frac}{tz}"
    elif text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return _aware(datetime.fromisoformat(text))
    except ValueError:
        return None


def select_flows(flows: list[ParsedFlow], *, max_benign: int, max_attack: int) -> list[ParsedFlow]:
    benign = [row for row in flows if not row.attack]
    attack = sorted((row for row in flows if row.attack), key=lambda row: row.bytes_out, reverse=True)
    return benign[:max_benign] + attack[:max_attack]


def assign_flow_times(flows: list[ParsedFlow], *, anchor: datetime) -> None:
    attack = [row for row in flows if row.attack and row.ts is None]
    benign = [row for row in flows if not row.attack and row.ts is None]
    attack_start = anchor - timedelta(minutes=25)
    benign_start = anchor - WINDOW + timedelta(minutes=10)
    benign_end = anchor - timedelta(minutes=40)
    _spread(attack, attack_start, anchor - timedelta(minutes=10))
    _spread(benign, benign_start, benign_end)


def _spread(rows: list[ParsedFlow], start: datetime, end: datetime) -> None:
    if not rows:
        return
    span = max((end - start).total_seconds(), 1.0)
    for index, row in enumerate(rows):
        offset = span * index / max(len(rows) - 1, 1)
        row.ts = start + timedelta(seconds=offset)


def attack_pivot(logs: list[ParsedLog]) -> datetime:
    """Use the end of the densest attack cluster, ignoring stray failures hours later."""
    attacks = sorted(row.ts for row in logs if row.attack)
    if not attacks:
        return max(row.ts for row in logs)
    median = attacks[len(attacks) // 2]
    cluster = [ts for ts in attacks if abs((ts - median).total_seconds()) <= 3 * 3600]
    return max(cluster or attacks)


def shift_logs(logs: list[ParsedLog], *, anchor: datetime) -> list[ParsedLog]:
    """Align the attack cluster to `anchor` and keep the six hours before it."""
    if not logs:
        return []
    shift = anchor - attack_pivot(logs)
    earliest = anchor - WINDOW
    kept: list[ParsedLog] = []
    for row in logs:
        moved = row.ts + shift
        if earliest <= moved <= anchor:
            kept.append(
                ParsedLog(
                    ts=moved,
                    host_id=row.host_id,
                    message=row.message,
                    src_ip=row.src_ip,
                    attack=row.attack,
                    facility=row.facility,
                )
            )
    return kept


def mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 1.0, 1.0
    mean = sum(values) / len(values)
    variance = sum((value - mean) ** 2 for value in values) / len(values)
    std = math.sqrt(variance)
    if std < 1e-3:
        std = max(abs(mean) * 0.15, 1.0)
    return mean, std


def _copy_flow(row: ParsedFlow, ts: datetime | None) -> ParsedFlow:
    return ParsedFlow(
        ts=ts,
        src_ip=row.src_ip,
        dst_ip=row.dst_ip,
        dst_port=row.dst_port,
        protocol=row.protocol,
        bytes_out=row.bytes_out,
        bytes_in=row.bytes_in,
        packets=row.packets,
        attack=row.attack,
        label=row.label,
    )


def align_flows(flows: list[ParsedFlow], *, shift: timedelta, anchor: datetime) -> list[ParsedFlow]:
    """Apply the log time shift to dated flows, and place undated flows in the window."""
    earliest = anchor - WINDOW
    dated: list[ParsedFlow] = []
    undated: list[ParsedFlow] = []
    for row in flows:
        if row.ts is None:
            undated.append(_copy_flow(row, None))
            continue
        moved = row.ts + shift
        if earliest <= moved <= anchor:
            dated.append(_copy_flow(row, moved))
    assign_flow_times(undated, anchor=anchor)
    return dated + [row for row in undated if row.ts is not None]


def build_bundle(
    logs: list[ParsedLog],
    flows: list[ParsedFlow],
    *,
    anchor: datetime | None = None,
    max_logs: int = 4000,
) -> ImportBundle:
    anchor = anchor or (utc_now() - timedelta(minutes=10))
    pivot = attack_pivot(logs) if logs else anchor
    shift = anchor - pivot
    shifted = shift_logs(logs, anchor=anchor)
    attack_logs = [row for row in shifted if row.attack]
    normal_logs = [row for row in shifted if not row.attack]
    chosen_logs = (attack_logs + normal_logs)[:max_logs]
    timed_flows = align_flows(flows, shift=shift, anchor=anchor)

    attacker_counts = Counter(
        row.src_ip for row in chosen_logs if row.attack and row.src_ip and is_blockable_ip(row.src_ip)
    )
    attacker_counts.update(
        row.src_ip for row in timed_flows if row.attack and is_blockable_ip(row.src_ip)
    )
    attacker_ip = attacker_counts.most_common(1)[0][0] if attacker_counts else ATTACKER_PUBLIC_IP
    host_counts = Counter(row.host_id for row in chosen_logs if row.attack)
    primary_host = host_counts.most_common(1)[0][0] if host_counts else FLOW_HOST_ID

    log_rows: list[dict[str, Any]] = []
    for index, row in enumerate(sorted(chosen_logs, key=lambda item: item.ts), start=1):
        if row.attack and message_is_critical(row.message):
            severity = Severity.CRITICAL
        elif row.attack:
            severity = Severity.ERROR
        else:
            severity = Severity.INFO
        log_rows.append(
            {
                "log_id": f"LOG-AIT-{index:06d}",
                "ts_iso": format_utc_iso(row.ts),
                "ts_epoch": row.ts.timestamp(),
                "host_id": row.host_id,
                "severity": severity.value,
                "src_ip": row.src_ip,
                "facility": row.facility,
                "message": row.message,
            }
        )

    flow_host_id = primary_host or FLOW_HOST_ID
    benign_bytes = [float(row.bytes_out) for row in timed_flows if not row.attack and row.bytes_out > 0]
    baseline_bytes, baseline_std = mean_std(benign_bytes or [1024.0])
    flow_rows: list[dict[str, Any]] = []
    for index, row in enumerate(sorted(timed_flows, key=lambda item: item.ts or anchor), start=1):
        assert row.ts is not None
        flow_rows.append(
            {
                "flow_id": f"FLOW-AIT-{index:06d}",
                "ts_iso": format_utc_iso(row.ts),
                "ts_epoch": row.ts.timestamp(),
                "host_id": flow_host_id,
                "src_ip": row.src_ip,
                "dst_ip": row.dst_ip,
                "dst_port": row.dst_port,
                "protocol": row.protocol,
                "bytes_out": row.bytes_out,
                "bytes_in": row.bytes_in,
                "packets": row.packets,
                "baseline_bytes_out": baseline_bytes,
                "baseline_std": baseline_std,
            }
        )

    buckets: dict[int, list[ParsedFlow]] = defaultdict(list)
    for row in timed_flows:
        assert row.ts is not None
        bucket = int(row.ts.timestamp()) // BUCKET_SECONDS * BUCKET_SECONDS
        buckets[bucket].append(row)
    benign_rates: list[float] = []
    rates: list[tuple[int, float, bool]] = []
    for bucket, rows in sorted(buckets.items()):
        total_bytes = sum(item.bytes_out for item in rows)
        rate = total_bytes * 8 / BUCKET_SECONDS / 1_000_000
        attack_bucket = any(item.attack for item in rows)
        rates.append((bucket, rate, attack_bucket))
        if not attack_bucket:
            benign_rates.append(rate)
    baseline_mean, metric_std = mean_std(benign_rates or [0.01])
    metric_rows = [
        {
            "ts_iso": format_utc_iso(datetime.fromtimestamp(bucket, tz=UTC)),
            "ts_epoch": float(bucket),
            "host_id": flow_host_id,
            "metric_name": "outbound_mbps",
            "value": rate,
            "baseline_mean": baseline_mean,
            "baseline_std": metric_std,
        }
        for bucket, rate, _attack in rates
    ]
    max_z = 0.0
    for row in metric_rows:
        max_z = max(max_z, abs((row["value"] - baseline_mean) / metric_std))
    for row in flow_rows:
        max_z = max(max_z, abs((row["bytes_out"] - baseline_bytes) / max(baseline_std, 1.0)))

    return ImportBundle(
        logs=log_rows,
        flows=flow_rows,
        metrics=metric_rows,
        attacker_ip=attacker_ip,
        primary_host_id=primary_host,
        alert_count=sum(1 for row in chosen_logs if row.attack) + sum(1 for row in timed_flows if row.attack),
        max_z=round(max_z, 2),
        flow_labels=sorted({row.label for row in timed_flows if row.attack}),
    )


def _load_label_lines(archive: zipfile.ZipFile, member_name: str, existing: set[str]) -> set[int]:
    if not member_name.startswith("gather/"):
        return set()
    label_path = "labels/" + member_name[len("gather/") :]
    if label_path not in existing:
        return set()
    lines: set[int] = set()
    with archive.open(label_path, "r") as raw:
        text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
        for entry in text:
            entry = entry.strip()
            if not entry:
                continue
            try:
                idx = entry.find('"line"')
                if idx != -1:
                    num_match = re.search(r'"line"\s*:\s*(\d+)', entry)
                    if num_match:
                        lines.add(int(num_match.group(1)))
            except ValueError:
                continue
    return lines


def _stratify_apache_attacks(rows: list[ParsedLog], limit: int = 180) -> list[ParsedLog]:
    """Keep representative samples across Nmap, WPScan, WebShell RCE, and Dirb scans."""
    if len(rows) <= limit:
        return rows
    high_signal: list[ParsedLog] = []
    scans: list[ParsedLog] = []
    for row in rows:
        low = row.message.lower()
        if any(k in low for k in ("wp_meta=", "wp-content/uploads/", "wpscan", "nmap", "python-requests")):
            high_signal.append(row)
        else:
            scans.append(row)
    selected = high_signal[: limit // 2]
    remaining = max(limit - len(selected), 0)
    if scans and remaining > 0:
        step = max(len(scans) // remaining, 1)
        selected.extend(scans[::step][:remaining])
    return selected


def iter_selected_logs(zip_path: Path, *, default_year: int, max_lines: int) -> list[ParsedLog]:
    """Scan victim host logs (Apache, Suricata, Auth, Syslog), excluding attacker runner logs."""
    high_priority_attacks: list[ParsedLog] = []
    apache_attacks: list[ParsedLog] = []
    normal: deque[ParsedLog] = deque(maxlen=600)
    with zipfile.ZipFile(zip_path) as archive:
        all_names = set(archive.namelist())
        members = [info for info in archive.infolist() if _wanted_log(info)]
        if not members:
            raise RuntimeError(f"No victim auth/syslog/apache/suricata members found in {zip_path.name}.")
        for info in members:
            host_id = host_from_member(info.filename)
            lowered_name = info.filename.lower().replace("\\", "/")
            if lowered_name.endswith("/suricata/fast.log"):
                facility = "suricata"
            elif "/apache2/" in lowered_name:
                facility = "apache"
            elif lowered_name.endswith("auth.log"):
                facility = "auth"
            else:
                facility = "syslog"
            labeled_lines = _load_label_lines(archive, info.filename, all_names)
            with archive.open(info, "r") as raw:
                text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
                for line_no, line in enumerate(text, start=1):
                    parsed = parse_log_line(
                        line,
                        host_id=host_id,
                        facility=facility,
                        default_year=default_year,
                        labeled_attack=(line_no in labeled_lines),
                    )
                    if parsed is None:
                        continue
                    if parsed.attack:
                        if facility == "apache":
                            apache_attacks.append(parsed)
                        elif len(high_priority_attacks) < max_lines:
                            high_priority_attacks.append(parsed)
                    else:
                        normal.append(parsed)
    attacks = high_priority_attacks + _stratify_apache_attacks(apache_attacks, limit=min(180, max_lines))
    return attacks[:max_lines] + list(normal)


def _wanted_log(info: zipfile.ZipInfo) -> bool:
    if info.is_dir() or info.file_size > 20_000_000:
        return False
    norm = info.filename.replace("\\", "/").lower()
    if not norm.startswith("gather/") or norm.startswith("gather/attacker_"):
        return False
    if norm.endswith("/suricata/fast.log"):
        return True
    if "/apache2/" in norm and "access.log" in norm:
        return True
    base = norm.rsplit("/", 1)[-1]
    return base in _WANTED_LOG_NAMES


def read_flow_sample(
    csv_path: Path,
    *,
    max_benign: int,
    max_attack: int,
    max_rows: int,
) -> list[ParsedFlow]:
    benign: list[ParsedFlow] = []
    attack: list[ParsedFlow] = []
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise RuntimeError(f"{csv_path} has no CSV header.")
        columns = _column_map(list(reader.fieldnames))
        if columns["src"] is None or columns["dst"] is None:
            raise RuntimeError(f"{csv_path} is missing source and destination IP columns.")
        for index, row in enumerate(reader):
            if index >= max_rows:
                break
            parsed = parse_flow_row(row, columns)
            if parsed is None:
                continue
            if parsed.attack:
                if len(attack) < max_attack:
                    attack.append(parsed)
            else:
                benign.append(parsed)
    dated_attacks = [row.ts for row in attack if row.ts is not None]
    if dated_attacks:
        pivot = max(dated_attacks)
        earliest = pivot - WINDOW
        benign = [row for row in benign if row.ts is not None and earliest <= row.ts <= pivot]
    if len(benign) > max_benign:
        benign = benign[-max_benign:]
    return benign + attack[:max_attack]


def download(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        print(f"reuse {dest} ({dest.stat().st_size} bytes)")
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "sentinel-ops"})
    print(f"download {url}")
    done = 0
    with urllib.request.urlopen(request, timeout=120) as response, tmp.open("wb") as out:
        while True:
            chunk = response.read(4 * 1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if done % (40 * 1024 * 1024) < 4 * 1024 * 1024:
                print(f"  {done // (1024 * 1024)} MiB")
    tmp.replace(dest)
    print(f"saved {dest} ({dest.stat().st_size} bytes)")
    return dest


def read_flow_source(
    path: Path,
    *,
    max_benign: int,
    max_attack: int,
    max_rows: int,
    cache: Path,
) -> list[ParsedFlow]:
    if path.suffix.lower() != ".zip":
        return read_flow_sample(path, max_benign=max_benign, max_attack=max_attack, max_rows=max_rows)
    collected: list[ParsedFlow] = []
    with zipfile.ZipFile(path) as archive:
        members = [name for name in archive.namelist() if name.lower().endswith(".csv")]
        if not members:
            raise RuntimeError(f"No CSV members found in {path.name}.")
        for member in members:
            archive.extract(member, cache)
            collected.extend(
                read_flow_sample(
                    cache / member,
                    max_benign=max_benign,
                    max_attack=max_attack,
                    max_rows=max_rows,
                )
            )
    chosen = select_flows(collected, max_benign=max_benign, max_attack=max_attack)
    if not any(row.attack for row in chosen):
        raise RuntimeError(f"{path.name} contained no attack-labeled flows in the scanned rows.")
    return chosen


async def load_bundle(bundle: ImportBundle, *, duckdb_path: Path, sqlite_path: Path) -> None:
    duckdb_path.parent.mkdir(parents=True, exist_ok=True)
    telemetry = DuckDBTelemetryStore(str(duckdb_path))
    state = SQLiteStateAndKnowledgeStore(str(sqlite_path))
    try:
        await _write_bundle(bundle, telemetry, state, state)
        await _verify_bundle(bundle, telemetry, state)
    finally:
        telemetry.close()
        state.close()


async def load_bundle_microservice(
    bundle: ImportBundle,
    *,
    settings: Settings,
    replace: bool,
) -> None:
    """Load the AIT slice into live ClickHouse 24.8 (`sentinel_ingest`) + PostgreSQL 16 (`pgvector`)."""
    telemetry = ClickHouseTelemetryStore(
        http_url=settings.clickhouse_http_url,
        database=settings.clickhouse_db,
        ingest_user=settings.clickhouse_ingest_user,
        ingest_password=settings.clickhouse_ingest_password,
        ro_user=settings.clickhouse_ro_user,
        ro_password=settings.clickhouse_ro_password,
        timeout_seconds=10.0,
    )
    state = PostgresStateAndKnowledgeStore(settings.postgres_dsn)
    await state.connect()
    try:
        await telemetry.bootstrap_schema()
        if replace:
            for tbl in ("snmp_metrics", "netflow_events", "syslog_events"):
                await telemetry._post_query(f"TRUNCATE TABLE IF EXISTS {tbl}", use_ingest=True)
            pool = state._require_pool()
            async with pool.acquire() as conn, conn.transaction():
                await conn.execute(
                    """
                    TRUNCATE TABLE
                        idempotency_keys,
                        outbox_events,
                        incidents,
                        action_proposals,
                        device_policies,
                        audit_ledger,
                        investigations,
                        attachments,
                        runbook_chunks
                    RESTART IDENTITY
                    """
                )
        await _write_bundle(bundle, telemetry, state, state)
        await _verify_bundle(bundle, telemetry, state)
    finally:
        await state.close()


async def _verify_bundle(
    bundle: ImportBundle,
    telemetry: TelemetryStore,
    state: StateAndAuditStore,
) -> None:
    auth = AuthContext(
        user_id="lab-import",
        tenant_id=TENANT_ID,
        roles=frozenset({Role.SEC_ADMIN}),
        session_epoch=1,
    )
    logs = await telemetry.search_structured_logs(auth, lookback_minutes=4320, limit=5)
    summary = await telemetry.query_telemetry_metrics(
        auth,
        host_id=bundle.primary_host_id,
        metric_type=MetricType.OUTBOUND_SPIKE,
        lookback_minutes=4320,
    )
    incidents = await state.list_incidents(auth)
    print(
        "imported "
        f"logs={len(bundle.logs)} queryable_logs={logs.total_matched} "
        f"flows={len(bundle.flows)} metrics={len(bundle.metrics)} "
        f"incidents={len(incidents)} peak_z={summary.max_z_score} "
        f"attacker={bundle.attacker_ip} host={bundle.primary_host_id}"
    )
    if logs.total_matched == 0 or not incidents:
        raise RuntimeError("Import wrote rows, but the 72-hour query window did not see them.")
    validate_external_block_ip(bundle.attacker_ip)


async def _write_bundle(
    bundle: ImportBundle,
    telemetry: TelemetryStore,
    state: StateAndAuditStore,
    knowledge: KnowledgeStore | None = None,
) -> None:
    kb: Any = knowledge if knowledge is not None else state
    now = utc_now()
    now_iso = format_utc_iso(now)
    for start in range(0, len(bundle.logs), _BATCH):
        await telemetry.ingest_logs(TENANT_ID, bundle.logs[start : start + _BATCH])
    for start in range(0, len(bundle.flows), _BATCH):
        await telemetry.ingest_netflow(TENANT_ID, bundle.flows[start : start + _BATCH])
    for start in range(0, len(bundle.metrics), _BATCH):
        await telemetry.ingest_metrics(TENANT_ID, bundle.metrics[start : start + _BATCH])

    hosts = sorted({row["host_id"] for row in bundle.logs} | {bundle.primary_host_id})
    has_web_chain = any(
        row.get("facility") in {"apache", "suricata"}
        or "wpscan" in str(row.get("message", "")).lower()
        or "wp_meta=" in str(row.get("message", "")).lower()
        for row in bundle.logs
    )
    inc_title = (
        "公開資料回放：Web 掃描／WebShell 入侵與異常外部流量"
        if has_web_chain
        else "公開資料回放：SSH 認證失敗與外部流量異常"
    )
    inc_summary = (
        f"{bundle.primary_host_id} 的真實主機日誌（Suricata IDS、Apache、Auth）出現掃描、"
        f"WebShell 執行與提權軌跡，且同主機 NetFlow 出現異常外部流量尖峰。"
        f"攻擊來源已對齊為可封鎖公網位址 {bundle.attacker_ip}。"
        f"標籤：{', '.join(bundle.flow_labels) or 'n/a'}。"
        if has_web_chain
        else (
            f"{bundle.primary_host_id} 的 AIT 測試網日誌出現認證失敗，"
            f"同主機 NetFlow 出現攻擊標籤流量。"
            f"攻擊來源已對齊為可封鎖的 {bundle.attacker_ip}。"
            f"標籤：{', '.join(bundle.flow_labels) or 'n/a'}。"
        )
    )
    await state.upsert_incident(
        Incident(
            incident_id="INC-LAB-001",
            tenant_id=TENANT_ID,
            title=inc_title,
            summary=inc_summary,
            severity=Severity.CRITICAL if has_web_chain else Severity.ERROR,
            status=IncidentStatus.OPEN,
            primary_host_id=bundle.primary_host_id,
            affected_hosts=hosts[:12],
            alert_count=max(bundle.alert_count, 1),
            anomaly_z_score=bundle.max_z,
            category="public_dataset_replay",
            created_at_iso=format_utc_iso(now - timedelta(minutes=30)),
            updated_at_iso=now_iso,
        )
    )
    for host_id in hosts:
        await state.upsert_device_policy(
            DevicePolicy(
                policy_id=f"POL-{host_id}"[:80],
                tenant_id=TENANT_ID,
                target_resource=host_id,
                current_version=1,
                config_json={"blocked_ips": [], "dynamic_threshold": {"enabled": False}, "open_tickets": []},
                updated_at_iso=now_iso,
            )
        )
    await kb.upsert_chunks(
        [
            RunbookChunk(
                chunk_id="SOP-AIT-WEB-01",
                tenant_id=TENANT_ID,
                doc_id="DOC-AIT-WEB",
                doc_title="Web 應用程式掃描、WebShell 入侵與提權緊急圍堵手冊",
                section_header="外部來源封鎖與主機鑑識處置",
                language="zh-TW",
                allowed_roles=frozenset({Role.L1_OPS, Role.SEC_ADMIN}),
                content=(
                    "當受害主機同時出現 Suricata ET SCAN / Nmap 告警、Apache WPScan 或 "
                    "wp-content/uploads/*.php WebShell 存取（wp_meta RCE），且 NetFlow 出現異常外部流量尖峰"
                    "（Z-Score >= 3.0）時：1. 確認單一外部公網來源 IP（禁止封鎖 RFC1918 私有位址、迴路或公共 DNS）；"
                    "2. 立即呼叫 propose_remediation_action 建立 BLOCK_EXTERNAL_IP 提案（TTL 建議 24 小時，目標為受害主機或邊界閘道），"
                    "交由 sec_admin 人工核准；3. 若 auth.log 同時出現 www-data 透過 su/sudo 讀取 /etc/shadow 之提權行為，"
                    "同步隔離受駭服務並輪換憑證。"
                ),
                error_codes=[],
            ),
            RunbookChunk(
                chunk_id="SOP-AIT-SSH-01",
                tenant_id=TENANT_ID,
                doc_id="DOC-AIT-SSH",
                doc_title="外部 SSH 暴破與異常外傳處置手冊",
                section_header="封鎖單一外部來源",
                language="zh-TW",
                allowed_roles=frozenset({Role.L1_OPS, Role.SEC_ADMIN}),
                content=(
                    "若 auth.log 出現連續 Failed password 或 invalid user，且 NetFlow 同時出現異常外部流量，"
                    "可透過 propose_remediation_action 提案 BLOCK_EXTERNAL_IP（TTL 24 小時），"
                    "目標必須是單一可路由公網位址。私有位址、迴路與公共 DNS 不可封鎖。"
                ),
                error_codes=[],
            ),
        ]
    )
    auth = AuthContext(
        user_id="lab-import",
        tenant_id=TENANT_ID,
        roles=frozenset({Role.SEC_ADMIN}),
        session_epoch=1,
    )
    await state.append_audit(
        auth,
        trace_id="lab-import",
        event_type="PUBLIC_DATASET_IMPORTED",
        target_id="INC-LAB-001",
        retrieved_evidence_ids=[bundle.logs[0]["log_id"]] if bundle.logs else [],
        payload_diff={
            "attacker_ip": bundle.attacker_ip,
            "logs": len(bundle.logs),
            "flows": len(bundle.flows),
            "sources": ["AIT-LDSv2.1 russellmitchell", "AIT-NDS russellmitchell_netflows"],
        },
    )


def _remove_store(path: Path) -> None:
    for candidate in (path, Path(str(path) + ".wal"), path.with_suffix(path.suffix + "-journal")):
        if candidate.exists():
            candidate.unlink()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Import a bounded AIT + UQ slice into embedded (DuckDB/SQLite) or microservice (ClickHouse/PostgreSQL)."
    )
    parser.add_argument("--profile", choices=("embedded", "microservice"), default="embedded")
    parser.add_argument("--duckdb", type=Path, default=_ROOT / "data" / "runtime" / "lab.duckdb")
    parser.add_argument("--sqlite", type=Path, default=_ROOT / "data" / "runtime" / "lab.sqlite3")
    parser.add_argument("--cache", type=Path, default=_ROOT / "data" / "runtime" / "cache")
    parser.add_argument("--ait-zip", type=Path, default=None)
    parser.add_argument("--flow-csv", type=Path, default=None)
    parser.add_argument("--default-year", type=int, default=2022)
    parser.add_argument("--max-log-lines", type=int, default=20000)
    parser.add_argument("--max-logs", type=int, default=4000)
    parser.add_argument("--max-benign-flows", type=int, default=1200)
    parser.add_argument("--max-attack-flows", type=int, default=600)
    parser.add_argument("--max-flow-rows", type=int, default=2_000_000)
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Dev/lab only: wipe the store first (embedded files deleted; microservice tables incl. audit_ledger truncated), no audit record. Never against a kept production database.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.profile == "embedded" and (args.duckdb.exists() or args.sqlite.exists()):
        if not args.replace:
            print("Target database already exists. Re-run with --replace to overwrite it.", file=sys.stderr)
            return 2
        _remove_store(args.duckdb)
        _remove_store(args.sqlite)

    ait_zip = args.ait_zip or download(
        AIT_ZIP_URL,
        args.cache / "russellmitchell_no-pcaps.zip",
    )
    flow_path = args.flow_csv or download(
        AIT_NETFLOW_URL,
        args.cache / "russellmitchell_netflows.zip",
    )

    logs = iter_selected_logs(ait_zip, default_year=args.default_year, max_lines=args.max_log_lines)
    print(f"parsed logs={len(logs)} attack_logs={sum(row.attack for row in logs)}")
    flows = read_flow_source(
        flow_path,
        max_benign=args.max_benign_flows,
        max_attack=args.max_attack_flows,
        max_rows=args.max_flow_rows,
        cache=args.cache,
    )
    bundle = build_bundle(logs, flows, max_logs=args.max_logs)
    if not bundle.logs or not bundle.flows:
        print("Nothing to import after the 6-hour window filter.", file=sys.stderr)
        return 1
    if args.profile == "microservice":
        settings = Settings()
        asyncio.run(load_bundle_microservice(bundle, settings=settings, replace=args.replace))
        print("Loaded into ClickHouse + PostgreSQL. Ensure backend runs with SEED_ON_STARTUP=false.")
        return 0
    asyncio.run(load_bundle(bundle, duckdb_path=args.duckdb, sqlite_path=args.sqlite))
    print("Start the console with SEED_ON_STARTUP=false and these database paths.")
    print(f"DUCKDB_PATH={args.duckdb}")
    print(f"SQLITE_PATH={args.sqlite}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
