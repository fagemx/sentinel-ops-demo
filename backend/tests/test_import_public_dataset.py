"""Public-dataset import transforms stay inside the live query window."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from scripts.import_public_dataset import (
    ATTACKER_PUBLIC_IP,
    ParsedFlow,
    _column_map,
    _wanted_log,
    _write_bundle,
    build_bundle,
    is_blockable_ip,
    parse_flow_row,
    parse_log_line,
)
from sentinel_ops.domain.models import AuthContext, MetricType, Role
from sentinel_ops.domain.network_guard import validate_external_block_ip


def test_private_attack_source_becomes_one_blockable_public_ip() -> None:
    parsed = parse_log_line(
        "Jan 24 04:00:00 host sshd[9]: Failed password for invalid user root from 10.0.0.8 port 22 ssh2",
        host_id="intranet-server",
        facility="auth",
        default_year=2022,
    )
    assert parsed is not None
    assert parsed.attack is True
    assert parsed.src_ip == ATTACKER_PUBLIC_IP
    assert "10.0.0.8" not in parsed.message
    validate_external_block_ip(parsed.src_ip or "")

    benign = parse_log_line(
        "Jan 24 02:00:00 host CRON[1]: session opened for user root from 10.0.0.5",
        host_id="intranet-server",
        facility="syslog",
        default_year=2022,
    )
    assert benign is not None
    assert benign.attack is False
    assert benign.src_ip == "10.0.0.5"
    assert is_blockable_ip(benign.src_ip) is False


def test_old_attack_is_shifted_into_the_query_window_and_baselines_are_not_the_spike() -> None:
    anchor = datetime(2026, 12, 10, 6, 0, tzinfo=UTC)
    attack_log = parse_log_line(
        "Jan 24 04:00:00 host sshd[9]: Failed password for invalid user root from 10.0.0.8 port 22 ssh2",
        host_id="intranet-server",
        facility="auth",
        default_year=2022,
    )
    early_log = parse_log_line(
        "Jan 20 00:00:00 host CRON[1]: session opened for user root",
        host_id="intranet-server",
        facility="syslog",
        default_year=2022,
    )
    assert attack_log is not None and early_log is not None
    columns = _column_map(
        [
            "IPV4_SRC_ADDR",
            "IPV4_DST_ADDR",
            "L4_DST_PORT",
            "PROTOCOL",
            "OUT_BYTES",
            "IN_BYTES",
            "OUT_PKTS",
            "Attack",
        ]
    )
    benign = parse_flow_row(
        {
            "IPV4_SRC_ADDR": "192.168.1.2",
            "IPV4_DST_ADDR": "192.168.1.3",
            "L4_DST_PORT": "443",
            "PROTOCOL": "6",
            "OUT_BYTES": "1000",
            "IN_BYTES": "100",
            "OUT_PKTS": "4",
            "Attack": "Benign",
        },
        columns,
    )
    attack = parse_flow_row(
        {
            "IPV4_SRC_ADDR": "192.168.1.9",
            "IPV4_DST_ADDR": "192.168.1.3",
            "L4_DST_PORT": "22",
            "PROTOCOL": "6",
            "OUT_BYTES": "5000000",
            "IN_BYTES": "2000",
            "OUT_PKTS": "40",
            "Attack": "BruteForce",
        },
        columns,
    )
    assert benign is not None and attack is not None
    assert benign.src_ip == "192.168.1.2"
    assert attack.src_ip == ATTACKER_PUBLIC_IP

    bundle = build_bundle([early_log, attack_log], [benign, attack], anchor=anchor, max_logs=10)
    assert len(bundle.logs) == 1
    assert bundle.logs[0]["log_id"] == "LOG-AIT-000001"
    assert bundle.logs[0]["ts_epoch"] == pytest.approx(anchor.timestamp())
    assert bundle.flows
    assert all(row["flow_id"].startswith("FLOW-AIT-") for row in bundle.flows)
    assert all(row["metric_name"] == "outbound_mbps" for row in bundle.metrics)
    attack_metrics = [row for row in bundle.metrics if row["value"] > row["baseline_mean"]]
    assert attack_metrics
    assert attack_metrics[0]["baseline_mean"] != attack_metrics[0]["value"]
    assert bundle.max_z >= 3
    assert all(anchor.timestamp() - 6 * 3600 <= row["ts_epoch"] <= anchor.timestamp() for row in bundle.logs)
    assert all(anchor.timestamp() - 6 * 3600 <= row["ts_epoch"] <= anchor.timestamp() for row in bundle.flows)


def test_ait_netflow_header_keeps_scan_and_drops_browsing() -> None:
    columns = _column_map(
        [
            "#15#c_ip:1",
            "c_port:2",
            "c_pkts_all:3",
            "s_ip:15",
            "s_port:16",
            "s_bytes_all:23",
            "c_bytes_all:9",
            "timestamp",
            "label",
        ]
    )
    scan = parse_flow_row(
        {
            "#15#c_ip:1": "10.9.0.10",
            "c_port:2": "4444",
            "c_pkts_all:3": "12",
            "s_ip:15": "192.168.1.20",
            "s_port:16": "22",
            "s_bytes_all:23": "800000",
            "c_bytes_all:9": "4000",
            "timestamp": "2022-01-24 03:10:00.342596608",
            "label": "service_scan",
        },
        columns,
    )
    browsing = parse_flow_row(
        {
            "#15#c_ip:1": "192.168.230.122",
            "s_ip:15": "54.171.230.55",
            "s_port:16": "443",
            "s_bytes_all:23": "5000",
            "c_bytes_all:9": "700",
            "timestamp": "2022-01-21 05:25:26.342596608",
            "label": "browsing/update",
        },
        columns,
    )
    assert scan is not None and browsing is not None
    assert scan.attack is True
    assert scan.src_ip == ATTACKER_PUBLIC_IP
    assert scan.dst_ip == "192.168.1.20"
    assert scan.ts == datetime(2022, 1, 24, 3, 10, 0, 342596, tzinfo=UTC)
    assert browsing.attack is False
    assert browsing.src_ip == "192.168.230.122"


def test_dated_flow_uses_the_same_shift_as_the_attack_log() -> None:
    anchor = datetime(2026, 12, 10, 6, 0, tzinfo=UTC)
    attack_log = parse_log_line(
        "Jan 24 04:00:00 host sshd[9]: Failed password for invalid user root from 10.9.0.10 port 22 ssh2",
        host_id="intranet-server",
        facility="auth",
        default_year=2022,
    )
    assert attack_log is not None
    dated = ParsedFlow(
        ts=datetime(2022, 1, 24, 3, 30, tzinfo=UTC),
        src_ip=ATTACKER_PUBLIC_IP,
        dst_ip="10.9.0.1",
        dst_port=22,
        protocol="TCP",
        bytes_out=400000,
        bytes_in=1000,
        packets=20,
        attack=True,
        label="scan",
    )
    bundle = build_bundle([attack_log], [dated], anchor=anchor)
    assert bundle.flows[0]["ts_epoch"] == pytest.approx((anchor - timedelta(minutes=30)).timestamp())


async def test_imported_rows_are_visible_through_the_store_query() -> None:
    attack_log = parse_log_line(
        "Jan 24 04:00:00 host sshd[9]: Failed password for invalid user root from 10.0.0.8 port 22 ssh2",
        host_id="intranet-server",
        facility="auth",
        default_year=2022,
    )
    assert attack_log is not None
    columns = _column_map(["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_DST_PORT", "PROTOCOL", "OUT_BYTES", "Attack"])
    benign = parse_flow_row(
        {
            "IPV4_SRC_ADDR": "192.168.1.2",
            "IPV4_DST_ADDR": "10.0.0.8",
            "L4_DST_PORT": "443",
            "PROTOCOL": "6",
            "OUT_BYTES": "1500",
            "Attack": "Benign",
        },
        columns,
    )
    attack = parse_flow_row(
        {
            "IPV4_SRC_ADDR": "10.9.9.9",
            "IPV4_DST_ADDR": "10.0.0.8",
            "L4_DST_PORT": "22",
            "PROTOCOL": "6",
            "OUT_BYTES": "900000",
            "Attack": "BruteForce",
        },
        columns,
    )
    assert benign is not None and attack is not None
    bundle = build_bundle(
        [attack_log],
        [benign, attack],
        anchor=datetime.now(UTC) - timedelta(minutes=10),
    )
    from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
    from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore

    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await _write_bundle(bundle, telemetry, state)
        auth = AuthContext(
            user_id="lab-import",
            tenant_id="tenant_alpha",
            roles=frozenset({Role.SEC_ADMIN}),
        )
        logs = await telemetry.search_structured_logs(auth, lookback_minutes=180, limit=5)
        summary = await telemetry.query_telemetry_metrics(
            auth,
            host_id=bundle.primary_host_id,
            metric_type=MetricType.OUTBOUND_SPIKE,
            lookback_minutes=360,
        )
        incidents = await state.list_incidents(auth)
        runbooks = await state.search_runbooks(auth, query="WebShell WPScan BLOCK_EXTERNAL_IP", top_k=5)
    finally:
        telemetry.close()
        state.close()

    assert logs.total_matched == 1
    assert logs.records[0].log_id == "LOG-AIT-000001"
    assert summary.top_talkers
    assert summary.top_talkers[0].flow_id.startswith("FLOW-AIT-")
    assert summary.points
    assert incidents[0].incident_id == "INC-LAB-001"
    assert incidents[0].primary_host_id == bundle.primary_host_id
    assert ATTACKER_PUBLIC_IP in incidents[0].summary
    assert runbooks
    for chunk in runbooks:
        assert "[LOG-AIT]" not in chunk.content
        assert "[FLOW-AIT]" not in chunk.content


def test_suricata_and_apache_victim_logs_parse_and_exclude_attacker_runner() -> None:
    suri = parse_log_line(
        "01/24/2022-03:57:01.688371  [**] [1:2024364:4] ET SCAN Possible Nmap User-Agent Observed "
        "[**] [Classification: Web Application Attack] [Priority: 1] {TCP} 172.19.131.174:38710 -> 10.143.2.4:80",
        host_id="intranet_server",
        facility="suricata",
        default_year=2022,
    )
    assert suri is not None
    assert suri.attack is True
    assert suri.src_ip == ATTACKER_PUBLIC_IP
    assert "172.19.131.174" not in suri.message

    web = parse_log_line(
        '172.19.131.174 - - [24/Jan/2022:03:58:23 +0000] '
        '"GET /wp-content/uploads/2022/01/shell.php?wp_meta=WyJ3aG9hbWkiXQ%3D%3D HTTP/1.1" '
        '200 506753 "-" "python-requests/2.27.1"',
        host_id="intranet_server",
        facility="apache",
        default_year=2022,
    )
    assert web is not None
    assert web.attack is True
    assert web.src_ip == ATTACKER_PUBLIC_IP
    assert "172.19.131.174" not in web.message

    attacker_info = zipfile.ZipInfo("gather/attacker_0/logs/attacks.log")
    attacker_info.file_size = 2000
    assert _wanted_log(attacker_info) is False

    victim_suri = zipfile.ZipInfo("gather/intranet_server/logs/suricata/fast.log")
    victim_suri.file_size = 10000
    assert _wanted_log(victim_suri) is True

    victim_web = zipfile.ZipInfo("gather/intranet_server/logs/apache2/intranet.smith.russellmitchell.com-access.log.2")
    victim_web.file_size = 1500000
    assert _wanted_log(victim_web) is True
