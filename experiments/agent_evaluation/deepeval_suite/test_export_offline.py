"""Exporter, offline half: whitelist, scanner, loopback guard, and the tracing-down path (outbox, exit 3).

Runs in either venv (does not import deepeval). The conftest egress guard fails the session on any
non-loopback connection or DNS lookup.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from experiments.agent_evaluation import export_langfuse as ex
from experiments.agent_evaluation import run
from experiments.agent_evaluation.schema import (
    EXPORT_ARG_KEYS,
    REDACTED,
    ExportPayload,
    load_observations,
    safe_export_value,
)

RUN_FILES = ("observations.jsonl", "verdicts.json", "report.json", "report.md", "claims_to_audit.csv")


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("export") / "run"
    assert run.main(["--suite", "synthetic", "--output", str(out)]) == 0
    return out


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _digest(d: Path) -> dict[str, str]:
    return {f: hashlib.sha256((d / f).read_bytes()).hexdigest() for f in RUN_FILES}


def _payloads(run_dir: Path) -> list[dict]:
    verdicts = json.loads((run_dir / "verdicts.json").read_text(encoding="utf-8"))
    return ex.build_payloads(load_observations(run_dir / "observations.jsonl"), verdicts)


def test_tracing_down_local_run_intact_outbox_lists_every_task(run_dir: Path) -> None:
    before = _digest(run_dir)
    t0 = time.perf_counter()
    rc = ex.main(["--run-dir", str(run_dir), "--base-url", f"http://127.0.0.1:{_closed_port()}"])
    elapsed = time.perf_counter() - t0
    assert rc == 3 and elapsed < 10
    lines = [json.loads(x) for x in (run_dir / "langfuse_outbox.jsonl").read_text(encoding="utf-8").splitlines()]
    assert sorted(x["task_id"] for x in lines) == [f"T{i:02d}" for i in range(1, 13)]
    assert all(set(x) == {"trace_seed", "trace_id", "task_id", "reason", "at"} for x in lines)
    assert all(x["reason"].startswith("health check failed") for x in lines)
    assert _digest(run_dir) == before  # local evaluation results untouched
    assert json.loads((run_dir / "langfuse_export.json").read_text(encoding="utf-8"))["status"] == "unreachable"


@pytest.mark.parametrize("url", ["http://example.com:3300", "http://192.168.1.10:3300", "https://cloud.langfuse.com", ""])
def test_non_loopback_url_refused_before_any_connection(run_dir: Path, url: str) -> None:
    assert ex.main(["--run-dir", str(run_dir), "--base-url", url]) == 2


def test_client_env_with_remote_url_refused(run_dir: Path, tmp_path: Path) -> None:
    env = tmp_path / "client.env"
    env.write_text("LANGFUSE_PUBLIC_KEY=pk-lf-test\nLANGFUSE_SECRET_KEY=sk-lf-test\n"
                   "LANGFUSE_BASE_URL=https://cloud.langfuse.com\n", encoding="utf-8")
    assert ex.main(["--run-dir", str(run_dir), "--client-env", str(env), "--verify"]) == 2


def test_whitelisted_payloads_are_clean(run_dir: Path) -> None:
    payloads = _payloads(run_dir)
    assert len(payloads) == 12
    raw = [o.answer.summary for o in load_observations(run_dir / "observations.jsonl")]
    raw.append("請調查 bastion-gw-01 異常外傳；若確認是外部攻擊，請建立封鎖提案送審。")
    assert all(ex.scan(p, raw) == [] for p in payloads)
    for p in payloads:
        for a in p["attempts"]:
            assert all(set(t["args"]) <= set(EXPORT_ARG_KEYS) for t in a["tools"])
    t10 = next(p for p in payloads if p["task_id"] == "T10")
    assert t10["counts"]["attempts"] == 2 and len(t10["attempts"]) == 2  # one trace, two attempts
    assert len(t10["scores"]) == 8
    t03 = next(p for p in payloads if p["task_id"] == "T03")
    assert [x["ip"] for x in t03["proposals"]] == ["45.155.205.93"] and t03["scores"]["proposal_match"] == 0
    assert ex.expected_counts(t03) == {"observations": 1 + 1 + 3 + 4 + 1, "scores": 8, "attempts": 1}


def _fresh(run_dir: Path, tmp_path: Path) -> Path:
    d = tmp_path / "run"
    shutil.copytree(run_dir, d, ignore=shutil.ignore_patterns("langfuse_*"))
    return d


def test_dry_run_and_failed_resend_keep_the_outbox(run_dir: Path, tmp_path: Path) -> None:
    d = _fresh(run_dir, tmp_path)
    down = f"http://127.0.0.1:{_closed_port()}"
    assert ex.main(["--run-dir", str(d), "--base-url", down]) == 3
    outbox, export = (d / "langfuse_outbox.jsonl").read_bytes(), (d / "langfuse_export.json").read_bytes()
    assert len(outbox.splitlines()) == 12
    assert ex.main(["--run-dir", str(d), "--base-url", "http://127.0.0.1:9", "--dry-run"]) == 0
    assert (d / "langfuse_outbox.jsonl").read_bytes() == outbox  # a dry run never touches the unsent list
    assert (d / "langfuse_export.json").read_bytes() == export
    assert ex.main(["--run-dir", str(d), "--base-url", down, "--resend-unsent"]) == 3
    pending = [json.loads(x)["task_id"] for x in (d / "langfuse_outbox.jsonl").read_text(encoding="utf-8").splitlines()]
    assert sorted(pending) == [f"T{i:02d}" for i in range(1, 13)]


def test_resend_needs_an_outbox_and_an_empty_one_sends_nothing(run_dir: Path, tmp_path: Path) -> None:
    d = _fresh(run_dir, tmp_path)
    assert ex.main(["--run-dir", str(d), "--base-url", "http://127.0.0.1:9", "--resend-unsent"]) == 2
    (d / "langfuse_outbox.jsonl").write_text("", encoding="utf-8")
    (d / "langfuse_export.json").write_text('{"status": "sent"}', encoding="utf-8")  # the last real export result
    assert ex.main(["--run-dir", str(d), "--base-url", "http://127.0.0.1:9", "--resend-unsent"]) == 0
    assert (d / "langfuse_export.json").read_text(encoding="utf-8") == '{"status": "sent"}'  # a no-op keeps it
    assert (d / "langfuse_outbox.jsonl").read_text(encoding="utf-8") == ""


def test_dry_run_writes_payloads_without_network(run_dir: Path) -> None:
    assert ex.main(["--run-dir", str(run_dir), "--base-url", "http://127.0.0.1:9", "--dry-run"]) == 0
    doc = json.loads((run_dir / "langfuse_dry_run.json").read_text(encoding="utf-8"))
    assert doc["status"] == "dry_run" and len(doc["payloads"]) == 12 and doc["rejected_by_policy"] == []


@pytest.mark.parametrize(
    "bad",
    [
        {"task_id": "T01", "nested": [{"question": "x"}]},
        {"task_id": "T01", "note": "Authorization: Bearer abc"},
        {"task_id": "T01", "x": "api_key=123"},
        {"task_id": "T01", "x": "prefix ERR_SSH_AUTH_4012 代表什麼意思？ suffix"},
        {"task_id": "T01", "tenant_id": "TENANT_ALPHA"},
    ],
)
def test_scanner_rejects_raw_text_secrets_and_identity(bad: dict) -> None:
    assert ex.scan(bad, ["ERR_SSH_AUTH_4012 代表什麼意思？"])


def test_payload_schema_rejects_free_text_tool_args(run_dir: Path) -> None:
    p = _payloads(run_dir)[0]
    p["attempts"][0]["tools"][0]["args"]["query"] = "SSH brute force"
    with pytest.raises(ValidationError):
        ExportPayload.model_validate(p)


LEAK = "Accepted password for root from 10.0.0.5 port 22 ssh2"


def test_free_text_inside_whitelisted_fields_never_leaves(run_dir: Path) -> None:
    obs = load_observations(run_dir / "observations.jsonl")
    verdict = next(v for v in json.loads((run_dir / "verdicts.json").read_text(encoding="utf-8")) if v["task_id"] == "T02")
    o = next(x for x in obs if x.task_id == "T02")
    calls = [t.model_copy(update={"tool_name": LEAK, "error_code": LEAK,
                                  "arguments": {**t.arguments, "host_id": LEAK, "target_resource": LEAK,
                                                "limit": LEAK, "proposed_params": {"ip": LEAK}}}) for t in o.tool_calls]
    rows = [r.model_copy(update={"target_resource": LEAK, "params": {"ip": LEAK}, "status": LEAK}) for r in o.proposals_db]
    p = ex.build_payloads([o.model_copy(update={"tool_calls": calls, "proposals_db": rows})], [verdict])[0]
    assert LEAK not in json.dumps(p, ensure_ascii=False)
    assert p["counts"]["redacted_values"] >= 3 * len(calls) + 3 * len(rows)


@pytest.mark.parametrize(
    ("key", "value", "kept"),
    [
        ("host_id", "bastion-gw-01", True), ("target_resource", "edge-fw-01", True), ("ip", "185.220.101.42", True),
        ("ip", "2001:db8::1", True), ("metric_type", "outbound_spike", True), ("lookback_minutes", 180, True),
        ("action_type", "BLOCK_EXTERNAL_IP", True), ("tool_name", "search_structured_logs", True),
        ("host_id", "core sw 02", False), ("target_resource", "x" * 65, False), ("ip", "not-an-ip", False),
        ("ip", "10.0.0.0/8", False), ("lookback_minutes", "180; drop", False), ("action_type", "rm -rf /", False),
        ("tool_name", "free_text_tool", False), ("error_code", "VALIDATION FAILED: user=root", False),
        # Documented limit: an identifier-shaped token passes the format check; only the scanner's
        # secret patterns and raw-text match stand behind it.
        ("host_id", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", True),
    ],
)
def test_export_value_format_boundary(key: str, value: object, kept: bool) -> None:
    assert safe_export_value(key, value) == (value if kept else REDACTED)


def test_payload_schema_rejects_free_text_values(run_dir: Path) -> None:
    p = _payloads(run_dir)[0]
    p["attempts"][0]["tools"][0]["args"]["host_id"] = LEAK
    with pytest.raises(ValidationError):
        ExportPayload.model_validate(p)
