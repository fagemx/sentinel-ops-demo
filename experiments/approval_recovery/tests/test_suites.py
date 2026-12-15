"""Every suite end to end (A2 venv; crash/concurrency/rollback spawn real processes). Each writes its own
report into a fresh temp output dir; exit code 0 means every recorded check passed."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from experiments.approval_recovery import fake_llm
from experiments.approval_recovery.suite import main


@pytest.mark.parametrize(("suite", "extra"), [
    ("parity", []), ("crash", []), ("concurrency", []), ("authz", []), ("rollback", []),
    ("dual", ["--mode", "scripted"]),
])
def test_suite_passes(tmp_path: Path, suite: str, extra: list[str]) -> None:
    out = tmp_path / "out"
    rc = main([suite, "--output", str(out), *extra])
    assert rc == 0, (out / "run.json").read_text(encoding="utf-8") if (out / "run.json").exists() else rc


def test_output_dir_must_be_new(tmp_path: Path) -> None:
    assert main(["parity", "--output", str(tmp_path)]) == 2


def test_local_mode_refuses_remote_url_and_longer_timeout(tmp_path: Path) -> None:
    assert main(["dual", "--mode", "local", "--local-llm-base-url", "http://10.0.0.5:11434/v1", "--local-llm-model", "m",
                 "--output", str(tmp_path / "a")]) == 2
    assert main(["dual", "--mode", "local", "--local-llm-base-url", "http://127.0.0.1:1/v1", "--local-llm-model", "m",
                 "--timeout-seconds", "13", "--output", str(tmp_path / "b")]) == 2


def test_dual_local_dry_run_against_fake_server(tmp_path: Path) -> None:
    """A206 rehearsal: same code path as the rented GPU run, fake loopback model, one 13 s question."""
    log = tmp_path / "requests.jsonl"
    server = fake_llm.make_server(0, log)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        out = tmp_path / "dual-local"
        rc = main(["dual", "--mode", "local", "--rounds", "1", "--timeout-seconds", "12", "--output", str(out),
                   "--local-llm-base-url", f"http://127.0.0.1:{server.server_address[1]}/v1",
                   "--local-llm-model", "fake-dry-run", "--run-kind", "local_dry_run"])
    finally:
        server.shutdown()
    assert rc == 0
    reqs = [r for r in map(json.loads, log.read_text(encoding="utf-8").splitlines()) if r["path"] == "/v1/chat/completions"]
    assert reqs and all(r["reasoning_effort"] == "none" for r in reqs)
    assert any(r["slow"] for r in reqs)
    assert all(r["response_format"] == {"type": "json_object"} for r in reqs if not r["has_tools"])
    rows = {r["task"]: r for r in json.loads((out / "dual.json").read_text(encoding="utf-8"))["rows"]}
    assert set(rows) == {"Q1", "Q2", "Q3", "P1", "P2", "P3", "I1", "I2", "I3"}
    assert rows["I3"]["investigation_mode"] == "degraded_deterministic"
    assert rows["P1"]["cards"] == 1 and rows["P1"]["good_cards"] == [1]
    assert all(r["review_status"] == "ok" and r["business_unchanged_by_review"] for r in rows.values())


HEAP_CORRUPTION = 0xC0000374  # the native crash the independent verifier hit once in ~317 children


def _crashing_spawn(real_spawn, crash_role: str):
    """Spawn as usual, except `crash_role` exits at once with the native-crash code (Windows) or 77 (elsewhere)."""
    import subprocess
    import sys

    from experiments.approval_recovery import harness

    code = HEAP_CORRUPTION if sys.platform == "win32" else 77

    def spawn(run_dir, role, *args, env=None):
        if role != crash_role:
            return real_spawn(run_dir, role, *args, env=env)
        p = harness.Child([sys.executable, "-c", f"import ctypes, sys; sys.stdout.flush(); "
                           f"ctypes.windll.kernel32.ExitProcess({code}) if sys.platform == 'win32' else exit({code})"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          encoding="utf-8")
        p.seen, p.role = [], role
        return p

    return spawn, code


def test_crashed_preparation_child_is_reported_with_role_and_exit_code(tmp_path: Path, monkeypatch) -> None:
    """A child that dies abnormally must stop its scenario with the child's role and exit code, not a later KeyError."""
    from experiments.approval_recovery import harness

    spawn, code = _crashing_spawn(harness.spawn, "setup")
    monkeypatch.setattr(harness, "spawn", spawn)
    out = tmp_path / "out"
    assert main(["rollback", "--output", str(out)]) == 1  # a failed check, not an exception
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    assert run["scenarios"][0]["failed_checks"] == ["child_exited_abnormally"]
    res = json.loads((out / "R1-fall-back-to-native" / "result.json").read_text(encoding="utf-8"))
    detail = res["checks"][-1]
    assert detail["role"] == "setup" and detail["returncode"] == code and detail["expected"] == [0]
    assert f"0x{code:08X}" in detail["message"]


def test_crash_in_a_concurrent_start_is_reported(tmp_path: Path, monkeypatch) -> None:
    """Same for a child that dies before printing READY in a synchronised start."""
    from experiments.approval_recovery import harness

    spawn, code = _crashing_spawn(harness.spawn, "approve")
    monkeypatch.setattr(harness, "spawn", spawn)
    out = tmp_path / "out"
    assert main(["concurrency", "--output", str(out)]) == 1
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    first = run["scenarios"][0]
    assert first["scenario"] == "C1-same-key" and first["failed_checks"] == ["child_exited_abnormally"]
