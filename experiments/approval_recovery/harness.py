"""Parent side of the multi-process tests: start role processes, wait on blocking reads (never sleep),
record each child's return code next to its own start/end lines in proc_log.jsonl.

On Windows a venv's python.exe is a launcher that starts the real interpreter as a second process, so
Popen.pid is not the interpreter. Every child prints `BOOT <pid> <nonce>` first; we track both pids and an
external kill terminates the interpreter itself, then waits on its handle until it is gone.

Every child's exit code is checked against what the step expects (0 unless the step says otherwise). An unexpected
code raises ChildFailed naming the role, pids and code, so a scenario never continues on a broken state (an
independent run once hit a native crash, 0xC0000374, that later surfaced as a misleading KeyError). No retries.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CHILD_TIMEOUT_S = 120  # upper bound per child; a hang fails the test instead of blocking it


def child_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(STORAGE_PROFILE="embedded", LLM_MODE="replay", PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    for k in [k for k in env if k.endswith("_API_KEY")]:
        env.pop(k)
    return env


@dataclass
class Done:
    rc: int
    result: dict[str, Any]
    pid: int  # the interpreter's own pid (from its BOOT line); 0 if it never booted
    nonce: str
    launcher_pid: int
    stdout: str
    stderr: str


class Child(subprocess.Popen):  # type: ignore[type-arg]
    child_pid: int = 0
    nonce: str = ""
    role: str = "?"
    seen: list[str]


class ChildFailed(Exception):
    """A child process ended with an exit code its step did not expect (crash, refusal, input error...)."""

    def __init__(self, role: str, pid: int, launcher_pid: int, returncode: int | None, expected: list[int] | str,
                 stderr: str) -> None:
        rc = "still running" if returncode is None else f"{returncode} (0x{returncode & 0xFFFFFFFF:08X})"
        self.detail = {"role": role, "pid": pid, "launcher_pid": launcher_pid, "returncode": returncode,
                       "expected": expected, "stderr_tail": stderr[-1500:],
                       "message": f"{role} child pid {pid} (launcher {launcher_pid}) ended with {rc}; expected {expected}"}
        super().__init__(self.detail["message"])


def _expected(expect: int | tuple[int, ...] | None) -> list[int] | None:
    return None if expect is None else [expect] if isinstance(expect, int) else list(expect)


def _boot(p: Child, line: str) -> None:
    _, pid, nonce = line.split()
    p.child_pid, p.nonce = int(pid), nonce


def _result(stdout: str) -> dict[str, Any]:
    lines = [x for x in stdout.splitlines() if x.startswith("RESULT ")]
    return json.loads(lines[-1][7:]) if lines else {}


def _reaped(run_dir: Path, role: str, p: Child, rc: int | None, how: str = "exit") -> None:
    with open(Path(run_dir) / "proc_log.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"event": "reaped", "role": role, "pid": p.child_pid, "boot_nonce": p.nonce,
                            "launcher_pid": p.pid, "returncode": rc, "how": how}) + "\n")


def spawn(run_dir: Path, role: str, *args: str, env: dict[str, str] | None = None) -> Child:
    p = Child([sys.executable, "-m", "experiments.approval_recovery.proc", role, "--run-dir", str(run_dir), *args],
              cwd=ROOT, env=env or child_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
              stderr=subprocess.PIPE, text=True, encoding="utf-8")
    p.seen, p.role = [], role
    return p


def finish(run_dir: Path, role: str, p: Child, stdin: str | None = None,
           expect: int | tuple[int, ...] | None = 0) -> Done:
    try:
        out, err = p.communicate(input=stdin, timeout=CHILD_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        _reaped(run_dir, role, p, p.returncode, "timeout_killed")
        raise AssertionError(f"{role} pid {p.pid} exceeded {CHILD_TIMEOUT_S}s\n{err[-2000:]}") from None
    full = "\n".join(p.seen) + "\n" + out
    if not p.child_pid:
        boot = next((x for x in full.splitlines() if x.startswith("BOOT ")), None)
        if boot:
            _boot(p, boot)
    _reaped(run_dir, role, p, p.returncode)
    want = _expected(expect)
    if want is not None and p.returncode not in want:
        raise ChildFailed(role, p.child_pid, p.pid, p.returncode, want, err)
    return Done(p.returncode, _result(full), p.child_pid, p.nonce, p.pid, full, err)


def run(run_dir: Path, role: str, *args: str, env: dict[str, str] | None = None,
        expect: int | tuple[int, ...] | None = 0) -> Done:
    return finish(run_dir, role, spawn(run_dir, role, *args, env=env), expect=expect)


def read_line(p: Child) -> str:
    """Next protocol line from the child's stdout (blocking; the child flushes every line)."""
    assert p.stdout is not None
    while True:
        line = p.stdout.readline()
        if not line:  # the child ended before the line the parent is waiting for
            rc = p.wait(timeout=CHILD_TIMEOUT_S)
            raise ChildFailed(p.role, p.child_pid, p.pid, rc, "a protocol line before exiting",
                              p.stderr.read() if p.stderr else "")
        line = line.strip()
        if line.startswith("BOOT "):
            _boot(p, line)
            continue
        p.seen.append(line)
        return line


def read_until(p: Child, prefix: str) -> str:
    while True:
        line = read_line(p)
        if line.startswith(prefix):
            return line


def _terminate_and_wait(pid: int, timeout_s: float) -> None:
    if sys.platform != "win32":
        os.kill(pid, 9)
        return
    k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = k32.OpenProcess(0x0001 | 0x00100000, False, pid)  # PROCESS_TERMINATE | SYNCHRONIZE
    if not handle:
        return  # already gone
    try:
        k32.TerminateProcess(handle, 1)
        if k32.WaitForSingleObject(handle, int(timeout_s * 1000)) != 0:
            raise AssertionError(f"pid {pid} still alive after TerminateProcess")
    finally:
        k32.CloseHandle(handle)


def kill_external(run_dir: Path, role: str, p: Child) -> int:
    """Real external kill of the interpreter process (TerminateProcess on Windows, SIGKILL elsewhere)."""
    if not p.child_pid:
        raise AssertionError("read the child's first protocol line before killing it (BOOT gives its pid)")
    _terminate_and_wait(p.child_pid, CHILD_TIMEOUT_S)
    if p.pid != p.child_pid:
        p.kill()  # the launcher, if any
    rc = p.wait(timeout=CHILD_TIMEOUT_S)
    p.communicate()
    _reaped(run_dir, role, p, rc, "external_kill")
    return rc


def proc_log(run_dir: Path) -> list[dict[str, Any]]:
    path = Path(run_dir) / "proc_log.jsonl"
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


def events(run_dir: Path) -> list[dict[str, Any]]:
    path = Path(run_dir) / "events.jsonl"
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []
