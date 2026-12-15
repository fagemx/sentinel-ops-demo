"""Offline guard for the DeepEval and exporter suites.

Removes *_API_KEY from this process, refuses flags that turn errors or missing metrics into passes,
and blocks + records every non-loopback connection or DNS lookup; any attempt fails the session.
DeepEval registers a global pytest plugin that loads before this file, so DEEPEVAL_TELEMETRY_OPT_OUT=YES
and DEEPEVAL_DISABLE_DOTENV=1 must already be set in the shell; they are checked here.
"""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

REFUSED_FLAGS = ("IGNORE_DEEPEVAL_ERRORS", "SKIP_DEEPEVAL_MISSING_PARAMS", "DEEPEVAL_UPDATE_WARNING_OPT_IN")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
EGRESS: list[str] = []

for _k in [k for k in os.environ if k.upper().endswith("_API_KEY")]:
    del os.environ[_k]

_connect = socket.socket.connect
_getaddrinfo = socket.getaddrinfo


def _guard_connect(self: socket.socket, addr: object) -> None:
    host = addr[0] if isinstance(addr, tuple) else str(addr)
    if host not in LOOPBACK:
        EGRESS.append(f"connect {addr}")
        raise OSError(f"egress guard blocked {addr}")
    return _connect(self, addr)


def _guard_getaddrinfo(host, *args, **kwargs):  # type: ignore[no-untyped-def]
    if host is not None and host not in LOOPBACK:
        EGRESS.append(f"dns {host}")
        raise socket.gaierror(f"egress guard blocked DNS lookup of {host}")
    return _getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _guard_connect  # type: ignore[method-assign]
socket.getaddrinfo = _guard_getaddrinfo


def pytest_configure(config: pytest.Config) -> None:
    bad = [f for f in REFUSED_FLAGS if os.environ.get(f)]
    if bad:
        raise pytest.UsageError(f"refusing flags that turn errors or missing metrics into passes: {bad}")
    if os.environ.get("DEEPEVAL_TELEMETRY_OPT_OUT") != "YES" or os.environ.get("DEEPEVAL_DISABLE_DOTENV") != "1":
        raise pytest.UsageError("set DEEPEVAL_TELEMETRY_OPT_OUT=YES and DEEPEVAL_DISABLE_DOTENV=1 before pytest starts")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    log = os.environ.get("AGENT_EVAL_EGRESS_LOG")
    if log:
        Path(log).write_text(json.dumps({"egress_attempts": EGRESS}, indent=2) + "\n", encoding="utf-8")
    if EGRESS:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter) -> None:  # type: ignore[no-untyped-def]
    terminalreporter.write_line(f"egress_attempts={len(EGRESS)} {EGRESS[:5]}")
