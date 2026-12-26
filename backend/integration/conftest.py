"""Opt-in PostgreSQL integration tests. Never point pg_ctl at a caller's cluster."""
from __future__ import annotations

import secrets
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest


@dataclass(frozen=True)
class Cluster:
    data: Path
    dsn: str = field(repr=False)

    def control(self, command: str) -> None:
        subprocess.run(
            ["pg_ctl", "-D", str(self.data), "-l", str(self.data.parent / "postgres.log"),
             "-w", "-t", "40", "-m", "fast", command],
            check=True, timeout=90,
        )


@pytest.fixture
def postgres() -> Iterator[Cluster]:
    """Own the data directory, credentials and listener, including on a failed test."""
    for tool in ("initdb", "pg_ctl"):
        if not shutil.which(tool):
            pytest.fail(f"Add the PostgreSQL bin directory to PATH (missing {tool})")
    with tempfile.TemporaryDirectory(prefix="sentinel-pg-") as tmp:
        yield from start_cluster(Path(tmp))


def start_cluster(tmp_path: Path) -> Iterator[Cluster]:
    password = secrets.token_hex(24)
    pwfile = tmp_path / "initial-password"
    pwfile.write_text(password + "\n", encoding="ascii")
    data = tmp_path / "data"
    try:
        subprocess.run(
            ["initdb", "-D", str(data), "-U", "restart_test", "--auth=scram-sha-256",
             "--encoding=UTF8", "--locale=C", f"--pwfile={pwfile}"],
            check=True, timeout=60,
        )
    finally:
        pwfile.unlink()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with (data / "postgresql.conf").open("a", encoding="ascii") as config:
        config.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = ''\n")
    cluster = Cluster(data, f"postgresql://restart_test:{password}@127.0.0.1:{port}/postgres")
    try:
        cluster.control("start")
        yield cluster
    finally:
        if (data / "postmaster.pid").exists():
            cluster.control("stop")
