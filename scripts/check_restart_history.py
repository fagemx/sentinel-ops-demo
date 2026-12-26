"""Run today's restart tests against the two published snapshots in fresh directories."""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEFORE = "21989d125726c45a1708a42736b1696a80b519ae"
FIXED = "69c3c75183a3f69e8cf8ab0970442f4b64b12b02"
SQLITE = "backend/tests/test_startup_seed_restart.py"
PG = "backend/integration/test_postgres_restart.py"
CASES = {
    f"{SQLITE}::test_restart_with_default_seed_keeps_approved_policy_and_writes_nothing",
    f"{SQLITE}::test_restart_after_the_ledger_was_wiped_keeps_the_applied_policy_and_warns",
    f"{PG}::test_postgres_restart[intact]",
    f"{PG}::test_postgres_restart[missing-alpha-ledger]",
}


def check(revision: str, work: Path) -> None:
    print(f"\nTesting {revision}", flush=True)
    archive = subprocess.check_output([
        "git", "archive", "--format=zip", revision, "backend/sentinel_ops", "backend/__init__.py", "pyproject.toml",
    ], cwd=ROOT)
    with zipfile.ZipFile(io.BytesIO(archive)) as source:
        source.extractall(work)
    for file in (SQLITE, PG, "backend/integration/conftest.py", "backend/tests/restart_settings.py"):
        (work / file).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / file, work / file)
    system = {"PATH", "HOME", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "COMSPEC", "PATHEXT",
              "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LD_LIBRARY_PATH", "LANG"}
    env = {k: v for k, v in os.environ.items() if k.upper() in system}
    # Bound the app processes and pg_ctl individually so pytest can always tear down its clusters.
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-v", "--tb=short", "--junitxml=results.xml", *sorted(CASES)],
        cwd=work, env={**env, "PYTHONPATH": str(work / "backend"), "PYTHONUTF8": "1"},
    )
    # A failing setup, an import error or a skipped test cannot count as reproducing the bug.
    cases = ET.parse(work / "results.xml").findall(".//testcase")
    if sorted(c.get("name") for c in cases) != sorted(node.split("::")[1] for node in CASES):
        raise SystemExit("Expected exactly the four restart cases")
    for case in cases:
        failure = case.find("failure")
        if case.find("error") is not None or case.find("skipped") is not None:
            raise SystemExit(f"Incomplete run: {case.get('name')}")
        if revision == BEFORE:
            message = failure.get("message", "") if failure is not None else ""
            if "post-restart policy" not in message or "assert (1, []) == (2, ['185.220.101.42'])" not in message:
                raise SystemExit(f"Expected a policy reset in {case.get('name')}")
        elif failure is not None:
            raise SystemExit(f"Regression in {case.get('name')}")
    if result.returncode != (1 if revision == BEFORE else 0):
        raise SystemExit(f"Unexpected pytest exit {result.returncode}")
    print(f"{revision[:7]}: " + ("4 policy resets reproduced" if revision == BEFORE else "4 policies preserved"))


if __name__ == "__main__":
    for ref in (BEFORE, FIXED):
        with tempfile.TemporaryDirectory(prefix="sentinel-restart-") as tmp:
            check(ref, Path(tmp))
