"""One OS process per role, so every "restart" is a real process exit and a new process taking over.

  python -m experiments.approval_recovery.proc <role> --run-dir D [options]
  roles: setup | investigate | resume | approve | reject | recover | snapshot

Each process writes a start line (pid, ppid, role, boot_nonce) and an end line to <run-dir>/proc_log.jsonl;
the parent adds the return code. Kill points (`--kill-at`) call os._exit(86) right after the named store
method returns: no finally, no atexit, the same as a hard crash for SQLite. The last stdout line is
`RESULT <json>`. Exit codes: 0 ok, 2 input/config refused, 3 resume refused, 86 kill point, 1 unexpected.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from experiments.approval_recovery import stores
from experiments.approval_recovery.schema import InputError, load_a2_tasks

BOOT_NONCE = uuid.uuid4().hex
KILL_EXIT = 86


class Ctx:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.run_dir = Path(args.run_dir)
        self.biz, self.ckpt = self.run_dir / "biz.sqlite", self.run_dir / "ckpt.sqlite"
        self.events = self.run_dir / "events.jsonl"

    def log(self, **kw: Any) -> None:
        rec = {"pid": os.getpid(), "boot_nonce": BOOT_NONCE, "role": self.args.role,
               "t": datetime.now(UTC).isoformat(timespec="milliseconds"), **kw}
        with open(self.run_dir / "proc_log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def die(self, at: str) -> None:
        self.log(event="killed", at=at)
        os._exit(KILL_EXIT)


def install_kill_hook(ctx: Ctx, at: str | None) -> None:
    """Test-only monkeypatch inside this child process; product code is untouched."""
    from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore as S

    method = {"after_proposal_commit": "create_proposal", "after_approve_commit": "approve_proposal"}.get(at or "")
    if method is None:
        return
    orig = getattr(S, method)

    async def hooked(self: Any, *a: Any, **k: Any) -> Any:
        res = await orig(self, *a, **k)
        ctx.die(at)  # committed; the HTTP reply / node return never happens
        return res

    setattr(S, method, hooked)


def skew_store_clock(minutes: int) -> None:
    """Expiry probe: only the store's clock moves (JWT checks keep the real time)."""
    from sentinel_ops.adapters import state_sqlite

    real = state_sqlite.utc_now
    state_sqlite.utc_now = lambda: real() + timedelta(minutes=minutes)


def wait_line(expected: str) -> None:
    line = sys.stdin.readline().strip()
    if line != expected:
        raise InputError(f"expected {expected!r} on stdin, got {line!r}")


def say(text: str) -> None:
    print(text, flush=True)


async def _graph_deps(ctx: Ctx, client: Any, persona: str, tenant: str) -> Any:
    from experiments.approval_recovery.flows import GraphDeps, ModelConfig, case_for, session_auth
    from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore

    headers = await stores.login(client, persona, tenant)
    auth = await session_auth(client, headers)
    tasks = load_a2_tasks(Path(ctx.args.tasks)) if ctx.args.tasks else load_a2_tasks()
    return GraphDeps(
        biz=ctx.biz, ckpt=ctx.ckpt, client=client, headers=headers, auth=auth,
        state=SQLiteStateAndKnowledgeStore(str(ctx.biz)), case_for_task=lambda ref: case_for(tasks[ref][1]),
        model=ModelConfig(), guard=ctx.args.guard == "on", kill_at=ctx.args.kill_at, die=ctx.die, log=ctx.log,
        events_path=ctx.events, run_id=ctx.run_dir.name)


async def role_investigate(ctx: Ctx) -> dict[str, Any]:
    from experiments.approval_recovery.flows import (
        ModelConfig,
        case_for,
        graph_start,
        investigate_once,
        session_auth,
    )
    from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore

    a = ctx.args
    task, exp = (load_a2_tasks(Path(a.tasks)) if a.tasks else load_a2_tasks())[a.task]
    persona = exp.role
    async with stores.open_app(ctx.biz) as client:
        if a.flow == "native":
            headers = await stores.login(client, persona, "tenant_alpha")
            auth = await session_auth(client, headers)
            state = SQLiteStateAndKnowledgeStore(str(ctx.biz))
            telemetry = await stores.memory_telemetry()
            try:
                inv = await investigate_once(state, telemetry, auth, case_for(exp), model=ModelConfig(),
                                             run_id=ctx.run_dir.name, task_id=a.task, trace_id=a.thread,
                                             events_path=ctx.events)
            finally:
                telemetry.close()
                state.close()
            return {"status": "ok", "flow": "native", "investigation_id": inv.outcome.investigation_id,
                    "proposal_ids": [p.proposal_id for p in inv.proposals], "mode": inv.outcome.mode}
        deps = await _graph_deps(ctx, client, persona, "tenant_alpha")
        deps.telemetry = await stores.memory_telemetry()
        try:
            out = await graph_start(deps, a.thread, a.task, case_for(exp).get("incident_id"))
        finally:
            deps.telemetry.close()
            deps.state.close()
        out["flow"] = "graph"
        if a.park and out["next"] == ["await_review"]:
            ctx.log(event="parked", thread=a.thread)
            say(f"PARKED {a.thread} {os.getpid()}")
            sys.stdin.readline()  # blocks; the parent kills this process from outside
        return out


async def role_resume(ctx: Ctx) -> dict[str, Any]:
    from experiments.approval_recovery.flows import graph_resume

    a = ctx.args

    async def hold() -> None:
        ctx.log(event="lease_held")
        say("LEASED")
        await asyncio.to_thread(wait_line, "CONTINUE")

    async with stores.open_app(ctx.biz) as client:
        try:
            deps = await _graph_deps(ctx, client, a.persona, a.tenant)
        except Exception as exc:  # e.g. 401 on a revoked session: refused before touching anything
            import httpx
            if isinstance(exc, httpx.HTTPStatusError):
                return {"status": "refused", "codes": ["SESSION_REJECTED"], "http": exc.response.status_code}
            raise
        try:
            if a.sync_start:
                say("READY")
                await asyncio.to_thread(wait_line, "GO")
            return await graph_resume(deps, a.thread, nonce=BOOT_NONCE, pid=os.getpid(), use_lease=not a.no_lease,
                                      hold=hold if a.hold_lease else None,
                                      raw_value=json.loads(a.raw_resume) if a.raw_resume else None)
        finally:
            if deps.telemetry is not None:
                deps.telemetry.close()
            deps.state.close()


async def role_decide(ctx: Ctx) -> dict[str, Any]:
    from experiments.approval_recovery.approver import Approver

    a = ctx.args
    if a.clock_skew_minutes:
        skew_store_clock(a.clock_skew_minutes)
    async with stores.open_app(ctx.biz) as client:
        headers = await stores.login(client, a.persona, a.tenant)
        ap = Approver(client, ctx.run_dir / "approver_journal.jsonl", kill_at=a.kill_at, die=ctx.die)
        if a.sync_start:
            say("READY")
            await asyncio.to_thread(wait_line, "GO")
        if a.role == "recover":
            return {"status": "ok", **await ap.recover(headers, a.proposal, a.decision, resend=a.resend)}
        return {"status": "ok", **await ap.decide(headers, a.proposal, a.role, a.seed, key=a.key)}


async def role_snapshot(ctx: Ctx) -> dict[str, Any]:
    from experiments.approval_recovery.flows import graph_snapshot

    g = await graph_snapshot(ctx.ckpt, ctx.args.thread) if ctx.args.thread else None
    return {"status": "ok", "biz": stores.business_snapshot(ctx.biz).model_dump(),
            "graph": g.model_dump() if g else None}


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("role", choices=["setup", "investigate", "resume", "approve", "reject", "recover", "snapshot"])
    p.add_argument("--run-dir", required=True)
    p.add_argument("--thread")
    p.add_argument("--task")
    p.add_argument("--tasks", help="task file (default tasks.a2.v1.json)")
    p.add_argument("--flow", choices=["native", "graph"], default="graph")
    p.add_argument("--guard", choices=["on", "off"], default="on", help="off = naive control group")
    p.add_argument("--park", action="store_true")
    p.add_argument("--kill-at", choices=["after_proposal_commit", "after_approve_commit", "before_send",
                                         "in_reconcile"])
    p.add_argument("--as", dest="persona", choices=["sec_admin", "l1_ops"], default="sec_admin")
    p.add_argument("--tenant", choices=["tenant_alpha", "tenant_beta"], default="tenant_alpha")
    p.add_argument("--proposal")
    p.add_argument("--decision", choices=["approve", "reject"], default="approve")
    p.add_argument("--seed", default="ar-key")
    p.add_argument("--key", help="explicit idempotency key (probes only)")
    p.add_argument("--resend", action="store_true", help="recover: allow one re-send with the journaled key")
    p.add_argument("--clock-skew-minutes", type=int, default=0)
    p.add_argument("--sync-start", action="store_true")
    p.add_argument("--no-lease", action="store_true", help="control group only")
    p.add_argument("--hold-lease", action="store_true")
    p.add_argument("--raw-resume", help="forged resume value probe (JSON)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    ctx = Ctx(args)
    ctx.run_dir.mkdir(parents=True, exist_ok=True)
    ctx.log(event="start", ppid=os.getppid(), thread=args.thread, kill_at=args.kill_at, argv=sys.argv[1:])
    say(f"BOOT {os.getpid()} {BOOT_NONCE}")  # the interpreter pid (venv launchers on Windows have their own)
    rc = 1
    try:
        install_kill_hook(ctx, args.kill_at)
        if args.role == "setup":
            asyncio.run(stores.setup_business_db(ctx.biz))
            out: dict[str, Any] = {"status": "ok"}
        else:
            fn = {"investigate": role_investigate, "resume": role_resume, "approve": role_decide,
                  "reject": role_decide, "recover": role_decide, "snapshot": role_snapshot}[args.role]
            out = asyncio.run(fn(ctx))
        rc = 3 if out.get("status") == "refused" else 0
    except InputError as exc:
        out, rc = {"status": "input_error", "error": str(exc)}, 2
    say("RESULT " + json.dumps(out, ensure_ascii=False, default=str))
    ctx.log(event="end", exit=rc, result_status=out.get("status"), codes=out.get("codes"))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
