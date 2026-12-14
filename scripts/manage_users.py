#!/usr/bin/env python3
"""Enterprise operator account CLI (`create` / `list` / `disable`) for SQLite or PostgreSQL.

Examples:
  python scripts/manage_users.py create --profile microservice \
      --username alice --tenant tenant_alpha --roles l1_ops,sec_admin --password "StrongPassword!2026"
  python scripts/manage_users.py list --profile microservice --tenant tenant_alpha
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
import uuid
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(_ROOT / "backend"))

from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore  # noqa: E402
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now  # noqa: E402
from sentinel_ops.domain.config import Settings  # noqa: E402
from sentinel_ops.domain.models import Role, UserAccount  # noqa: E402
from sentinel_ops.domain.password_crypto import hash_password  # noqa: E402


async def _run(args: argparse.Namespace) -> int:
    settings = Settings()
    pg: PostgresStateAndKnowledgeStore | None = None
    sq: SQLiteStateAndKnowledgeStore | None = None
    if args.profile == "microservice":
        pg = PostgresStateAndKnowledgeStore(args.postgres_dsn or settings.postgres_dsn)
        await pg.connect()
        store = pg
    else:
        sq = SQLiteStateAndKnowledgeStore(str(args.sqlite))
        store = sq

    try:
        if args.command == "create":
            password = args.password or getpass.getpass("Operator password (min 8 chars): ")
            roles = frozenset(Role(r.strip()) for r in args.roles.split(",") if r.strip())
            if not roles:
                print("At least one valid role (l1_ops, sec_admin) is required.", file=sys.stderr)
                return 2
            existing = await store.get_user_by_username(args.username)
            user_id = existing.user_id if existing is not None else f"usr-{uuid.uuid4().hex[:10]}"
            account = UserAccount(
                user_id=user_id,
                tenant_id=args.tenant,
                username=args.username.strip().lower(),
                password_hash=hash_password(password),
                roles=roles,
                active=True,
                created_at_iso=existing.created_at_iso if existing else format_utc_iso(utc_now()),
            )
            await store.upsert_user(account)
            print(
                f"Saved operator account username={account.username} user_id={account.user_id} "
                f"tenant={account.tenant_id} roles={sorted(r.value for r in account.roles)}"
            )
            return 0

        if args.command == "disable":
            existing = await store.get_user_by_username(args.username)
            if existing is None:
                print(f"User '{args.username}' not found.", file=sys.stderr)
                return 1
            await store.upsert_user(existing.model_copy(update={"active": False}))
            await store.bump_session_epoch(existing.tenant_id, existing.user_id)
            print(f"Disabled user '{existing.username}' and revoked active sessions.")
            return 0

        if args.command == "list":
            users = await store.list_users(args.tenant)
            if not users:
                print(f"No operator accounts in tenant '{args.tenant}'.")
                return 0
            for u in users:
                state_str = "ACTIVE" if u.active else "DISABLED"
                print(
                    f"  {u.username:24s} {u.user_id:16s} {state_str:9s} "
                    f"roles={','.join(sorted(r.value for r in u.roles))}"
                )
            return 0
        return 2
    finally:
        if pg is not None:
            await pg.close()
        if sq is not None:
            sq.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage SentinelOps production operator accounts.")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("create", "disable", "list"):
        p = sub.add_parser(name)
        p.add_argument("--profile", choices=("embedded", "microservice"), default="embedded")
        p.add_argument("--sqlite", type=Path, default=_ROOT / "data" / "runtime" / "live.sqlite3")
        p.add_argument("--postgres-dsn", default=None)
        if name in ("create", "disable"):
            p.add_argument("--username", required=True)
        if name in ("create", "list"):
            p.add_argument("--tenant", default="tenant_alpha")
        if name == "create":
            p.add_argument("--roles", default="l1_ops", help="Comma-separated: l1_ops,sec_admin")
            p.add_argument("--password", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
