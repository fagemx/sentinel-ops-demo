"""Deterministic SHA-256 hash-chaining and request fingerprinting utilities.

Strictly implements docs/CONTRACTS_API_AND_TOOLS.md Section 4.2 to guarantee
zero cross-DB serialization drift between SQLite (embedded) and PostgreSQL.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime strictly as canonical UTC 'YYYY-MM-DDTHH:MM:SS.ffffffZ'."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_iso(value: str) -> datetime:
    """Parse canonical ISO-8601 UTC string back to timezone-aware UTC datetime."""
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def genesis_hash(tenant_id: str) -> str:
    """Deterministic genesis prev_hash anchor for a tenant's audit ledger."""
    return f"GENESIS:{tenant_id}"


def canonical_json_dumps(obj: Any) -> str:
    """Produce canonical compact sorted-key JSON with UTF-8 preservation."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_audit_hash(
    *,
    prev_hash: str,
    seq_no: int,
    tenant_id: str,
    trace_id: str,
    actor_user_id: str,
    actor_roles: Sequence[str],
    event_type: str,
    target_id: str,
    retrieved_evidence_ids: Sequence[str],
    llm_mode: str,
    model_id: str,
    gate_status: str,
    payload_diff: Mapping[str, Any],
    created_at_iso: str,
) -> str:
    """Compute SHA-256 hex digest per Canon Section 4.2.

    `actor_roles` and `retrieved_evidence_ids` are always sorted before hashing,
    and `created_at_iso` is used verbatim as persisted in TEXT storage.
    """
    payload = {
        "seq_no": int(seq_no),
        "tenant_id": str(tenant_id),
        "trace_id": str(trace_id),
        "actor_user_id": str(actor_user_id),
        "actor_roles": sorted(str(role) for role in actor_roles),
        "event_type": str(event_type),
        "target_id": str(target_id),
        "retrieved_evidence_ids": sorted(str(eid) for eid in retrieved_evidence_ids),
        "llm_mode": str(llm_mode),
        "model_id": str(model_id),
        "gate_status": str(gate_status),
        "payload_diff": dict(payload_diff),
        "created_at_iso": str(created_at_iso),
    }
    canonical_payload = canonical_json_dumps(payload)
    material = f"{prev_hash}|{canonical_payload}".encode()
    return hashlib.sha256(material).hexdigest()


def compute_request_hash(method: str, path: str, body: Mapping[str, Any] | None = None) -> str:
    """Compute deterministic idempotency request fingerprint (RT-05)."""
    canonical_body = canonical_json_dumps(dict(body or {}))
    material = f"{method.upper()}|{path}|{canonical_body}".encode()
    return hashlib.sha256(material).hexdigest()
