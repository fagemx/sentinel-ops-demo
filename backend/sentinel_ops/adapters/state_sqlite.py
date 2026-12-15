"""SQLite + FTS5 + Local Vector implementation of StateAndAuditStore & KnowledgeStore.

Used in `STORAGE_PROFILE=embedded` for sub-10s zero-Docker CI and laptop demos.
Enforces:
- Strict global lock ordering: idempotency_keys (Step 0) -> incidents ->
  action_proposals -> device_policies -> audit_ledger (Step 4)
- Process-wide asyncio.Lock + SQLite `BEGIN IMMEDIATE` serialization (RT-07)
- Atomic Step-0 idempotency claim with request_hash verification (RT-05)
- Optimistic version & expiry fencing on approve + anti-Lost-Update fencing on rollback (RT-06)
- SQL-layer RBAC `allowed_roles` Pre-filtering BEFORE BM25 + Vector RRF (k=60) scoring
- Verbatim UTC `created_at_iso` persistence + UNIQUE(tenant_id, seq_no) & UNIQUE(tenant_id, prev_hash)
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import uuid
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from sentinel_ops.adapters.embeddings import (
    MultilingualHashSemanticEmbedder,
    cosine_similarity,
    extract_error_codes,
    tokenize_for_bm25,
)
from sentinel_ops.domain.audit_crypto import (
    canonical_json_dumps,
    compute_audit_hash,
    format_utc_iso,
    genesis_hash,
    parse_utc_iso,
    utc_now,
)
from sentinel_ops.domain.audit_verifier import verify_audit_entries
from sentinel_ops.domain.errors import (
    IdempotencyMismatchError,
    InsufficientRoleError,
    ProposalExpiredError,
    ProposalStateError,
    ResourceNotFoundError,
    RollbackSupersededError,
    ValidationFailedError,
    VersionConflictError,
)
from sentinel_ops.domain.models import (
    ActionProposal,
    ActionType,
    AttachmentRecord,
    AuditEntry,
    AuditVerificationResult,
    AuthContext,
    DevicePolicy,
    Incident,
    IncidentStatus,
    InvestigationRecord,
    OutboxEvent,
    OutboxOperation,
    OutboxStatus,
    ProposalDecisionResult,
    ProposalStatus,
    Role,
    RunbookChunk,
    Severity,
    UserAccount,
    validate_proposed_params,
)
from sentinel_ops.ports.knowledge import EmbeddingProvider, RetrievalMode

RRF_K = 60
MIN_VECTOR_ONLY_SIMILARITY = 0.24


def compute_after_snapshot(
    before_snapshot: dict[str, Any],
    action_type: ActionType,
    validated_params: dict[str, Any],
) -> dict[str, Any]:
    """Deterministically compute the target policy config snapshot after applying a proposal."""
    after = json.loads(json.dumps(before_snapshot))
    if action_type == ActionType.BLOCK_EXTERNAL_IP:
        blocked: list[dict[str, Any]] = list(after.get("blocked_ips", []))
        ip_val = validated_params["ip"]
        blocked = [entry for entry in blocked if entry.get("ip") != ip_val]
        blocked.append({"ip": ip_val, "ttl_hours": validated_params["ttl_hours"]})
        after["blocked_ips"] = blocked
    elif action_type == ActionType.ENABLE_DYNAMIC_THRESHOLD:
        after["dynamic_threshold"] = {
            "enabled": True,
            "sigma_k": validated_params["sigma_k"],
            "min_persist_windows": validated_params["min_persist_windows"],
        }
    elif action_type == ActionType.CREATE_INCIDENT_TICKET:
        tickets: list[dict[str, Any]] = list(after.get("open_tickets", []))
        tickets.append(
            {
                "severity": validated_params["severity"],
                "assignee_group": validated_params["assignee_group"],
                "status": "OPEN",
            }
        )
        after["open_tickets"] = tickets
    return after


def version_conflict_payload(proposal: ActionProposal, found_version: int) -> dict[str, Any]:
    """Canonical `PROPOSAL_VERSION_CONFLICT` audit payload shared by both engines (P2-07)."""
    return {
        "reason": "base_config_version_mismatch",
        "target_resource": proposal.target_resource,
        "action_type": proposal.action_type.value,
        "expected_version": proposal.base_config_version,
        "found_version": found_version,
    }


class SQLiteStateAndKnowledgeStore:
    """Unified embedded OLTP State, Hash-Chained Audit Ledger, and Hybrid RAG Store."""

    def __init__(
        self,
        db_path: str = ":memory:",
        *,
        embedder: EmbeddingProvider | None = None,
    ) -> None:
        self._db_path = db_path
        self._embedder: EmbeddingProvider = embedder or MultilingualHashSemanticEmbedder()
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._write_lock = asyncio.Lock()
        self._bootstrap_schema()

    def _bootstrap_schema(self) -> None:
        cur = self._conn.cursor()
        if self._db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.execute("PRAGMA busy_timeout=5000;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS idempotency_keys (
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT,
                created_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, idempotency_key)
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                primary_host_id TEXT NOT NULL,
                affected_hosts_json TEXT NOT NULL,
                alert_count INTEGER NOT NULL,
                anomaly_z_score REAL NOT NULL,
                category TEXT NOT NULL,
                created_at_iso TEXT NOT NULL,
                updated_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, incident_id)
            );

            CREATE TABLE IF NOT EXISTS device_policies (
                policy_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                target_resource TEXT NOT NULL,
                current_version INTEGER NOT NULL,
                config_json TEXT NOT NULL,
                updated_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, target_resource)
            );

            CREATE TABLE IF NOT EXISTS action_proposals (
                proposal_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                incident_id TEXT,
                investigation_id TEXT,
                action_type TEXT NOT NULL,
                target_resource TEXT NOT NULL,
                proposed_params_json TEXT NOT NULL,
                before_snapshot_json TEXT NOT NULL,
                after_snapshot_json TEXT NOT NULL,
                base_config_version INTEGER NOT NULL,
                applied_config_version INTEGER,
                supporting_citation_ids_json TEXT NOT NULL,
                risk_note TEXT NOT NULL,
                status TEXT NOT NULL,
                created_by_user_id TEXT NOT NULL,
                decided_by_user_id TEXT,
                decision_reason TEXT,
                created_at_iso TEXT NOT NULL,
                expires_at_iso TEXT NOT NULL,
                decided_at_iso TEXT,
                PRIMARY KEY (tenant_id, proposal_id)
            );

            CREATE TABLE IF NOT EXISTS audit_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq_no INTEGER NOT NULL,
                tenant_id TEXT NOT NULL,
                trace_id TEXT NOT NULL,
                actor_user_id TEXT NOT NULL,
                actor_roles_json TEXT NOT NULL,
                event_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                retrieved_evidence_ids_json TEXT NOT NULL,
                llm_mode TEXT NOT NULL,
                model_id TEXT NOT NULL,
                gate_status TEXT NOT NULL,
                payload_diff_json TEXT NOT NULL,
                created_at_iso TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                UNIQUE (tenant_id, seq_no),
                UNIQUE (tenant_id, prev_hash)
            );

            CREATE TABLE IF NOT EXISTS investigations (
                investigation_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                incident_id TEXT,
                host_id TEXT,
                user_id TEXT NOT NULL,
                question TEXT NOT NULL,
                mode TEXT NOT NULL,
                model_id TEXT NOT NULL,
                status TEXT NOT NULL,
                diagnosis_json TEXT NOT NULL,
                tool_trace_json TEXT NOT NULL,
                evidence_ids_json TEXT NOT NULL,
                created_at_iso TEXT NOT NULL,
                updated_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, investigation_id)
            );

            CREATE TABLE IF NOT EXISTS attachments (
                attachment_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                uploader_user_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                content_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                sha256_hex TEXT NOT NULL,
                storage_bytes_b64 TEXT NOT NULL,
                created_at_iso TEXT NOT NULL,
                expires_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, attachment_id)
            );

            CREATE TABLE IF NOT EXISTS session_epochs (
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                epoch INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (tenant_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                roles_json TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS outbox_events (
                outbox_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                operation TEXT NOT NULL,
                target_resource TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                device_snapshot_json TEXT NOT NULL,
                created_at_iso TEXT NOT NULL,
                updated_at_iso TEXT NOT NULL,
                PRIMARY KEY (tenant_id, outbox_id)
            );

            CREATE TABLE IF NOT EXISTS runbook_chunks (
                chunk_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                doc_id TEXT NOT NULL,
                doc_title TEXT NOT NULL,
                section_header TEXT NOT NULL,
                table_header TEXT,
                language TEXT NOT NULL,
                allowed_roles_json TEXT NOT NULL,
                confidential_on_prem_only INTEGER NOT NULL DEFAULT 0,
                error_codes_json TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, chunk_id)
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS runbook_chunks_fts USING fts5(
                tenant_id UNINDEXED,
                chunk_id UNINDEXED,
                search_tokens,
                tokenize = "unicode61 tokenchars '_-'"
            );
            """
        )

    @property
    def raw_connection(self) -> sqlite3.Connection:
        """Expose raw SQLite connection strictly for tamper-detection tests."""
        return self._conn

    def close(self) -> None:
        self._conn.close()

    async def ping(self) -> bool:
        async with self._write_lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)

    # ------------------------------------------------------------------
    # Internal row mappers & transaction helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> Incident:
        return Incident(
            incident_id=row["incident_id"],
            tenant_id=row["tenant_id"],
            title=row["title"],
            summary=row["summary"],
            severity=Severity(row["severity"]),
            status=IncidentStatus(row["status"]),
            primary_host_id=row["primary_host_id"],
            affected_hosts=json.loads(row["affected_hosts_json"]),
            alert_count=int(row["alert_count"]),
            anomaly_z_score=float(row["anomaly_z_score"]),
            category=row["category"],
            created_at_iso=row["created_at_iso"],
            updated_at_iso=row["updated_at_iso"],
        )

    @staticmethod
    def _row_to_policy(row: sqlite3.Row) -> DevicePolicy:
        return DevicePolicy(
            policy_id=row["policy_id"],
            tenant_id=row["tenant_id"],
            target_resource=row["target_resource"],
            current_version=int(row["current_version"]),
            config_json=json.loads(row["config_json"]),
            updated_at_iso=row["updated_at_iso"],
        )

    @staticmethod
    def _row_to_proposal(row: sqlite3.Row) -> ActionProposal:
        return ActionProposal(
            proposal_id=row["proposal_id"],
            tenant_id=row["tenant_id"],
            incident_id=row["incident_id"],
            investigation_id=row["investigation_id"],
            action_type=ActionType(row["action_type"]),
            target_resource=row["target_resource"],
            proposed_params=json.loads(row["proposed_params_json"]),
            before_snapshot=json.loads(row["before_snapshot_json"]),
            after_snapshot=json.loads(row["after_snapshot_json"]),
            base_config_version=int(row["base_config_version"]),
            applied_config_version=row["applied_config_version"],
            supporting_citation_ids=json.loads(row["supporting_citation_ids_json"]),
            risk_note=row["risk_note"],
            status=ProposalStatus(row["status"]),
            created_by_user_id=row["created_by_user_id"],
            decided_by_user_id=row["decided_by_user_id"],
            decision_reason=row["decision_reason"],
            created_at_iso=row["created_at_iso"],
            expires_at_iso=row["expires_at_iso"],
            decided_at_iso=row["decided_at_iso"],
        )

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            seq_no=int(row["seq_no"]),
            tenant_id=row["tenant_id"],
            trace_id=row["trace_id"],
            actor_user_id=row["actor_user_id"],
            actor_roles=json.loads(row["actor_roles_json"]),
            event_type=row["event_type"],
            target_id=row["target_id"],
            retrieved_evidence_ids=json.loads(row["retrieved_evidence_ids_json"]),
            llm_mode=row["llm_mode"],
            model_id=row["model_id"],
            gate_status=row["gate_status"],
            payload_diff=json.loads(row["payload_diff_json"]),
            created_at_iso=row["created_at_iso"],
            prev_hash=row["prev_hash"],
            record_hash=row["record_hash"],
        )

    @staticmethod
    def _row_to_chunk(
        row: sqlite3.Row,
        *,
        rrf_score: float = 0.0,
        bm25_rank: int | None = None,
        vector_rank: int | None = None,
    ) -> RunbookChunk:
        return RunbookChunk(
            chunk_id=row["chunk_id"],
            tenant_id=row["tenant_id"],
            doc_id=row["doc_id"],
            doc_title=row["doc_title"],
            section_header=row["section_header"],
            table_header=row["table_header"],
            language=row["language"],
            allowed_roles=frozenset(Role(r) for r in json.loads(row["allowed_roles_json"])),
            confidential_on_prem_only=bool(row["confidential_on_prem_only"]),
            error_codes=json.loads(row["error_codes_json"]),
            content=row["content"],
            rrf_score=round(rrf_score, 6),
            bm25_rank=bm25_rank,
            vector_rank=vector_rank,
        )

    def _append_audit_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        auth: AuthContext,
        trace_id: str,
        event_type: str,
        target_id: str,
        retrieved_evidence_ids: Sequence[str] = (),
        llm_mode: str = "none",
        model_id: str = "deterministic",
        gate_status: str = "passed",
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry:
        """Unified AuditAppender (Lock Order Step 4): MUST run inside active BEGIN IMMEDIATE tx."""
        tail = cur.execute(
            """
            SELECT seq_no, record_hash
            FROM audit_ledger
            WHERE tenant_id = ?
            ORDER BY seq_no DESC
            LIMIT 1
            """,
            (auth.tenant_id,),
        ).fetchone()
        next_seq = 1 if tail is None else int(tail["seq_no"]) + 1
        prev_hash = genesis_hash(auth.tenant_id) if tail is None else str(tail["record_hash"])
        created_at_iso = format_utc_iso(utc_now())
        sorted_roles = auth.sorted_roles
        sorted_ev = sorted(str(e) for e in retrieved_evidence_ids)
        diff = dict(payload_diff or {})

        rec_hash = compute_audit_hash(
            prev_hash=prev_hash,
            seq_no=next_seq,
            tenant_id=auth.tenant_id,
            trace_id=trace_id,
            actor_user_id=auth.user_id,
            actor_roles=sorted_roles,
            event_type=event_type,
            target_id=target_id,
            retrieved_evidence_ids=sorted_ev,
            llm_mode=llm_mode,
            model_id=model_id,
            gate_status=gate_status,
            payload_diff=diff,
            created_at_iso=created_at_iso,
        )
        cur.execute(
            """
            INSERT INTO audit_ledger (
                seq_no, tenant_id, trace_id, actor_user_id, actor_roles_json,
                event_type, target_id, retrieved_evidence_ids_json,
                llm_mode, model_id, gate_status, payload_diff_json,
                created_at_iso, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                auth.tenant_id,
                trace_id,
                auth.user_id,
                canonical_json_dumps(sorted_roles),
                event_type,
                target_id,
                canonical_json_dumps(sorted_ev),
                llm_mode,
                model_id,
                gate_status,
                canonical_json_dumps(diff),
                created_at_iso,
                prev_hash,
                rec_hash,
            ),
        )
        return AuditEntry(
            seq_no=next_seq,
            tenant_id=auth.tenant_id,
            trace_id=trace_id,
            actor_user_id=auth.user_id,
            actor_roles=sorted_roles,
            event_type=event_type,
            target_id=target_id,
            retrieved_evidence_ids=sorted_ev,
            llm_mode=llm_mode,
            model_id=model_id,
            gate_status=gate_status,
            payload_diff=diff,
            created_at_iso=created_at_iso,
            prev_hash=prev_hash,
            record_hash=rec_hash,
        )

    def _claim_idempotency_in_tx(
        self,
        cur: sqlite3.Cursor,
        *,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
    ) -> ProposalDecisionResult | None:
        """Lock Order Step 0: Atomic claim or replay of completed response (RT-05)."""
        if not idempotency_key or len(idempotency_key.strip()) < 4:
            raise ValidationFailedError("Idempotency-Key header is required (min length 4).")

        now_iso = format_utc_iso(utc_now())
        cur.execute(
            """
            INSERT OR IGNORE INTO idempotency_keys
            (tenant_id, idempotency_key, request_hash, status, response_json, created_at_iso)
            VALUES (?, ?, ?, 'IN_PROGRESS', NULL, ?)
            """,
            (tenant_id, idempotency_key, request_hash, now_iso),
        )
        if cur.rowcount == 1:
            return None

        existing = cur.execute(
            """
            SELECT request_hash, status, response_json
            FROM idempotency_keys
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        if existing is None:
            return None
        if str(existing["request_hash"]) != request_hash:
            raise IdempotencyMismatchError(
                "Idempotency-Key was already used with a different target or request payload."
            )
        if existing["status"] == "COMPLETED" and existing["response_json"]:
            cached = ProposalDecisionResult.model_validate_json(existing["response_json"])
            return cached.model_copy(update={"replayed": True})
        return None

    # ------------------------------------------------------------------
    # Incidents & Device Policies
    # ------------------------------------------------------------------

    async def upsert_incident(self, incident: Incident) -> None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, tenant_id, title, summary, severity, status,
                        primary_host_id, affected_hosts_json, alert_count,
                        anomaly_z_score, category, created_at_iso, updated_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, incident_id) DO UPDATE SET
                        title = excluded.title,
                        summary = excluded.summary,
                        severity = excluded.severity,
                        status = excluded.status,
                        primary_host_id = excluded.primary_host_id,
                        affected_hosts_json = excluded.affected_hosts_json,
                        alert_count = excluded.alert_count,
                        anomaly_z_score = excluded.anomaly_z_score,
                        category = excluded.category,
                        updated_at_iso = excluded.updated_at_iso
                    """,
                    (
                        incident.incident_id,
                        incident.tenant_id,
                        incident.title,
                        incident.summary,
                        incident.severity.value,
                        incident.status.value,
                        incident.primary_host_id,
                        canonical_json_dumps(incident.affected_hosts),
                        incident.alert_count,
                        incident.anomaly_z_score,
                        incident.category,
                        incident.created_at_iso,
                        incident.updated_at_iso,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def insert_incident_if_absent(self, incident: Incident) -> bool:
        async with self._write_lock:
            cur = self._conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, tenant_id, title, summary, severity, status,
                    primary_host_id, affected_hosts_json, alert_count,
                    anomaly_z_score, category, created_at_iso, updated_at_iso
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, incident_id) DO NOTHING
                """,
                (
                    incident.incident_id,
                    incident.tenant_id,
                    incident.title,
                    incident.summary,
                    incident.severity.value,
                    incident.status.value,
                    incident.primary_host_id,
                    canonical_json_dumps(incident.affected_hosts),
                    incident.alert_count,
                    incident.anomaly_z_score,
                    incident.category,
                    incident.created_at_iso,
                    incident.updated_at_iso,
                ),
            )
            return cur.rowcount == 1

    async def list_incidents(self, auth: AuthContext) -> list[Incident]:
        async with self._write_lock:
            rows = self._conn.execute(
                """
                SELECT * FROM incidents
                WHERE tenant_id = ?
                ORDER BY anomaly_z_score DESC, updated_at_iso DESC
                """,
                (auth.tenant_id,),
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    async def get_incident(self, auth: AuthContext, incident_id: str) -> Incident | None:
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE tenant_id = ? AND incident_id = ?",
                (auth.tenant_id, incident_id),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    async def upsert_device_policy(self, policy: DevicePolicy) -> None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO device_policies
                    (policy_id, tenant_id, target_resource, current_version, config_json, updated_at_iso)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, target_resource) DO UPDATE SET
                        current_version = excluded.current_version,
                        config_json = excluded.config_json,
                        updated_at_iso = excluded.updated_at_iso
                    """,
                    (
                        policy.policy_id,
                        policy.tenant_id,
                        policy.target_resource,
                        policy.current_version,
                        canonical_json_dumps(policy.config_json),
                        policy.updated_at_iso,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def insert_device_policy_if_absent(self, policy: DevicePolicy) -> bool:
        async with self._write_lock:
            cur = self._conn.execute(
                """
                INSERT INTO device_policies
                (policy_id, tenant_id, target_resource, current_version, config_json, updated_at_iso)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, target_resource) DO NOTHING
                """,
                (
                    policy.policy_id,
                    policy.tenant_id,
                    policy.target_resource,
                    policy.current_version,
                    canonical_json_dumps(policy.config_json),
                    policy.updated_at_iso,
                ),
            )
            return cur.rowcount == 1

    async def get_device_policy(
        self, auth: AuthContext, target_resource: str
    ) -> DevicePolicy | None:
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT * FROM device_policies WHERE tenant_id = ? AND target_resource = ?",
                (auth.tenant_id, target_resource),
            ).fetchone()
        return self._row_to_policy(row) if row else None

    async def list_device_policies(self, auth: AuthContext) -> list[DevicePolicy]:
        async with self._write_lock:
            rows = self._conn.execute(
                "SELECT * FROM device_policies WHERE tenant_id = ? ORDER BY target_resource ASC",
                (auth.tenant_id,),
            ).fetchall()
        return [self._row_to_policy(r) for r in rows]

    # ------------------------------------------------------------------
    # Action Proposals & ACID Human Approval / Reject / Rollback
    # ------------------------------------------------------------------

    async def create_proposal(
        self,
        auth: AuthContext,
        *,
        action_type: ActionType,
        target_resource: str,
        proposed_params: dict[str, Any],
        supporting_citation_ids: Sequence[str],
        risk_note: str,
        incident_id: str | None = None,
        investigation_id: str | None = None,
        ttl_minutes: int = 30,
        trace_id: str = "system",
        extra_protected_cidrs: tuple[str, ...] = (),
    ) -> ActionProposal:
        if not supporting_citation_ids:
            raise ValidationFailedError("supporting_citation_ids must contain at least one citation.")
        validated_params = validate_proposed_params(
            action_type,
            proposed_params,
            extra_protected_cidrs=extra_protected_cidrs,
        )
        now = utc_now()
        now_iso = format_utc_iso(now)
        expires_iso = format_utc_iso(now + timedelta(minutes=ttl_minutes))
        proposal_id = f"PROP-{uuid.uuid4().hex[:10].upper()}"

        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                # Lock Order Step 1: verify incident if referenced
                if incident_id is not None:
                    cur.execute(
                        "SELECT incident_id FROM incidents WHERE tenant_id = ? AND incident_id = ?",
                        (auth.tenant_id, incident_id),
                    ).fetchone()

                # Lock Order Step 2: supersede existing identical pending proposals (RT-11)
                cur.execute(
                    """
                    UPDATE action_proposals
                    SET status = ?, decision_reason = ?, decided_at_iso = ?
                    WHERE tenant_id = ?
                      AND COALESCE(incident_id, '') = COALESCE(?, '')
                      AND action_type = ?
                      AND target_resource = ?
                      AND status = ?
                    """,
                    (
                        ProposalStatus.SUPERSEDED.value,
                        f"Superseded by newer proposal {proposal_id}",
                        now_iso,
                        auth.tenant_id,
                        incident_id,
                        action_type.value,
                        target_resource,
                        ProposalStatus.PENDING_APPROVAL.value,
                    ),
                )

                # Lock Order Step 3: read-only snapshot of existing device policy (AUD-05: AI NEVER mutates device_policies!)
                pol_row = cur.execute(
                    """
                    SELECT * FROM device_policies
                    WHERE tenant_id = ? AND target_resource = ?
                    """,
                    (auth.tenant_id, target_resource),
                ).fetchone()
                if pol_row is None:
                    raise ResourceNotFoundError(
                        f"Unknown target_resource '{target_resource}'; proposals may only target registered tenant policies."
                    )
                before_snapshot: dict[str, Any] = json.loads(pol_row["config_json"])
                base_version = int(pol_row["current_version"])

                after_snapshot = compute_after_snapshot(before_snapshot, action_type, validated_params)

                cur.execute(
                    """
                    INSERT INTO action_proposals (
                        proposal_id, tenant_id, incident_id, investigation_id,
                        action_type, target_resource, proposed_params_json,
                        before_snapshot_json, after_snapshot_json,
                        base_config_version, applied_config_version,
                        supporting_citation_ids_json, risk_note, status,
                        created_by_user_id, decided_by_user_id, decision_reason,
                        created_at_iso, expires_at_iso, decided_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, NULL, NULL, ?, ?, NULL)
                    """,
                    (
                        proposal_id,
                        auth.tenant_id,
                        incident_id,
                        investigation_id,
                        action_type.value,
                        target_resource,
                        canonical_json_dumps(validated_params),
                        canonical_json_dumps(before_snapshot),
                        canonical_json_dumps(after_snapshot),
                        base_version,
                        canonical_json_dumps(sorted(str(c) for c in supporting_citation_ids)),
                        risk_note,
                        ProposalStatus.PENDING_APPROVAL.value,
                        auth.user_id,
                        now_iso,
                        expires_iso,
                    ),
                )

                # Lock Order Step 4: append audit entry for proposal draft creation
                self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type="PROPOSAL_CREATED",
                    target_id=proposal_id,
                    retrieved_evidence_ids=supporting_citation_ids,
                    payload_diff={
                        "action_type": action_type.value,
                        "target_resource": target_resource,
                        "base_config_version": base_version,
                        "proposed_params": validated_params,
                    },
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

        return ActionProposal(
            proposal_id=proposal_id,
            tenant_id=auth.tenant_id,
            incident_id=incident_id,
            investigation_id=investigation_id,
            action_type=action_type,
            target_resource=target_resource,
            proposed_params=validated_params,
            before_snapshot=before_snapshot,
            after_snapshot=after_snapshot,
            base_config_version=base_version,
            applied_config_version=None,
            supporting_citation_ids=sorted(str(c) for c in supporting_citation_ids),
            risk_note=risk_note,
            status=ProposalStatus.PENDING_APPROVAL,
            created_by_user_id=auth.user_id,
            decided_by_user_id=None,
            decision_reason=None,
            created_at_iso=now_iso,
            expires_at_iso=expires_iso,
            decided_at_iso=None,
        )

    async def list_proposals(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        status: ProposalStatus | None = None,
    ) -> list[ActionProposal]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [auth.tenant_id]
        if incident_id is not None:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        where_sql = " AND ".join(clauses)
        async with self._write_lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM action_proposals
                WHERE {where_sql}
                ORDER BY created_at_iso DESC
                """,
                params,
            ).fetchall()
        return [self._row_to_proposal(r) for r in rows]

    async def get_proposal(self, auth: AuthContext, proposal_id: str) -> ActionProposal | None:
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT * FROM action_proposals WHERE tenant_id = ? AND proposal_id = ?",
                (auth.tenant_id, proposal_id),
            ).fetchone()
        return self._row_to_proposal(row) if row else None

    async def approve_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str = "Approved via SentinelOps Console",
    ) -> ProposalDecisionResult:
        if not auth.has_role(Role.SEC_ADMIN):
            raise InsufficientRoleError("Approving remediation proposals requires the 'sec_admin' role.")

        async with self._write_lock:
            cur = self._conn.cursor()
            committed = False
            cur.execute("BEGIN IMMEDIATE")
            try:
                # Step 0: Atomic idempotency claim
                replayed = self._claim_idempotency_in_tx(
                    cur,
                    tenant_id=auth.tenant_id,
                    idempotency_key=idempotency_key,
                    request_hash=request_hash,
                )
                if replayed is not None:
                    cur.execute("ROLLBACK")
                    committed = True
                    return replayed

                # Step 2 (pre-fetch incident_id to honor Step 1 -> 2 -> 3 -> 4)
                prop_row = cur.execute(
                    "SELECT * FROM action_proposals WHERE tenant_id = ? AND proposal_id = ?",
                    (auth.tenant_id, proposal_id),
                ).fetchone()
                if prop_row is None:
                    raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
                proposal = self._row_to_proposal(prop_row)

                # Step 1: Lock/touch incident if bound
                if proposal.incident_id is not None:
                    cur.execute(
                        "SELECT incident_id FROM incidents WHERE tenant_id = ? AND incident_id = ?",
                        (auth.tenant_id, proposal.incident_id),
                    ).fetchone()

                if proposal.status == ProposalStatus.EXPIRED:
                    raise ProposalExpiredError(f"Proposal '{proposal_id}' has already expired.")
                if proposal.status != ProposalStatus.PENDING_APPROVAL:
                    raise ProposalStateError(
                        f"Proposal '{proposal_id}' is in status '{proposal.status.value}' and cannot be approved."
                    )

                now = utc_now()
                now_iso = format_utc_iso(now)
                if now > parse_utc_iso(proposal.expires_at_iso):
                    cur.execute(
                        "DELETE FROM idempotency_keys WHERE tenant_id = ? AND idempotency_key = ?",
                        (auth.tenant_id, idempotency_key),
                    )
                    cur.execute(
                        """
                        UPDATE action_proposals
                        SET status = ?, decision_reason = ?, decided_at_iso = ?
                        WHERE tenant_id = ? AND proposal_id = ?
                        """,
                        (
                            ProposalStatus.EXPIRED.value,
                            "Proposal expired before approval",
                            now_iso,
                            auth.tenant_id,
                            proposal_id,
                        ),
                    )
                    self._append_audit_in_tx(
                        cur,
                        auth=auth,
                        trace_id=trace_id,
                        event_type="PROPOSAL_EXPIRED",
                        target_id=proposal_id,
                        retrieved_evidence_ids=proposal.supporting_citation_ids,
                        payload_diff={"reason": "expires_at_exceeded"},
                    )
                    cur.execute("COMMIT")
                    committed = True
                    raise ProposalExpiredError(
                        f"Proposal '{proposal_id}' expired at {proposal.expires_at_iso}."
                    )

                # Step 3: Lock/check device_policies optimistic version fencing
                pol_row = cur.execute(
                    "SELECT * FROM device_policies WHERE tenant_id = ? AND target_resource = ?",
                    (auth.tenant_id, proposal.target_resource),
                ).fetchone()
                if pol_row is None:
                    raise ResourceNotFoundError(
                        f"Device policy for '{proposal.target_resource}' not found."
                    )
                policy = self._row_to_policy(pol_row)
                if policy.current_version != proposal.base_config_version:
                    cur.execute(
                        "DELETE FROM idempotency_keys WHERE tenant_id = ? AND idempotency_key = ?",
                        (auth.tenant_id, idempotency_key),
                    )
                    cur.execute(
                        """
                        UPDATE action_proposals
                        SET status = ?, decision_reason = ?, decided_at_iso = ?
                        WHERE tenant_id = ? AND proposal_id = ?
                        """,
                        (
                            ProposalStatus.EXPIRED.value,
                            f"Version conflict: expected v{proposal.base_config_version}, found v{policy.current_version}",
                            now_iso,
                            auth.tenant_id,
                            proposal_id,
                        ),
                    )
                    # P2-07: EXPIRED transition MUST carry an audit row in the SAME tx
                    self._append_audit_in_tx(
                        cur,
                        auth=auth,
                        trace_id=trace_id,
                        event_type="PROPOSAL_VERSION_CONFLICT",
                        target_id=proposal_id,
                        retrieved_evidence_ids=proposal.supporting_citation_ids,
                        payload_diff=version_conflict_payload(proposal, policy.current_version),
                    )
                    cur.execute("COMMIT")
                    committed = True
                    raise VersionConflictError(
                        f"Target '{proposal.target_resource}' changed from v{proposal.base_config_version} "
                        f"to v{policy.current_version}; re-generate proposal before approving."
                    )

                new_version = policy.current_version + 1
                cur.execute(
                    """
                    UPDATE device_policies
                    SET current_version = ?, config_json = ?, updated_at_iso = ?
                    WHERE tenant_id = ? AND target_resource = ?
                    """,
                    (
                        new_version,
                        canonical_json_dumps(proposal.after_snapshot),
                        now_iso,
                        auth.tenant_id,
                        proposal.target_resource,
                    ),
                )
                cur.execute(
                    """
                    UPDATE action_proposals
                    SET status = ?, applied_config_version = ?, decided_by_user_id = ?,
                        decision_reason = ?, decided_at_iso = ?
                    WHERE tenant_id = ? AND proposal_id = ?
                    """,
                    (
                        ProposalStatus.APPROVED_APPLIED.value,
                        new_version,
                        auth.user_id,
                        decision_reason,
                        now_iso,
                        auth.tenant_id,
                        proposal_id,
                    ),
                )

                # Step 4: Append tamper-evident audit entry inside the SAME transaction
                audit_entry = self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type="PROPOSAL_APPROVED_APPLIED",
                    target_id=proposal_id,
                    retrieved_evidence_ids=proposal.supporting_citation_ids,
                    payload_diff={
                        "target_resource": proposal.target_resource,
                        "action_type": proposal.action_type.value,
                        "from_version": policy.current_version,
                        "to_version": new_version,
                        "before": proposal.before_snapshot,
                        "after": proposal.after_snapshot,
                        "decision_reason": decision_reason,
                    },
                )

                # Step 5: Enqueue Transactional Outbox event inside the SAME ACID transaction
                outbox_event = OutboxEvent(
                    outbox_id=f"OUT-{uuid.uuid4().hex[:10].upper()}",
                    tenant_id=auth.tenant_id,
                    proposal_id=proposal_id,
                    action_type=proposal.action_type,
                    operation=OutboxOperation.APPLY,
                    target_resource=proposal.target_resource,
                    payload_json={
                        "proposed_params": proposal.proposed_params,
                        "before_snapshot": proposal.before_snapshot,
                        "after_snapshot": proposal.after_snapshot,
                        "applied_config_version": new_version,
                        "actor_user_id": auth.user_id,
                        "trace_id": trace_id,
                    },
                    status=OutboxStatus.PENDING,
                    attempts=0,
                    last_error=None,
                    device_snapshot_json={},
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                cur.execute(
                    """
                    INSERT INTO outbox_events (
                        outbox_id, tenant_id, proposal_id, action_type, operation,
                        target_resource, payload_json, status, attempts, last_error,
                        device_snapshot_json, created_at_iso, updated_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outbox_event.outbox_id,
                        outbox_event.tenant_id,
                        outbox_event.proposal_id,
                        outbox_event.action_type.value,
                        outbox_event.operation.value,
                        outbox_event.target_resource,
                        canonical_json_dumps(outbox_event.payload_json),
                        outbox_event.status.value,
                        outbox_event.attempts,
                        outbox_event.last_error,
                        canonical_json_dumps(outbox_event.device_snapshot_json),
                        outbox_event.created_at_iso,
                        outbox_event.updated_at_iso,
                    ),
                )

                updated_proposal = proposal.model_copy(
                    update={
                        "status": ProposalStatus.APPROVED_APPLIED,
                        "applied_config_version": new_version,
                        "decided_by_user_id": auth.user_id,
                        "decision_reason": decision_reason,
                        "decided_at_iso": now_iso,
                    }
                )
                updated_policy = policy.model_copy(
                    update={
                        "current_version": new_version,
                        "config_json": proposal.after_snapshot,
                        "updated_at_iso": now_iso,
                    }
                )
                result = ProposalDecisionResult(
                    proposal=updated_proposal,
                    policy=updated_policy,
                    audit_entry=audit_entry,
                    replayed=False,
                    outbox_event=outbox_event,
                )
                cur.execute(
                    """
                    UPDATE idempotency_keys
                    SET status = 'COMPLETED', response_json = ?
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (result.model_dump_json(), auth.tenant_id, idempotency_key),
                )
                cur.execute("COMMIT")
                committed = True
                return result
            except Exception:
                # AUD-08: ALWAYS roll back uncommitted transactions (never skip rollback on domain exceptions!)
                if not committed and self._conn.in_transaction:
                    cur.execute("ROLLBACK")
                raise

    async def reject_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str,
    ) -> ProposalDecisionResult:
        if not auth.has_role(Role.SEC_ADMIN):
            raise InsufficientRoleError("Rejecting remediation proposals requires the 'sec_admin' role.")

        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                replayed = self._claim_idempotency_in_tx(
                    cur,
                    tenant_id=auth.tenant_id,
                    idempotency_key=idempotency_key,
                    request_hash=request_hash,
                )
                if replayed is not None:
                    cur.execute("ROLLBACK")
                    return replayed

                prop_row = cur.execute(
                    "SELECT * FROM action_proposals WHERE tenant_id = ? AND proposal_id = ?",
                    (auth.tenant_id, proposal_id),
                ).fetchone()
                if prop_row is None:
                    raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
                proposal = self._row_to_proposal(prop_row)
                if proposal.status != ProposalStatus.PENDING_APPROVAL:
                    raise ProposalStateError(
                        f"Proposal '{proposal_id}' is in status '{proposal.status.value}' and cannot be rejected."
                    )

                now_iso = format_utc_iso(utc_now())
                cur.execute(
                    """
                    UPDATE action_proposals
                    SET status = ?, decided_by_user_id = ?, decision_reason = ?, decided_at_iso = ?
                    WHERE tenant_id = ? AND proposal_id = ?
                    """,
                    (
                        ProposalStatus.REJECTED.value,
                        auth.user_id,
                        decision_reason,
                        now_iso,
                        auth.tenant_id,
                        proposal_id,
                    ),
                )
                audit_entry = self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type="PROPOSAL_REJECTED",
                    target_id=proposal_id,
                    retrieved_evidence_ids=proposal.supporting_citation_ids,
                    payload_diff={
                        "target_resource": proposal.target_resource,
                        "action_type": proposal.action_type.value,
                        "decision_reason": decision_reason,
                    },
                )
                updated_proposal = proposal.model_copy(
                    update={
                        "status": ProposalStatus.REJECTED,
                        "decided_by_user_id": auth.user_id,
                        "decision_reason": decision_reason,
                        "decided_at_iso": now_iso,
                    }
                )
                result = ProposalDecisionResult(
                    proposal=updated_proposal,
                    policy=None,
                    audit_entry=audit_entry,
                    replayed=False,
                )
                cur.execute(
                    """
                    UPDATE idempotency_keys
                    SET status = 'COMPLETED', response_json = ?
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (result.model_dump_json(), auth.tenant_id, idempotency_key),
                )
                cur.execute("COMMIT")
                return result
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def rollback_proposal(
        self,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str = "Rolled back via SentinelOps Console",
    ) -> ProposalDecisionResult:
        if not auth.has_role(Role.SEC_ADMIN):
            raise InsufficientRoleError("Rolling back remediation proposals requires the 'sec_admin' role.")

        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                replayed = self._claim_idempotency_in_tx(
                    cur,
                    tenant_id=auth.tenant_id,
                    idempotency_key=idempotency_key,
                    request_hash=request_hash,
                )
                if replayed is not None:
                    cur.execute("ROLLBACK")
                    return replayed

                prop_row = cur.execute(
                    "SELECT * FROM action_proposals WHERE tenant_id = ? AND proposal_id = ?",
                    (auth.tenant_id, proposal_id),
                ).fetchone()
                if prop_row is None:
                    raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
                proposal = self._row_to_proposal(prop_row)
                if proposal.status != ProposalStatus.APPROVED_APPLIED:
                    raise ProposalStateError(
                        f"Only APPROVED_APPLIED proposals can be rolled back (found '{proposal.status.value}')."
                    )

                pol_row = cur.execute(
                    "SELECT * FROM device_policies WHERE tenant_id = ? AND target_resource = ?",
                    (auth.tenant_id, proposal.target_resource),
                ).fetchone()
                if pol_row is None:
                    raise ResourceNotFoundError(
                        f"Device policy for '{proposal.target_resource}' not found."
                    )
                policy = self._row_to_policy(pol_row)

                # RT-06 Anti-Lost-Update Fencing: reject rollback if a newer policy change succeeded
                if policy.current_version != proposal.applied_config_version:
                    raise RollbackSupersededError(
                        f"Cannot rollback proposal '{proposal_id}' (applied v{proposal.applied_config_version}): "
                        f"'{proposal.target_resource}' is now at v{policy.current_version}."
                    )

                now_iso = format_utc_iso(utc_now())
                new_version = policy.current_version + 1
                cur.execute(
                    """
                    UPDATE device_policies
                    SET current_version = ?, config_json = ?, updated_at_iso = ?
                    WHERE tenant_id = ? AND target_resource = ?
                    """,
                    (
                        new_version,
                        canonical_json_dumps(proposal.before_snapshot),
                        now_iso,
                        auth.tenant_id,
                        proposal.target_resource,
                    ),
                )
                cur.execute(
                    """
                    UPDATE action_proposals
                    SET status = ?, decided_by_user_id = ?, decision_reason = ?, decided_at_iso = ?
                    WHERE tenant_id = ? AND proposal_id = ?
                    """,
                    (
                        ProposalStatus.ROLLED_BACK.value,
                        auth.user_id,
                        decision_reason,
                        now_iso,
                        auth.tenant_id,
                        proposal_id,
                    ),
                )
                audit_entry = self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type="PROPOSAL_ROLLED_BACK",
                    target_id=proposal_id,
                    retrieved_evidence_ids=proposal.supporting_citation_ids,
                    payload_diff={
                        "target_resource": proposal.target_resource,
                        "from_version": policy.current_version,
                        "to_version": new_version,
                        "restored_snapshot": proposal.before_snapshot,
                        "decision_reason": decision_reason,
                    },
                )
                outbox_event = OutboxEvent(
                    outbox_id=f"OUT-{uuid.uuid4().hex[:10].upper()}",
                    tenant_id=auth.tenant_id,
                    proposal_id=proposal_id,
                    action_type=proposal.action_type,
                    operation=OutboxOperation.ROLLBACK,
                    target_resource=proposal.target_resource,
                    payload_json={
                        "proposed_params": proposal.proposed_params,
                        "before_snapshot": proposal.before_snapshot,
                        "after_snapshot": proposal.after_snapshot,
                        "restored_config_version": new_version,
                        "actor_user_id": auth.user_id,
                        "trace_id": trace_id,
                    },
                    status=OutboxStatus.PENDING,
                    attempts=0,
                    last_error=None,
                    device_snapshot_json={},
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                cur.execute(
                    """
                    INSERT INTO outbox_events (
                        outbox_id, tenant_id, proposal_id, action_type, operation,
                        target_resource, payload_json, status, attempts, last_error,
                        device_snapshot_json, created_at_iso, updated_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outbox_event.outbox_id,
                        outbox_event.tenant_id,
                        outbox_event.proposal_id,
                        outbox_event.action_type.value,
                        outbox_event.operation.value,
                        outbox_event.target_resource,
                        canonical_json_dumps(outbox_event.payload_json),
                        outbox_event.status.value,
                        outbox_event.attempts,
                        outbox_event.last_error,
                        canonical_json_dumps(outbox_event.device_snapshot_json),
                        outbox_event.created_at_iso,
                        outbox_event.updated_at_iso,
                    ),
                )
                updated_proposal = proposal.model_copy(
                    update={
                        "status": ProposalStatus.ROLLED_BACK,
                        "decided_by_user_id": auth.user_id,
                        "decision_reason": decision_reason,
                        "decided_at_iso": now_iso,
                    }
                )
                updated_policy = policy.model_copy(
                    update={
                        "current_version": new_version,
                        "config_json": proposal.before_snapshot,
                        "updated_at_iso": now_iso,
                    }
                )
                result = ProposalDecisionResult(
                    proposal=updated_proposal,
                    policy=updated_policy,
                    audit_entry=audit_entry,
                    replayed=False,
                    outbox_event=outbox_event,
                )
                cur.execute(
                    """
                    UPDATE idempotency_keys
                    SET status = 'COMPLETED', response_json = ?
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (result.model_dump_json(), auth.tenant_id, idempotency_key),
                )
                cur.execute("COMMIT")
                return result
            except Exception:
                cur.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Audit Ledger
    # ------------------------------------------------------------------

    async def append_audit(
        self,
        auth: AuthContext,
        *,
        trace_id: str,
        event_type: str,
        target_id: str,
        retrieved_evidence_ids: Sequence[str] = (),
        llm_mode: str = "none",
        model_id: str = "deterministic",
        gate_status: str = "passed",
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                entry = self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type=event_type,
                    target_id=target_id,
                    retrieved_evidence_ids=retrieved_evidence_ids,
                    llm_mode=llm_mode,
                    model_id=model_id,
                    gate_status=gate_status,
                    payload_diff=payload_diff,
                )
                cur.execute("COMMIT")
                return entry
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def append_audit_if_ledger_empty(
        self,
        auth: AuthContext,
        *,
        trace_id: str,
        event_type: str,
        target_id: str,
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry | None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")  # the write lock is held from the check to the append, across processes
            try:
                if cur.execute("SELECT 1 FROM audit_ledger WHERE tenant_id = ? LIMIT 1", (auth.tenant_id,)).fetchone():
                    cur.execute("ROLLBACK")
                    return None
                entry = self._append_audit_in_tx(
                    cur,
                    auth=auth,
                    trace_id=trace_id,
                    event_type=event_type,
                    target_id=target_id,
                    payload_diff=payload_diff,
                )
                cur.execute("COMMIT")
                return entry
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def list_audit_entries(self, auth: AuthContext, *, limit: int = 200) -> list[AuditEntry]:
        safe_limit = max(1, min(limit, 500))
        async with self._write_lock:
            rows = self._conn.execute(
                """
                SELECT * FROM audit_ledger
                WHERE tenant_id = ?
                ORDER BY seq_no ASC
                LIMIT ?
                """,
                (auth.tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_audit(r) for r in rows]

    async def verify_audit_chain(self, auth: AuthContext) -> AuditVerificationResult:
        async with self._write_lock:
            rows = self._conn.execute(
                """
                SELECT * FROM audit_ledger
                WHERE tenant_id = ?
                ORDER BY seq_no ASC
                """,
                (auth.tenant_id,),
            ).fetchall()
        entries = [self._row_to_audit(r) for r in rows]
        return verify_audit_entries(auth.tenant_id, entries)

    # ------------------------------------------------------------------
    # Investigations, Attachments & Session Epoch
    # ------------------------------------------------------------------

    async def save_investigation(self, record: InvestigationRecord) -> None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO investigations (
                        investigation_id, tenant_id, incident_id, host_id, user_id,
                        question, mode, model_id, status, diagnosis_json,
                        tool_trace_json, evidence_ids_json, created_at_iso, updated_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, investigation_id) DO UPDATE SET
                        mode = excluded.mode,
                        model_id = excluded.model_id,
                        status = excluded.status,
                        diagnosis_json = excluded.diagnosis_json,
                        tool_trace_json = excluded.tool_trace_json,
                        evidence_ids_json = excluded.evidence_ids_json,
                        updated_at_iso = excluded.updated_at_iso
                    """,
                    (
                        record.investigation_id,
                        record.tenant_id,
                        record.incident_id,
                        record.host_id,
                        record.user_id,
                        record.question,
                        record.mode,
                        record.model_id,
                        record.status,
                        canonical_json_dumps(record.diagnosis_json),
                        canonical_json_dumps(record.tool_trace_json),
                        canonical_json_dumps(record.evidence_ids),
                        record.created_at_iso,
                        record.updated_at_iso,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def list_investigations(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [auth.tenant_id]
        # Cross-role isolation: non-SEC_ADMIN only sees own investigations
        # (sec_admin diagnoses may cite confidential SOP-SEC-* runbooks).
        if not auth.has_role(Role.SEC_ADMIN):
            clauses.append("user_id = ?")
            params.append(auth.user_id)
        if incident_id is not None:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        safe_limit = max(1, min(limit, 100))
        params.append(safe_limit)
        async with self._write_lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM investigations
                WHERE {" AND ".join(clauses)}
                ORDER BY created_at_iso DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            InvestigationRecord(
                investigation_id=r["investigation_id"],
                tenant_id=r["tenant_id"],
                incident_id=r["incident_id"],
                host_id=r["host_id"],
                user_id=r["user_id"],
                question=r["question"],
                mode=r["mode"],
                model_id=r["model_id"],
                status=r["status"],
                diagnosis_json=json.loads(r["diagnosis_json"]),
                tool_trace_json=json.loads(r["tool_trace_json"]),
                evidence_ids=json.loads(r["evidence_ids_json"]),
                created_at_iso=r["created_at_iso"],
                updated_at_iso=r["updated_at_iso"],
            )
            for r in rows
        ]

    async def save_attachment(self, record: AttachmentRecord) -> None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO attachments (
                        attachment_id, tenant_id, uploader_user_id, filename, content_type,
                        size_bytes, width, height, sha256_hex, storage_bytes_b64,
                        created_at_iso, expires_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.attachment_id,
                        record.tenant_id,
                        record.uploader_user_id,
                        record.filename,
                        record.content_type,
                        record.size_bytes,
                        record.width,
                        record.height,
                        record.sha256_hex,
                        record.storage_bytes_b64,
                        record.created_at_iso,
                        record.expires_at_iso,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def get_attachment(
        self, auth: AuthContext, attachment_id: str
    ) -> AttachmentRecord | None:
        """Strictly pin attachment lookup to tenant_id and uploader ownership (RT-04)."""
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT * FROM attachments WHERE tenant_id = ? AND attachment_id = ?",
                (auth.tenant_id, attachment_id),
            ).fetchone()
        if row is None:
            return None
        # Allow uploader or SEC_ADMIN within the SAME tenant
        if row["uploader_user_id"] != auth.user_id and not auth.has_role(Role.SEC_ADMIN):
            return None
        if utc_now() > parse_utc_iso(row["expires_at_iso"]):
            return None
        return AttachmentRecord(
            attachment_id=row["attachment_id"],
            tenant_id=row["tenant_id"],
            uploader_user_id=row["uploader_user_id"],
            filename=row["filename"],
            content_type=row["content_type"],
            size_bytes=int(row["size_bytes"]),
            width=int(row["width"]),
            height=int(row["height"]),
            sha256_hex=row["sha256_hex"],
            storage_bytes_b64=row["storage_bytes_b64"],
            created_at_iso=row["created_at_iso"],
            expires_at_iso=row["expires_at_iso"],
        )

    async def get_session_epoch(self, tenant_id: str, user_id: str) -> int:
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT epoch FROM session_epochs WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            ).fetchone()
        return int(row["epoch"]) if row else 1

    async def bump_session_epoch(self, tenant_id: str, user_id: str) -> int:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute(
                    "SELECT epoch FROM session_epochs WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, user_id),
                ).fetchone()
                new_epoch = (int(row["epoch"]) + 1) if row else 2
                cur.execute(
                    """
                    INSERT INTO session_epochs (tenant_id, user_id, epoch)
                    VALUES (?, ?, ?)
                    ON CONFLICT (tenant_id, user_id) DO UPDATE SET epoch = excluded.epoch
                    """,
                    (tenant_id, user_id, new_epoch),
                )
                cur.execute("COMMIT")
                return new_epoch
            except Exception:
                cur.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Enterprise Operator Accounts (Production Password Auth)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserAccount:
        raw_roles = json.loads(row["roles_json"])
        return UserAccount(
            user_id=str(row["user_id"]),
            tenant_id=str(row["tenant_id"]),
            username=str(row["username"]),
            password_hash=str(row["password_hash"]),
            roles=frozenset(Role(str(r)) for r in raw_roles),
            active=bool(int(row["active"])),
            created_at_iso=str(row["created_at_iso"]),
        )

    async def upsert_user(self, user: UserAccount) -> None:
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO users (
                        user_id, tenant_id, username, password_hash, roles_json, active, created_at_iso
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (username) DO UPDATE SET
                        tenant_id = excluded.tenant_id,
                        password_hash = excluded.password_hash,
                        roles_json = excluded.roles_json,
                        active = excluded.active
                    """,
                    (
                        user.user_id,
                        user.tenant_id,
                        user.username.lower(),
                        user.password_hash,
                        canonical_json_dumps(sorted(r.value for r in user.roles)),
                        1 if user.active else 0,
                        user.created_at_iso,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    async def get_user_by_username(self, username: str) -> UserAccount | None:
        async with self._write_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username.strip().lower(),),
            ).fetchone()
        return self._row_to_user(row) if row is not None else None

    async def list_users(self, tenant_id: str) -> list[UserAccount]:
        async with self._write_lock:
            rows = self._conn.execute(
                "SELECT * FROM users WHERE tenant_id = ? ORDER BY username ASC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_user(r) for r in rows]

    # ------------------------------------------------------------------
    # Transactional Outbox Events
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_outbox(row: sqlite3.Row) -> OutboxEvent:
        return OutboxEvent(
            outbox_id=str(row["outbox_id"]),
            tenant_id=str(row["tenant_id"]),
            proposal_id=str(row["proposal_id"]),
            action_type=ActionType(str(row["action_type"])),
            operation=OutboxOperation(str(row["operation"])),
            target_resource=str(row["target_resource"]),
            payload_json=json.loads(row["payload_json"]),
            status=OutboxStatus(str(row["status"])),
            attempts=int(row["attempts"]),
            last_error=str(row["last_error"]) if row["last_error"] is not None else None,
            device_snapshot_json=json.loads(row["device_snapshot_json"]),
            created_at_iso=str(row["created_at_iso"]),
            updated_at_iso=str(row["updated_at_iso"]),
        )

    async def list_outbox_events(
        self,
        auth: AuthContext,
        *,
        status: OutboxStatus | None = None,
        limit: int = 100,
    ) -> list[OutboxEvent]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [auth.tenant_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        params.append(min(max(limit, 1), 200))
        async with self._write_lock:
            rows = self._conn.execute(
                f"SELECT * FROM outbox_events WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at_iso DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_outbox(r) for r in rows]

    async def list_pending_outbox_events(self, *, limit: int = 50) -> list[OutboxEvent]:
        async with self._write_lock:
            rows = self._conn.execute(
                "SELECT * FROM outbox_events WHERE status = ? ORDER BY created_at_iso ASC LIMIT ?",
                (OutboxStatus.PENDING.value, min(max(limit, 1), 100)),
            ).fetchall()
        return [self._row_to_outbox(r) for r in rows]

    async def update_outbox_event(
        self,
        tenant_id: str,
        outbox_id: str,
        *,
        status: OutboxStatus,
        attempts: int,
        last_error: str | None = None,
        device_snapshot_json: dict[str, Any] | None = None,
    ) -> OutboxEvent | None:
        now_iso = format_utc_iso(utc_now())
        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                existing = cur.execute(
                    "SELECT * FROM outbox_events WHERE tenant_id = ? AND outbox_id = ?",
                    (tenant_id, outbox_id),
                ).fetchone()
                if existing is None:
                    cur.execute("ROLLBACK")
                    return None
                snap = (
                    canonical_json_dumps(device_snapshot_json)
                    if device_snapshot_json is not None
                    else existing["device_snapshot_json"]
                )
                cur.execute(
                    """
                    UPDATE outbox_events
                    SET status = ?, attempts = ?, last_error = ?,
                        device_snapshot_json = ?, updated_at_iso = ?
                    WHERE tenant_id = ? AND outbox_id = ?
                    """,
                    (
                        status.value,
                        int(attempts),
                        last_error,
                        snap,
                        now_iso,
                        tenant_id,
                        outbox_id,
                    ),
                )
                updated_row = cur.execute(
                    "SELECT * FROM outbox_events WHERE tenant_id = ? AND outbox_id = ?",
                    (tenant_id, outbox_id),
                ).fetchone()
                cur.execute("COMMIT")
                return self._row_to_outbox(updated_row) if updated_row is not None else None
            except Exception:
                cur.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # KnowledgeStore: ACL-Prefiltered Hybrid BM25 + Vector RRF (k=60)
    # ------------------------------------------------------------------

    async def missing_or_stale_chunks(self, chunks: Sequence[RunbookChunk]) -> list[RunbookChunk]:
        if not chunks:
            return []
        ids = sorted({c.chunk_id for c in chunks})
        async with self._write_lock:
            rows = self._conn.execute(
                f"""
                SELECT tenant_id, chunk_id, content, json_array_length(embedding_json) AS dims
                FROM runbook_chunks WHERE chunk_id IN ({", ".join("?" for _ in ids)})
                """,
                ids,
            ).fetchall()
        stored = {(r["tenant_id"], r["chunk_id"]): (r["content"], r["dims"]) for r in rows}
        dims = self._embedder.dimensions

        def wanted(c: RunbookChunk) -> bool:
            row = stored.get((c.tenant_id, c.chunk_id))
            return row is None or (row[0] == c.content and row[1] != dims)

        return [c for c in chunks if wanted(c)]

    async def upsert_chunks(self, chunks: Sequence[RunbookChunk]) -> int:
        if not chunks:
            return 0
        texts = [
            f"{c.doc_title}\n{c.section_header}\n{c.table_header or ''}\n{c.content}"
            for c in chunks
        ]
        embeddings = self._embedder.embed_batch(texts)

        async with self._write_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                for chunk, emb, full_text in zip(chunks, embeddings, texts, strict=True):
                    codes = sorted(set(chunk.error_codes) | set(extract_error_codes(full_text)))
                    roles_sorted = sorted(r.value for r in chunk.allowed_roles)
                    cur.execute(
                        """
                        INSERT INTO runbook_chunks (
                            chunk_id, tenant_id, doc_id, doc_title, section_header,
                            table_header, language, allowed_roles_json,
                            confidential_on_prem_only, error_codes_json, content, embedding_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
                            doc_id = excluded.doc_id,
                            doc_title = excluded.doc_title,
                            section_header = excluded.section_header,
                            table_header = excluded.table_header,
                            language = excluded.language,
                            allowed_roles_json = excluded.allowed_roles_json,
                            confidential_on_prem_only = excluded.confidential_on_prem_only,
                            error_codes_json = excluded.error_codes_json,
                            content = excluded.content,
                            embedding_json = excluded.embedding_json
                        """,
                        (
                            chunk.chunk_id,
                            chunk.tenant_id,
                            chunk.doc_id,
                            chunk.doc_title,
                            chunk.section_header,
                            chunk.table_header,
                            chunk.language,
                            canonical_json_dumps(roles_sorted),
                            1 if chunk.confidential_on_prem_only else 0,
                            canonical_json_dumps(codes),
                            chunk.content,
                            json.dumps(emb),
                        ),
                    )
                    cur.execute(
                        "DELETE FROM runbook_chunks_fts WHERE tenant_id = ? AND chunk_id = ?",
                        (chunk.tenant_id, chunk.chunk_id),
                    )
                    bm25_tokens = tokenize_for_bm25(f"{full_text} {' '.join(codes)}")
                    cur.execute(
                        """
                        INSERT INTO runbook_chunks_fts (tenant_id, chunk_id, search_tokens)
                        VALUES (?, ?, ?)
                        """,
                        (chunk.tenant_id, chunk.chunk_id, bm25_tokens),
                    )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return len(chunks)

    async def knowledge_stats(self) -> list[dict[str, Any]]:
        """Per-document chunk counts and stored vector dimensions (index validation, no content)."""
        async with self._write_lock:
            rows = self._conn.execute(
                """
                SELECT tenant_id, doc_id, COUNT(*) AS chunks,
                       MIN(json_array_length(embedding_json)) AS min_dims,
                       MAX(json_array_length(embedding_json)) AS max_dims
                FROM runbook_chunks GROUP BY tenant_id, doc_id ORDER BY tenant_id, doc_id
                """
            ).fetchall()
        return [dict(r) for r in rows]

    async def get_chunk_by_id(self, auth: AuthContext, chunk_id: str) -> RunbookChunk | None:
        roles = auth.sorted_roles
        role_placeholders = ", ".join("?" for _ in roles)
        async with self._write_lock:
            row = self._conn.execute(
                f"""
                SELECT * FROM runbook_chunks
                WHERE tenant_id = ?
                  AND chunk_id = ?
                  AND EXISTS (
                      SELECT 1 FROM json_each(runbook_chunks.allowed_roles_json)
                      WHERE json_each.value IN ({role_placeholders})
                  )
                """,
                (auth.tenant_id, chunk_id, *roles),
            ).fetchone()
        return self._row_to_chunk(row) if row else None

    async def search_runbooks(
        self,
        auth: AuthContext,
        *,
        query: str,
        error_code_filter: str | None = None,
        top_k: int = 5,
        mode: RetrievalMode = "hybrid_rrf",
        exclude_on_prem_only: bool = False,
    ) -> list[RunbookChunk]:
        clean_query = query.strip()
        if len(clean_query) < 2 or len(clean_query) > 300:
            raise ValidationFailedError("query length must be between 2 and 300 characters.")
        safe_top_k = max(1, min(top_k, 8))
        roles = auth.sorted_roles
        role_placeholders = ", ".join("?" for _ in roles)
        on_prem_clause = " AND c.confidential_on_prem_only = 0" if exclude_on_prem_only else ""

        # Step 1: SQL-layer ACL Pre-filtering (unauthorized chunks NEVER enter ranking!)
        acl_params: list[Any] = [auth.tenant_id, *roles]
        async with self._write_lock:
            acl_rows = self._conn.execute(
                f"""
                SELECT c.*
                FROM runbook_chunks c
                WHERE c.tenant_id = ?
                  AND EXISTS (
                      SELECT 1 FROM json_each(c.allowed_roles_json)
                      WHERE json_each.value IN ({role_placeholders})
                  )
                  {on_prem_clause}
                """,
                acl_params,
            ).fetchall()

            if not acl_rows:
                return []

            rows_by_id = {str(r["chunk_id"]): r for r in acl_rows}

            # Step 2: BM25 lexical ranking strictly within ACL-prefiltered subset
            bm25_ranks: dict[str, int] = {}
            bm25_scores: dict[str, float] = {}
            exact_code_hits: set[str] = set()
            if mode in ("hybrid_rrf", "bm25_only"):
                query_for_bm25 = (
                    f"{clean_query} {error_code_filter}" if error_code_filter else clean_query
                )
                toks = tokenize_for_bm25(query_for_bm25).split()
                # Deduplicate while preserving order, safely quoted for FTS5
                unique_toks = list(dict.fromkeys(t for t in toks if len(t) >= 2))[:32]
                if unique_toks:
                    fts_expr = " OR ".join('"' + t.replace('"', "") + '"' for t in unique_toks)
                    fts_rows = self._conn.execute(
                        f"""
                        SELECT f.chunk_id, bm25(runbook_chunks_fts) AS rank_score
                        FROM runbook_chunks_fts f
                        JOIN runbook_chunks c
                          ON c.tenant_id = f.tenant_id AND c.chunk_id = f.chunk_id
                        WHERE f.tenant_id = ?
                          AND runbook_chunks_fts MATCH ?
                          AND EXISTS (
                              SELECT 1 FROM json_each(c.allowed_roles_json)
                              WHERE json_each.value IN ({role_placeholders})
                          )
                          {on_prem_clause}
                        ORDER BY rank_score ASC
                        LIMIT 40
                        """,
                        (auth.tenant_id, fts_expr, *roles),
                    ).fetchall()
                    for idx, fr in enumerate(fts_rows, start=1):
                        cid = str(fr["chunk_id"])
                        if cid in rows_by_id:
                            bm25_ranks[cid] = idx
                            bm25_scores[cid] = float(fr["rank_score"])

                # Exact error code filter boost inside ACL-prefiltered pool:
                # shift non-exact BM25 ranks below exact code matches while preserving pure RRF math
                target_codes = set(extract_error_codes(clean_query))
                if error_code_filter:
                    target_codes.add(error_code_filter.strip().upper())
                if target_codes:
                    exact_hits: list[str] = []
                    for cid, row in rows_by_id.items():
                        row_codes = {c.upper() for c in json.loads(row["error_codes_json"])}
                        if target_codes & row_codes:
                            exact_hits.append(cid)
                    if exact_hits:
                        exact_code_hits = set(exact_hits)
                        shift = len(exact_hits)
                        shifted: dict[str, int] = {}
                        for cid, rank in bm25_ranks.items():
                            if cid not in exact_code_hits:
                                shifted[cid] = rank + shift
                        for idx, cid in enumerate(sorted(exact_hits), start=1):
                            shifted[cid] = idx
                        bm25_ranks = shifted

        # Step 3: Dense Vector cosine similarity strictly within ACL-prefiltered subset
        vector_ranks: dict[str, int] = {}
        vector_sims: dict[str, float] = {}
        if mode in ("hybrid_rrf", "vector_only"):
            q_vec = self._embedder.embed_text(clean_query)
            scored: list[tuple[float, str]] = []
            for cid, row in rows_by_id.items():
                c_vec = json.loads(row["embedding_json"])
                sim = cosine_similarity(q_vec, c_vec)
                vector_sims[cid] = sim
                scored.append((sim, cid))
            scored.sort(key=lambda pair: (-pair[0], pair[1]))
            for idx, (sim, cid) in enumerate(scored, start=1):
                if sim >= MIN_VECTOR_ONLY_SIMILARITY:
                    vector_ranks[cid] = idx

        # Filter weak single-token incidental BM25 hits when there is neither strong BM25
        # query coverage, exact error code match, nor semantic vector corroboration.
        if mode in ("hybrid_rrf", "bm25_only") and bm25_ranks:
            query_terms_set = {
                t for t in tokenize_for_bm25(clean_query).split() if len(t) >= 2
            }
            filtered_bm25: dict[str, int] = {}
            for cid, rank in bm25_ranks.items():
                if cid in exact_code_hits or cid in vector_ranks:
                    filtered_bm25[cid] = rank
                    continue
                if bm25_scores.get(cid, 0.0) <= -2.0 and query_terms_set:
                    row = rows_by_id[cid]
                    doc_text = f"{row['doc_title']} {row['section_header']} {row['table_header'] or ''} {row['content']}"
                    doc_terms = set(tokenize_for_bm25(doc_text).split())
                    overlap = query_terms_set & doc_terms
                    has_exact_num = any(tok.isdigit() and len(tok) >= 3 for tok in overlap)
                    coverage = len(overlap) / len(query_terms_set)
                    if has_exact_num or (len(overlap) >= 2 and coverage >= 0.22):
                        filtered_bm25[cid] = rank
            bm25_ranks = filtered_bm25

        # Step 4: Reciprocal Rank Fusion (k=60)
        candidate_ids = set(bm25_ranks.keys()) | set(vector_ranks.keys())
        if not candidate_ids:
            return []

        fused: list[tuple[float, str]] = []
        for cid in candidate_ids:
            score = 0.0
            b_rank = bm25_ranks.get(cid)
            v_rank = vector_ranks.get(cid)
            if mode == "vector_only":
                if v_rank is None:
                    continue
                score = vector_sims.get(cid, 0.0)
            elif mode == "bm25_only":
                if b_rank is None:
                    continue
                score = 1.0 / (RRF_K + b_rank)
            else:
                if b_rank is not None:
                    score += 1.0 / (RRF_K + b_rank)
                if v_rank is not None:
                    score += 1.0 / (RRF_K + v_rank)
            fused.append((score, cid))

        fused.sort(key=lambda item: (-item[0], item[1]))
        results: list[RunbookChunk] = []
        for score, cid in fused[:safe_top_k]:
            results.append(
                self._row_to_chunk(
                    rows_by_id[cid],
                    rrf_score=score,
                    bm25_rank=bm25_ranks.get(cid),
                    vector_rank=vector_ranks.get(cid),
                )
            )
        return results
