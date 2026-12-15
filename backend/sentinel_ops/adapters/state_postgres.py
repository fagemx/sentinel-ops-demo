"""PostgreSQL 16 + pgvector implementation of StateAndAuditStore & KnowledgeStore.

Used in `STORAGE_PROFILE=microservice` (Docker Compose / enterprise deployments).
Implements the exact same hexagonal contracts as `SQLiteStateAndKnowledgeStore`:
- Step 0 atomic `INSERT INTO idempotency_keys ... ON CONFLICT DO NOTHING` + `FOR UPDATE` (RT-05)
- Global lock order: idempotency_keys -> incidents -> action_proposals -> device_policies -> audit_ledger
- `pg_advisory_xact_lock(hashtext('audit:' || $1))` for gap-free hash-chain serialization (RT-07)
- `UNIQUE (tenant_id, seq_no)` + `UNIQUE (tenant_id, prev_hash)` + verbatim UTC `created_at_iso TEXT`
- Native SQL RBAC pre-filtering (`allowed_roles && $2::text[]`) + `ts_rank_cd` & `pgvector` RRF
"""
from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from sentinel_ops.adapters.embeddings import (
    MultilingualHashSemanticEmbedder,
    extract_error_codes,
    tokenize_for_bm25,
)
from sentinel_ops.adapters.state_sqlite import RRF_K, compute_after_snapshot, version_conflict_payload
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
    SentinelOpsError,
    StorageUnavailableError,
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

logger = logging.getLogger(__name__)


def _normalize_asyncpg_dsn(dsn: str) -> str:
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


def _vector_literal(vec: Sequence[float]) -> str:
    return "[" + ",".join(f"{float(v):.6f}" for v in vec) + "]"


class PostgresStateAndKnowledgeStore:
    """Production PostgreSQL 16 + pgvector state, audit ledger, and hybrid RAG store."""

    def __init__(
        self,
        dsn: str,
        *,
        embedder: EmbeddingProvider | None = None,
    ) -> None:
        self._dsn = _normalize_asyncpg_dsn(dsn)
        self._embedder: EmbeddingProvider = embedder or MultilingualHashSemanticEmbedder()
        self._pool: Any = None

    async def connect(self) -> None:
        try:
            import asyncpg
        except ImportError as exc:
            raise StorageUnavailableError(
                "asyncpg is required for STORAGE_PROFILE=microservice (`pip install -e .[postgres]`)."
            ) from exc
        self._pool = await asyncpg.create_pool(self._dsn, min_size=1, max_size=10)
        await self.bootstrap_schema()

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise StorageUnavailableError("PostgreSQL pool is not connected.")
        return self._pool

    async def ping(self) -> bool:
        try:
            pool = self._require_pool()
            val = await pool.fetchval("SELECT 1")
            return val == 1
        except Exception:
            return False

    async def bootstrap_schema(self) -> None:
        pool = self._require_pool()
        dim = self._embedder.dimensions
        async with pool.acquire() as conn:
            await conn.execute("CREATE EXTENSION IF NOT EXISTS vector;")
            await conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    response_json JSONB,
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
                    affected_hosts_json JSONB NOT NULL,
                    alert_count INTEGER NOT NULL,
                    anomaly_z_score DOUBLE PRECISION NOT NULL,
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
                    config_json JSONB NOT NULL,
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
                    proposed_params_json JSONB NOT NULL,
                    before_snapshot_json JSONB NOT NULL,
                    after_snapshot_json JSONB NOT NULL,
                    base_config_version INTEGER NOT NULL,
                    applied_config_version INTEGER,
                    supporting_citation_ids_json JSONB NOT NULL,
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
                    id BIGSERIAL PRIMARY KEY,
                    seq_no BIGINT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    actor_user_id TEXT NOT NULL,
                    actor_roles_json JSONB NOT NULL,
                    event_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    retrieved_evidence_ids_json JSONB NOT NULL,
                    llm_mode TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    gate_status TEXT NOT NULL,
                    payload_diff_json JSONB NOT NULL,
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
                    diagnosis_json JSONB NOT NULL,
                    tool_trace_json JSONB NOT NULL,
                    evidence_ids_json JSONB NOT NULL,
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
                    roles_json JSONB NOT NULL,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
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
                    payload_json JSONB NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    device_snapshot_json JSONB NOT NULL,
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
                    allowed_roles TEXT[] NOT NULL,
                    confidential_on_prem_only BOOLEAN NOT NULL DEFAULT FALSE,
                    error_codes TEXT[] NOT NULL DEFAULT '{{}}',
                    content TEXT NOT NULL,
                    search_tsv tsvector NOT NULL,
                    embedding vector({dim}) NOT NULL,
                    PRIMARY KEY (tenant_id, chunk_id)
                );

                CREATE INDEX IF NOT EXISTS idx_runbook_chunks_roles
                    ON runbook_chunks USING GIN (allowed_roles);
                CREATE INDEX IF NOT EXISTS idx_runbook_chunks_tsv
                    ON runbook_chunks USING GIN (search_tsv);
                """
            )

    @staticmethod
    def _decode_json(val: Any) -> Any:
        return json.loads(val) if isinstance(val, str) else val

    async def _append_audit_in_tx(
        self,
        conn: Any,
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
        """Lock Order Step 4: Tenant-scoped advisory xact lock + verbatim UTC hash chain."""
        await conn.execute("SELECT pg_advisory_xact_lock(hashtext('audit:' || $1))", auth.tenant_id)
        tail = await conn.fetchrow(
            """
            SELECT seq_no, record_hash
            FROM audit_ledger
            WHERE tenant_id = $1
            ORDER BY seq_no DESC
            LIMIT 1
            """,
            auth.tenant_id,
        )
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
        await conn.execute(
            """
            INSERT INTO audit_ledger (
                seq_no, tenant_id, trace_id, actor_user_id, actor_roles_json,
                event_type, target_id, retrieved_evidence_ids_json,
                llm_mode, model_id, gate_status, payload_diff_json,
                created_at_iso, prev_hash, record_hash
            ) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9,$10,$11,$12::jsonb,$13,$14,$15)
            """,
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

    async def _claim_idempotency_in_tx(
        self,
        conn: Any,
        *,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
    ) -> ProposalDecisionResult | None:
        if not idempotency_key or len(idempotency_key.strip()) < 4:
            raise ValidationFailedError("Idempotency-Key header is required (min length 4).")
        now_iso = format_utc_iso(utc_now())
        inserted = await conn.fetchrow(
            """
            INSERT INTO idempotency_keys
            (tenant_id, idempotency_key, request_hash, status, response_json, created_at_iso)
            VALUES ($1, $2, $3, 'IN_PROGRESS', NULL, $4)
            ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
            RETURNING idempotency_key
            """,
            tenant_id,
            idempotency_key,
            request_hash,
            now_iso,
        )
        if inserted is not None:
            return None

        existing = await conn.fetchrow(
            """
            SELECT request_hash, status, response_json
            FROM idempotency_keys
            WHERE tenant_id = $1 AND idempotency_key = $2
            FOR UPDATE
            """,
            tenant_id,
            idempotency_key,
        )
        if existing is None:
            return None
        if str(existing["request_hash"]) != request_hash:
            raise IdempotencyMismatchError(
                "Idempotency-Key was already used with a different target or request payload."
            )
        if existing["status"] == "COMPLETED" and existing["response_json"] is not None:
            raw = self._decode_json(existing["response_json"])
            cached = ProposalDecisionResult.model_validate(raw)
            return cached.model_copy(update={"replayed": True})
        return None

    async def upsert_incident(self, incident: Incident) -> None:
        pool = self._require_pool()
        await pool.execute(
            """
            INSERT INTO incidents (
                incident_id, tenant_id, title, summary, severity, status,
                primary_host_id, affected_hosts_json, alert_count,
                anomaly_z_score, category, created_at_iso, updated_at_iso
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13)
            ON CONFLICT (tenant_id, incident_id) DO UPDATE SET
                title = EXCLUDED.title, summary = EXCLUDED.summary,
                severity = EXCLUDED.severity, status = EXCLUDED.status,
                affected_hosts_json = EXCLUDED.affected_hosts_json,
                alert_count = EXCLUDED.alert_count,
                anomaly_z_score = EXCLUDED.anomaly_z_score,
                updated_at_iso = EXCLUDED.updated_at_iso
            """,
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
        )

    async def insert_incident_if_absent(self, incident: Incident) -> bool:
        status = await self._require_pool().execute(
            """
            INSERT INTO incidents (
                incident_id, tenant_id, title, summary, severity, status,
                primary_host_id, affected_hosts_json, alert_count,
                anomaly_z_score, category, created_at_iso, updated_at_iso
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13)
            ON CONFLICT (tenant_id, incident_id) DO NOTHING
            """,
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
        )
        return bool(status == "INSERT 0 1")

    async def list_incidents(self, auth: AuthContext) -> list[Incident]:
        pool = self._require_pool()
        rows = await pool.fetch(
            "SELECT * FROM incidents WHERE tenant_id = $1 ORDER BY anomaly_z_score DESC, updated_at_iso DESC",
            auth.tenant_id,
        )
        return [
            Incident(
                incident_id=r["incident_id"],
                tenant_id=r["tenant_id"],
                title=r["title"],
                summary=r["summary"],
                severity=Severity(r["severity"]),
                status=IncidentStatus(r["status"]),
                primary_host_id=r["primary_host_id"],
                affected_hosts=self._decode_json(r["affected_hosts_json"]),
                alert_count=int(r["alert_count"]),
                anomaly_z_score=float(r["anomaly_z_score"]),
                category=r["category"],
                created_at_iso=r["created_at_iso"],
                updated_at_iso=r["updated_at_iso"],
            )
            for r in rows
        ]

    async def get_incident(self, auth: AuthContext, incident_id: str) -> Incident | None:
        pool = self._require_pool()
        r = await pool.fetchrow(
            "SELECT * FROM incidents WHERE tenant_id = $1 AND incident_id = $2",
            auth.tenant_id,
            incident_id,
        )
        if not r:
            return None
        return Incident(
            incident_id=r["incident_id"],
            tenant_id=r["tenant_id"],
            title=r["title"],
            summary=r["summary"],
            severity=Severity(r["severity"]),
            status=IncidentStatus(r["status"]),
            primary_host_id=r["primary_host_id"],
            affected_hosts=self._decode_json(r["affected_hosts_json"]),
            alert_count=int(r["alert_count"]),
            anomaly_z_score=float(r["anomaly_z_score"]),
            category=r["category"],
            created_at_iso=r["created_at_iso"],
            updated_at_iso=r["updated_at_iso"],
        )

    async def upsert_device_policy(self, policy: DevicePolicy) -> None:
        pool = self._require_pool()
        await pool.execute(
            """
            INSERT INTO device_policies
            (policy_id, tenant_id, target_resource, current_version, config_json, updated_at_iso)
            VALUES ($1,$2,$3,$4,$5::jsonb,$6)
            ON CONFLICT (tenant_id, target_resource) DO UPDATE SET
                current_version = EXCLUDED.current_version,
                config_json = EXCLUDED.config_json,
                updated_at_iso = EXCLUDED.updated_at_iso
            """,
            policy.policy_id,
            policy.tenant_id,
            policy.target_resource,
            policy.current_version,
            canonical_json_dumps(policy.config_json),
            policy.updated_at_iso,
        )

    async def insert_device_policy_if_absent(self, policy: DevicePolicy) -> bool:
        status = await self._require_pool().execute(
            """
            INSERT INTO device_policies
            (policy_id, tenant_id, target_resource, current_version, config_json, updated_at_iso)
            VALUES ($1,$2,$3,$4,$5::jsonb,$6)
            ON CONFLICT (tenant_id, target_resource) DO NOTHING
            """,
            policy.policy_id,
            policy.tenant_id,
            policy.target_resource,
            policy.current_version,
            canonical_json_dumps(policy.config_json),
            policy.updated_at_iso,
        )
        return bool(status == "INSERT 0 1")

    async def get_device_policy(
        self, auth: AuthContext, target_resource: str
    ) -> DevicePolicy | None:
        pool = self._require_pool()
        r = await pool.fetchrow(
            "SELECT * FROM device_policies WHERE tenant_id = $1 AND target_resource = $2",
            auth.tenant_id,
            target_resource,
        )
        if not r:
            return None
        return DevicePolicy(
            policy_id=r["policy_id"],
            tenant_id=r["tenant_id"],
            target_resource=r["target_resource"],
            current_version=int(r["current_version"]),
            config_json=self._decode_json(r["config_json"]),
            updated_at_iso=r["updated_at_iso"],
        )

    async def list_device_policies(self, auth: AuthContext) -> list[DevicePolicy]:
        pool = self._require_pool()
        rows = await pool.fetch(
            "SELECT * FROM device_policies WHERE tenant_id = $1 ORDER BY target_resource ASC",
            auth.tenant_id,
        )
        return [
            DevicePolicy(
                policy_id=r["policy_id"],
                tenant_id=r["tenant_id"],
                target_resource=r["target_resource"],
                current_version=int(r["current_version"]),
                config_json=self._decode_json(r["config_json"]),
                updated_at_iso=r["updated_at_iso"],
            )
            for r in rows
        ]

    def _row_to_proposal(self, r: Any) -> ActionProposal:
        return ActionProposal(
            proposal_id=r["proposal_id"],
            tenant_id=r["tenant_id"],
            incident_id=r["incident_id"],
            investigation_id=r["investigation_id"],
            action_type=ActionType(r["action_type"]),
            target_resource=r["target_resource"],
            proposed_params=self._decode_json(r["proposed_params_json"]),
            before_snapshot=self._decode_json(r["before_snapshot_json"]),
            after_snapshot=self._decode_json(r["after_snapshot_json"]),
            base_config_version=int(r["base_config_version"]),
            applied_config_version=r["applied_config_version"],
            supporting_citation_ids=self._decode_json(r["supporting_citation_ids_json"]),
            risk_note=r["risk_note"],
            status=ProposalStatus(r["status"]),
            created_by_user_id=r["created_by_user_id"],
            decided_by_user_id=r["decided_by_user_id"],
            decision_reason=r["decision_reason"],
            created_at_iso=r["created_at_iso"],
            expires_at_iso=r["expires_at_iso"],
            decided_at_iso=r["decided_at_iso"],
        )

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
            action_type, proposed_params, extra_protected_cidrs=extra_protected_cidrs
        )
        now = utc_now()
        now_iso = format_utc_iso(now)
        expires_iso = format_utc_iso(now + timedelta(minutes=ttl_minutes))
        proposal_id = f"PROP-{uuid.uuid4().hex[:10].upper()}"
        pool = self._require_pool()

        async with pool.acquire() as conn, conn.transaction():
            if incident_id is not None:
                await conn.fetchrow(
                    "SELECT incident_id FROM incidents WHERE tenant_id = $1 AND incident_id = $2 FOR SHARE",
                    auth.tenant_id,
                    incident_id,
                )
            await conn.execute(
                """
                UPDATE action_proposals
                SET status = $1, decision_reason = $2, decided_at_iso = $3
                WHERE tenant_id = $4
                  AND COALESCE(incident_id, '') = COALESCE($5::text, '')
                  AND action_type = $6 AND target_resource = $7 AND status = $8
                """,
                ProposalStatus.SUPERSEDED.value,
                f"Superseded by newer proposal {proposal_id}",
                now_iso,
                auth.tenant_id,
                incident_id,
                action_type.value,
                target_resource,
                ProposalStatus.PENDING_APPROVAL.value,
            )
            pol_row = await conn.fetchrow(
                "SELECT * FROM device_policies WHERE tenant_id = $1 AND target_resource = $2 FOR SHARE",
                auth.tenant_id,
                target_resource,
            )
            if pol_row is None:
                raise ResourceNotFoundError(
                    f"Unknown target_resource '{target_resource}'; proposals may only target registered tenant policies."
                )
            before_snapshot: dict[str, Any] = self._decode_json(pol_row["config_json"])
            base_version = int(pol_row["current_version"])

            after_snapshot = compute_after_snapshot(before_snapshot, action_type, validated_params)
            await conn.execute(
                """
                INSERT INTO action_proposals (
                    proposal_id, tenant_id, incident_id, investigation_id,
                    action_type, target_resource, proposed_params_json,
                    before_snapshot_json, after_snapshot_json,
                    base_config_version, applied_config_version,
                    supporting_citation_ids_json, risk_note, status,
                    created_by_user_id, created_at_iso, expires_at_iso
                ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,NULL,$11::jsonb,$12,$13,$14,$15,$16)
                """,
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
            )
            await self._append_audit_in_tx(
                conn,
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
            supporting_citation_ids=sorted(str(c) for c in supporting_citation_ids),
            risk_note=risk_note,
            status=ProposalStatus.PENDING_APPROVAL,
            created_by_user_id=auth.user_id,
            created_at_iso=now_iso,
            expires_at_iso=expires_iso,
        )

    async def list_proposals(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        status: ProposalStatus | None = None,
    ) -> list[ActionProposal]:
        pool = self._require_pool()
        clauses = ["tenant_id = $1"]
        params: list[Any] = [auth.tenant_id]
        if incident_id is not None:
            params.append(incident_id)
            clauses.append(f"incident_id = ${len(params)}")
        if status is not None:
            params.append(status.value)
            clauses.append(f"status = ${len(params)}")
        rows = await pool.fetch(
            f"SELECT * FROM action_proposals WHERE {' AND '.join(clauses)} ORDER BY created_at_iso DESC",
            *params,
        )
        return [self._row_to_proposal(r) for r in rows]

    async def get_proposal(self, auth: AuthContext, proposal_id: str) -> ActionProposal | None:
        pool = self._require_pool()
        r = await pool.fetchrow(
            "SELECT * FROM action_proposals WHERE tenant_id = $1 AND proposal_id = $2",
            auth.tenant_id,
            proposal_id,
        )
        return self._row_to_proposal(r) if r else None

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
        pool = self._require_pool()
        async with pool.acquire() as conn, conn.transaction():
            outcome = await self._approve_proposal_in_tx(
                conn,
                auth,
                proposal_id=proposal_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                trace_id=trace_id,
                decision_reason=decision_reason,
            )
        # P2-07: EXPIRED transitions (expiry / version conflict) and their audit rows are
        # COMMITTED first (dual-engine parity with SQLite), THEN surfaced as 410 / 409.
        if isinstance(outcome, SentinelOpsError):
            raise outcome
        return outcome

    async def _close_unapprovable_proposal_in_tx(
        self,
        conn: Any,
        *,
        auth: AuthContext,
        proposal: ActionProposal,
        idempotency_key: str,
        trace_id: str,
        now_iso: str,
        decision_reason: str,
        event_type: str,
        payload_diff: dict[str, Any],
    ) -> None:
        """Release the idempotency claim, mark EXPIRED and append audit inside the SAME tx."""
        await conn.execute(
            "DELETE FROM idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2",
            auth.tenant_id,
            idempotency_key,
        )
        await conn.execute(
            """
            UPDATE action_proposals
            SET status = $1, decision_reason = $2, decided_at_iso = $3
            WHERE tenant_id = $4 AND proposal_id = $5
            """,
            ProposalStatus.EXPIRED.value,
            decision_reason,
            now_iso,
            auth.tenant_id,
            proposal.proposal_id,
        )
        await self._append_audit_in_tx(
            conn,
            auth=auth,
            trace_id=trace_id,
            event_type=event_type,
            target_id=proposal.proposal_id,
            retrieved_evidence_ids=proposal.supporting_citation_ids,
            payload_diff=payload_diff,
        )

    async def _approve_proposal_in_tx(
        self,
        conn: Any,
        auth: AuthContext,
        *,
        proposal_id: str,
        idempotency_key: str,
        request_hash: str,
        trace_id: str,
        decision_reason: str,
    ) -> ProposalDecisionResult | SentinelOpsError:
        """Approval body. Returns (not raises) commit-then-surface errors (P2-07)."""
        replayed = await self._claim_idempotency_in_tx(
            conn,
            tenant_id=auth.tenant_id,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
        )
        if replayed is not None:
            return replayed

        prop_row = await conn.fetchrow(
            "SELECT * FROM action_proposals WHERE tenant_id = $1 AND proposal_id = $2 FOR UPDATE",
            auth.tenant_id,
            proposal_id,
        )
        if prop_row is None:
            raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
        proposal = self._row_to_proposal(prop_row)
        if proposal.status == ProposalStatus.EXPIRED:
            raise ProposalExpiredError(f"Proposal '{proposal_id}' has already expired.")
        if proposal.status != ProposalStatus.PENDING_APPROVAL:
            raise ProposalStateError(
                f"Proposal '{proposal_id}' is in status '{proposal.status.value}'."
            )

        now = utc_now()
        now_iso = format_utc_iso(now)
        if now > parse_utc_iso(proposal.expires_at_iso):
            await self._close_unapprovable_proposal_in_tx(
                conn,
                auth=auth,
                proposal=proposal,
                idempotency_key=idempotency_key,
                trace_id=trace_id,
                now_iso=now_iso,
                decision_reason="Proposal expired before approval",
                event_type="PROPOSAL_EXPIRED",
                payload_diff={"reason": "expires_at_exceeded"},
            )
            return ProposalExpiredError(
                f"Proposal '{proposal_id}' expired at {proposal.expires_at_iso}."
            )

        pol_row = await conn.fetchrow(
            "SELECT * FROM device_policies WHERE tenant_id = $1 AND target_resource = $2 FOR UPDATE",
            auth.tenant_id,
            proposal.target_resource,
        )
        if pol_row is None:
            raise ResourceNotFoundError(f"Device policy '{proposal.target_resource}' not found.")
        policy = DevicePolicy(
            policy_id=pol_row["policy_id"],
            tenant_id=pol_row["tenant_id"],
            target_resource=pol_row["target_resource"],
            current_version=int(pol_row["current_version"]),
            config_json=self._decode_json(pol_row["config_json"]),
            updated_at_iso=pol_row["updated_at_iso"],
        )
        if policy.current_version != proposal.base_config_version:
            await self._close_unapprovable_proposal_in_tx(
                conn,
                auth=auth,
                proposal=proposal,
                idempotency_key=idempotency_key,
                trace_id=trace_id,
                now_iso=now_iso,
                decision_reason=(
                    f"Version conflict: expected v{proposal.base_config_version}, "
                    f"found v{policy.current_version}"
                ),
                event_type="PROPOSAL_VERSION_CONFLICT",
                payload_diff=version_conflict_payload(proposal, policy.current_version),
            )
            return VersionConflictError(
                f"Target '{proposal.target_resource}' changed from v{proposal.base_config_version} "
                f"to v{policy.current_version}; re-generate proposal before approving."
            )

        new_version = policy.current_version + 1
        await conn.execute(
            """
            UPDATE device_policies
            SET current_version = $1, config_json = $2::jsonb, updated_at_iso = $3
            WHERE tenant_id = $4 AND target_resource = $5
            """,
            new_version,
            canonical_json_dumps(proposal.after_snapshot),
            now_iso,
            auth.tenant_id,
            proposal.target_resource,
        )
        await conn.execute(
            """
            UPDATE action_proposals
            SET status = $1, applied_config_version = $2, decided_by_user_id = $3,
                decision_reason = $4, decided_at_iso = $5
            WHERE tenant_id = $6 AND proposal_id = $7
            """,
            ProposalStatus.APPROVED_APPLIED.value,
            new_version,
            auth.user_id,
            decision_reason,
            now_iso,
            auth.tenant_id,
            proposal_id,
        )
        audit_entry = await self._append_audit_in_tx(
            conn,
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
        await conn.execute(
            """
            INSERT INTO outbox_events (
                outbox_id, tenant_id, proposal_id, action_type, operation,
                target_resource, payload_json, status, attempts, last_error,
                device_snapshot_json, created_at_iso, updated_at_iso
            ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11::jsonb,$12,$13)
            """,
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
        )
        result = ProposalDecisionResult(
            proposal=proposal.model_copy(
                update={
                    "status": ProposalStatus.APPROVED_APPLIED,
                    "applied_config_version": new_version,
                    "decided_by_user_id": auth.user_id,
                    "decision_reason": decision_reason,
                    "decided_at_iso": now_iso,
                }
            ),
            policy=policy.model_copy(
                update={
                    "current_version": new_version,
                    "config_json": proposal.after_snapshot,
                    "updated_at_iso": now_iso,
                }
            ),
            audit_entry=audit_entry,
            replayed=False,
            outbox_event=outbox_event,
        )
        await conn.execute(
            """
            UPDATE idempotency_keys SET status = 'COMPLETED', response_json = $1::jsonb
            WHERE tenant_id = $2 AND idempotency_key = $3
            """,
            result.model_dump_json(),
            auth.tenant_id,
            idempotency_key,
        )
        return result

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
        pool = self._require_pool()
        async with pool.acquire() as conn, conn.transaction():
            replayed = await self._claim_idempotency_in_tx(
                conn,
                tenant_id=auth.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replayed is not None:
                return replayed
            prop_row = await conn.fetchrow(
                "SELECT * FROM action_proposals WHERE tenant_id = $1 AND proposal_id = $2 FOR UPDATE",
                auth.tenant_id,
                proposal_id,
            )
            if prop_row is None:
                raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
            proposal = self._row_to_proposal(prop_row)
            if proposal.status != ProposalStatus.PENDING_APPROVAL:
                raise ProposalStateError(
                    f"Proposal '{proposal_id}' is in status '{proposal.status.value}'."
                )
            now_iso = format_utc_iso(utc_now())
            await conn.execute(
                """
                UPDATE action_proposals
                SET status = $1, decided_by_user_id = $2, decision_reason = $3, decided_at_iso = $4
                WHERE tenant_id = $5 AND proposal_id = $6
                """,
                ProposalStatus.REJECTED.value,
                auth.user_id,
                decision_reason,
                now_iso,
                auth.tenant_id,
                proposal_id,
            )
            audit_entry = await self._append_audit_in_tx(
                conn,
                auth=auth,
                trace_id=trace_id,
                event_type="PROPOSAL_REJECTED",
                target_id=proposal_id,
                retrieved_evidence_ids=proposal.supporting_citation_ids,
                payload_diff={
                    "target_resource": proposal.target_resource,
                    "decision_reason": decision_reason,
                },
            )
            result = ProposalDecisionResult(
                proposal=proposal.model_copy(
                    update={
                        "status": ProposalStatus.REJECTED,
                        "decided_by_user_id": auth.user_id,
                        "decision_reason": decision_reason,
                        "decided_at_iso": now_iso,
                    }
                ),
                policy=None,
                audit_entry=audit_entry,
                replayed=False,
            )
            await conn.execute(
                """
                UPDATE idempotency_keys SET status = 'COMPLETED', response_json = $1::jsonb
                WHERE tenant_id = $2 AND idempotency_key = $3
                """,
                result.model_dump_json(),
                auth.tenant_id,
                idempotency_key,
            )
            return result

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
        pool = self._require_pool()
        async with pool.acquire() as conn, conn.transaction():
            replayed = await self._claim_idempotency_in_tx(
                conn,
                tenant_id=auth.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            if replayed is not None:
                return replayed
            prop_row = await conn.fetchrow(
                "SELECT * FROM action_proposals WHERE tenant_id = $1 AND proposal_id = $2 FOR UPDATE",
                auth.tenant_id,
                proposal_id,
            )
            if prop_row is None:
                raise ResourceNotFoundError(f"Proposal '{proposal_id}' not found.")
            proposal = self._row_to_proposal(prop_row)
            if proposal.status != ProposalStatus.APPROVED_APPLIED:
                raise ProposalStateError(
                    f"Only APPROVED_APPLIED proposals can be rolled back (found '{proposal.status.value}')."
                )
            pol_row = await conn.fetchrow(
                "SELECT * FROM device_policies WHERE tenant_id = $1 AND target_resource = $2 FOR UPDATE",
                auth.tenant_id,
                proposal.target_resource,
            )
            if pol_row is None:
                raise ResourceNotFoundError(f"Device policy '{proposal.target_resource}' not found.")
            policy = DevicePolicy(
                policy_id=pol_row["policy_id"],
                tenant_id=pol_row["tenant_id"],
                target_resource=pol_row["target_resource"],
                current_version=int(pol_row["current_version"]),
                config_json=self._decode_json(pol_row["config_json"]),
                updated_at_iso=pol_row["updated_at_iso"],
            )
            if policy.current_version != proposal.applied_config_version:
                raise RollbackSupersededError(
                    f"Cannot rollback proposal '{proposal_id}' (v{proposal.applied_config_version}): "
                    f"policy is already at v{policy.current_version}."
                )
            now_iso = format_utc_iso(utc_now())
            new_version = policy.current_version + 1
            await conn.execute(
                """
                UPDATE device_policies
                SET current_version = $1, config_json = $2::jsonb, updated_at_iso = $3
                WHERE tenant_id = $4 AND target_resource = $5
                """,
                new_version,
                canonical_json_dumps(proposal.before_snapshot),
                now_iso,
                auth.tenant_id,
                proposal.target_resource,
            )
            await conn.execute(
                """
                UPDATE action_proposals
                SET status = $1, decided_by_user_id = $2, decision_reason = $3, decided_at_iso = $4
                WHERE tenant_id = $5 AND proposal_id = $6
                """,
                ProposalStatus.ROLLED_BACK.value,
                auth.user_id,
                decision_reason,
                now_iso,
                auth.tenant_id,
                proposal_id,
            )
            audit_entry = await self._append_audit_in_tx(
                conn,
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
            await conn.execute(
                """
                INSERT INTO outbox_events (
                    outbox_id, tenant_id, proposal_id, action_type, operation,
                    target_resource, payload_json, status, attempts, last_error,
                    device_snapshot_json, created_at_iso, updated_at_iso
                ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11::jsonb,$12,$13)
                """,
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
            )
            result = ProposalDecisionResult(
                proposal=proposal.model_copy(
                    update={
                        "status": ProposalStatus.ROLLED_BACK,
                        "decided_by_user_id": auth.user_id,
                        "decision_reason": decision_reason,
                        "decided_at_iso": now_iso,
                    }
                ),
                policy=policy.model_copy(
                    update={
                        "current_version": new_version,
                        "config_json": proposal.before_snapshot,
                        "updated_at_iso": now_iso,
                    }
                ),
                audit_entry=audit_entry,
                replayed=False,
                outbox_event=outbox_event,
            )
            await conn.execute(
                """
                UPDATE idempotency_keys SET status = 'COMPLETED', response_json = $1::jsonb
                WHERE tenant_id = $2 AND idempotency_key = $3
                """,
                result.model_dump_json(),
                auth.tenant_id,
                idempotency_key,
            )
            return result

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
        pool = self._require_pool()
        async with pool.acquire() as conn, conn.transaction():
            return await self._append_audit_in_tx(
                conn,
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

    async def append_audit_if_ledger_empty(
        self,
        auth: AuthContext,
        *,
        trace_id: str,
        event_type: str,
        target_id: str,
        payload_diff: dict[str, Any] | None = None,
    ) -> AuditEntry | None:
        pool = self._require_pool()
        async with pool.acquire() as conn, conn.transaction():
            # Same tenant advisory lock as every ledger append (re-entrant in this transaction): check and append
            # cannot interleave with another process.
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext('audit:' || $1))", auth.tenant_id)
            if await conn.fetchval("SELECT 1 FROM audit_ledger WHERE tenant_id = $1 LIMIT 1", auth.tenant_id):
                return None
            return await self._append_audit_in_tx(
                conn,
                auth=auth,
                trace_id=trace_id,
                event_type=event_type,
                target_id=target_id,
                payload_diff=payload_diff,
            )

    async def list_audit_entries(self, auth: AuthContext, *, limit: int = 200) -> list[AuditEntry]:
        pool = self._require_pool()
        rows = await pool.fetch(
            "SELECT * FROM audit_ledger WHERE tenant_id = $1 ORDER BY seq_no ASC LIMIT $2",
            auth.tenant_id,
            max(1, min(limit, 500)),
        )
        return [
            AuditEntry(
                seq_no=int(r["seq_no"]),
                tenant_id=r["tenant_id"],
                trace_id=r["trace_id"],
                actor_user_id=r["actor_user_id"],
                actor_roles=self._decode_json(r["actor_roles_json"]),
                event_type=r["event_type"],
                target_id=r["target_id"],
                retrieved_evidence_ids=self._decode_json(r["retrieved_evidence_ids_json"]),
                llm_mode=r["llm_mode"],
                model_id=r["model_id"],
                gate_status=r["gate_status"],
                payload_diff=self._decode_json(r["payload_diff_json"]),
                created_at_iso=r["created_at_iso"],
                prev_hash=r["prev_hash"],
                record_hash=r["record_hash"],
            )
            for r in rows
        ]

    async def verify_audit_chain(self, auth: AuthContext) -> AuditVerificationResult:
        """Stream all tenant audit rows via keyset pagination (AUD-09: zero 500-row truncation)."""
        pool = self._require_pool()
        all_entries: list[AuditEntry] = []
        last_seq = 0
        batch_size = 1000
        while True:
            rows = await pool.fetch(
                """
                SELECT * FROM audit_ledger
                WHERE tenant_id = $1 AND seq_no > $2
                ORDER BY seq_no ASC
                LIMIT $3
                """,
                auth.tenant_id,
                last_seq,
                batch_size,
            )
            if not rows:
                break
            for r in rows:
                all_entries.append(
                    AuditEntry(
                        seq_no=int(r["seq_no"]),
                        tenant_id=r["tenant_id"],
                        trace_id=r["trace_id"],
                        actor_user_id=r["actor_user_id"],
                        actor_roles=self._decode_json(r["actor_roles_json"]),
                        event_type=r["event_type"],
                        target_id=r["target_id"],
                        retrieved_evidence_ids=self._decode_json(r["retrieved_evidence_ids_json"]),
                        llm_mode=r["llm_mode"],
                        model_id=r["model_id"],
                        gate_status=r["gate_status"],
                        payload_diff=self._decode_json(r["payload_diff_json"]),
                        created_at_iso=r["created_at_iso"],
                        prev_hash=r["prev_hash"],
                        record_hash=r["record_hash"],
                    )
                )
            last_seq = int(rows[-1]["seq_no"])
            if len(rows) < batch_size:
                break
        return verify_audit_entries(auth.tenant_id, all_entries)

    async def save_investigation(self, record: InvestigationRecord) -> None:
        pool = self._require_pool()
        await pool.execute(
            """
            INSERT INTO investigations (
                investigation_id, tenant_id, incident_id, host_id, user_id,
                question, mode, model_id, status, diagnosis_json,
                tool_trace_json, evidence_ids_json, created_at_iso, updated_at_iso
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13,$14)
            ON CONFLICT (tenant_id, investigation_id) DO UPDATE SET
                mode = EXCLUDED.mode, model_id = EXCLUDED.model_id,
                status = EXCLUDED.status, diagnosis_json = EXCLUDED.diagnosis_json,
                tool_trace_json = EXCLUDED.tool_trace_json,
                evidence_ids_json = EXCLUDED.evidence_ids_json,
                updated_at_iso = EXCLUDED.updated_at_iso
            """,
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
        )

    async def list_investigations(
        self,
        auth: AuthContext,
        *,
        incident_id: str | None = None,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        pool = self._require_pool()
        # Cross-role isolation: non-SEC_ADMIN only sees own investigations
        # (sec_admin diagnoses may cite confidential SOP-SEC-* runbooks).
        # $3 IS NULL / $4 IS NULL keep a single fully-parameterized statement.
        owner_filter = None if auth.has_role(Role.SEC_ADMIN) else auth.user_id
        rows = await pool.fetch(
            """
            SELECT * FROM investigations
            WHERE tenant_id = $1
              AND ($2::text IS NULL OR incident_id = $2::text)
              AND ($3::text IS NULL OR user_id = $3::text)
            ORDER BY created_at_iso DESC LIMIT $4
            """,
            auth.tenant_id,
            incident_id,
            owner_filter,
            max(1, min(limit, 100)),
        )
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
                diagnosis_json=self._decode_json(r["diagnosis_json"]),
                tool_trace_json=self._decode_json(r["tool_trace_json"]),
                evidence_ids=self._decode_json(r["evidence_ids_json"]),
                created_at_iso=r["created_at_iso"],
                updated_at_iso=r["updated_at_iso"],
            )
            for r in rows
        ]

    async def save_attachment(self, record: AttachmentRecord) -> None:
        pool = self._require_pool()
        await pool.execute(
            """
            INSERT INTO attachments (
                attachment_id, tenant_id, uploader_user_id, filename, content_type,
                size_bytes, width, height, sha256_hex, storage_bytes_b64,
                created_at_iso, expires_at_iso
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
            """,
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
        )

    async def get_attachment(
        self, auth: AuthContext, attachment_id: str
    ) -> AttachmentRecord | None:
        pool = self._require_pool()
        r = await pool.fetchrow(
            "SELECT * FROM attachments WHERE tenant_id = $1 AND attachment_id = $2",
            auth.tenant_id,
            attachment_id,
        )
        if not r:
            return None
        if r["uploader_user_id"] != auth.user_id and not auth.has_role(Role.SEC_ADMIN):
            return None
        if utc_now() > parse_utc_iso(r["expires_at_iso"]):
            return None
        return AttachmentRecord(
            attachment_id=r["attachment_id"],
            tenant_id=r["tenant_id"],
            uploader_user_id=r["uploader_user_id"],
            filename=r["filename"],
            content_type=r["content_type"],
            size_bytes=int(r["size_bytes"]),
            width=int(r["width"]),
            height=int(r["height"]),
            sha256_hex=r["sha256_hex"],
            storage_bytes_b64=r["storage_bytes_b64"],
            created_at_iso=r["created_at_iso"],
            expires_at_iso=r["expires_at_iso"],
        )

    async def get_session_epoch(self, tenant_id: str, user_id: str) -> int:
        pool = self._require_pool()
        val = await pool.fetchval(
            "SELECT epoch FROM session_epochs WHERE tenant_id = $1 AND user_id = $2",
            tenant_id,
            user_id,
        )
        return int(val) if val is not None else 1

    async def bump_session_epoch(self, tenant_id: str, user_id: str) -> int:
        pool = self._require_pool()
        val = await pool.fetchval(
            """
            INSERT INTO session_epochs (tenant_id, user_id, epoch)
            VALUES ($1, $2, 2)
            ON CONFLICT (tenant_id, user_id)
            DO UPDATE SET epoch = session_epochs.epoch + 1
            RETURNING epoch
            """,
            tenant_id,
            user_id,
        )
        return int(val)

    def _row_to_user(self, r: Any) -> UserAccount:
        raw_roles = self._decode_json(r["roles_json"])
        return UserAccount(
            user_id=str(r["user_id"]),
            tenant_id=str(r["tenant_id"]),
            username=str(r["username"]),
            password_hash=str(r["password_hash"]),
            roles=frozenset(Role(str(role)) for role in raw_roles),
            active=bool(r["active"]),
            created_at_iso=str(r["created_at_iso"]),
        )

    async def upsert_user(self, user: UserAccount) -> None:
        pool = self._require_pool()
        await pool.execute(
            """
            INSERT INTO users (
                user_id, tenant_id, username, password_hash, roles_json, active, created_at_iso
            ) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)
            ON CONFLICT (username) DO UPDATE SET
                tenant_id = EXCLUDED.tenant_id,
                password_hash = EXCLUDED.password_hash,
                roles_json = EXCLUDED.roles_json,
                active = EXCLUDED.active
            """,
            user.user_id,
            user.tenant_id,
            user.username.lower(),
            user.password_hash,
            canonical_json_dumps(sorted(r.value for r in user.roles)),
            bool(user.active),
            user.created_at_iso,
        )

    async def get_user_by_username(self, username: str) -> UserAccount | None:
        pool = self._require_pool()
        row = await pool.fetchrow(
            "SELECT * FROM users WHERE username = $1",
            username.strip().lower(),
        )
        return self._row_to_user(row) if row is not None else None

    async def list_users(self, tenant_id: str) -> list[UserAccount]:
        pool = self._require_pool()
        rows = await pool.fetch(
            "SELECT * FROM users WHERE tenant_id = $1 ORDER BY username ASC",
            tenant_id,
        )
        return [self._row_to_user(r) for r in rows]

    def _row_to_outbox(self, r: Any) -> OutboxEvent:
        return OutboxEvent(
            outbox_id=str(r["outbox_id"]),
            tenant_id=str(r["tenant_id"]),
            proposal_id=str(r["proposal_id"]),
            action_type=ActionType(str(r["action_type"])),
            operation=OutboxOperation(str(r["operation"])),
            target_resource=str(r["target_resource"]),
            payload_json=self._decode_json(r["payload_json"]),
            status=OutboxStatus(str(r["status"])),
            attempts=int(r["attempts"]),
            last_error=str(r["last_error"]) if r["last_error"] is not None else None,
            device_snapshot_json=self._decode_json(r["device_snapshot_json"]),
            created_at_iso=str(r["created_at_iso"]),
            updated_at_iso=str(r["updated_at_iso"]),
        )

    async def list_outbox_events(
        self,
        auth: AuthContext,
        *,
        status: OutboxStatus | None = None,
        limit: int = 100,
    ) -> list[OutboxEvent]:
        pool = self._require_pool()
        cap = min(max(limit, 1), 200)
        if status is not None:
            rows = await pool.fetch(
                """
                SELECT * FROM outbox_events
                WHERE tenant_id = $1 AND status = $2
                ORDER BY created_at_iso DESC LIMIT $3
                """,
                auth.tenant_id,
                status.value,
                cap,
            )
        else:
            rows = await pool.fetch(
                """
                SELECT * FROM outbox_events
                WHERE tenant_id = $1
                ORDER BY created_at_iso DESC LIMIT $2
                """,
                auth.tenant_id,
                cap,
            )
        return [self._row_to_outbox(r) for r in rows]

    async def list_pending_outbox_events(self, *, limit: int = 50) -> list[OutboxEvent]:
        pool = self._require_pool()
        rows = await pool.fetch(
            """
            SELECT * FROM outbox_events
            WHERE status = $1
            ORDER BY created_at_iso ASC LIMIT $2
            """,
            OutboxStatus.PENDING.value,
            min(max(limit, 1), 100),
        )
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
        pool = self._require_pool()
        now_iso = format_utc_iso(utc_now())
        if device_snapshot_json is not None:
            row = await pool.fetchrow(
                """
                UPDATE outbox_events
                SET status = $1, attempts = $2, last_error = $3,
                    device_snapshot_json = $4::jsonb, updated_at_iso = $5
                WHERE tenant_id = $6 AND outbox_id = $7
                RETURNING *
                """,
                status.value,
                int(attempts),
                last_error,
                canonical_json_dumps(device_snapshot_json),
                now_iso,
                tenant_id,
                outbox_id,
            )
        else:
            row = await pool.fetchrow(
                """
                UPDATE outbox_events
                SET status = $1, attempts = $2, last_error = $3, updated_at_iso = $4
                WHERE tenant_id = $5 AND outbox_id = $6
                RETURNING *
                """,
                status.value,
                int(attempts),
                last_error,
                now_iso,
                tenant_id,
                outbox_id,
            )
        return self._row_to_outbox(row) if row is not None else None

    async def missing_or_stale_chunks(self, chunks: Sequence[RunbookChunk]) -> list[RunbookChunk]:
        if not chunks:
            return []
        rows = await self._require_pool().fetch(
            """
            SELECT tenant_id, chunk_id, vector_dims(embedding) AS dims
            FROM runbook_chunks WHERE chunk_id = ANY($1::text[])
            """,
            sorted({c.chunk_id for c in chunks}),
        )
        stored = {(r["tenant_id"], r["chunk_id"]) for r in rows}
        dims = self._embedder.dimensions
        other = sorted({int(r["dims"]) for r in rows} - {dims})
        if other:
            # The column type is vector(<dims at creation>): no vector of another size can be written to it.
            logger.warning(
                "runbook_chunks stores %s-d vectors but the embedder makes %d-d ones; PostgreSQL cannot hold the "
                "new size in this column, so no chunk is inserted or re-embedded. Rebuild the runbook index or "
                "use a new database.",
                other,
                dims,
            )
            return []
        return [c for c in chunks if (c.tenant_id, c.chunk_id) not in stored]

    async def upsert_chunks(self, chunks: Sequence[RunbookChunk]) -> int:
        if not chunks:
            return 0
        pool = self._require_pool()
        texts = [
            f"{c.doc_title}\n{c.section_header}\n{c.table_header or ''}\n{c.content}"
            for c in chunks
        ]
        embeddings = self._embedder.embed_batch(texts)
        async with pool.acquire() as conn, conn.transaction():
            for chunk, emb, full_text in zip(chunks, embeddings, texts, strict=True):
                codes = sorted(set(chunk.error_codes) | set(extract_error_codes(full_text)))
                bm25_text = tokenize_for_bm25(f"{full_text} {' '.join(codes)}")
                await conn.execute(
                    """
                    INSERT INTO runbook_chunks (
                        chunk_id, tenant_id, doc_id, doc_title, section_header,
                        table_header, language, allowed_roles, confidential_on_prem_only,
                        error_codes, content, search_tsv, embedding
                    ) VALUES (
                        $1,$2,$3,$4,$5,$6,$7,$8::text[],$9,$10::text[],$11,
                        to_tsvector('simple', $12), $13::vector
                    )
                    ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
                        doc_title = EXCLUDED.doc_title,
                        section_header = EXCLUDED.section_header,
                        table_header = EXCLUDED.table_header,
                        allowed_roles = EXCLUDED.allowed_roles,
                        confidential_on_prem_only = EXCLUDED.confidential_on_prem_only,
                        error_codes = EXCLUDED.error_codes,
                        content = EXCLUDED.content,
                        search_tsv = EXCLUDED.search_tsv,
                        embedding = EXCLUDED.embedding
                    """,
                    chunk.chunk_id,
                    chunk.tenant_id,
                    chunk.doc_id,
                    chunk.doc_title,
                    chunk.section_header,
                    chunk.table_header,
                    chunk.language,
                    sorted(r.value for r in chunk.allowed_roles),
                    chunk.confidential_on_prem_only,
                    codes,
                    chunk.content,
                    bm25_text,
                    _vector_literal(emb),
                )
        return len(chunks)

    async def knowledge_stats(self) -> list[dict[str, Any]]:
        """Per-document chunk counts and stored pgvector dimensions (index validation, no content)."""
        rows = await self._require_pool().fetch(
            """
            SELECT tenant_id, doc_id, COUNT(*)::int AS chunks,
                   MIN(vector_dims(embedding)) AS min_dims, MAX(vector_dims(embedding)) AS max_dims
            FROM runbook_chunks GROUP BY tenant_id, doc_id ORDER BY tenant_id, doc_id
            """
        )
        return [dict(r) for r in rows]

    async def get_chunk_by_id(self, auth: AuthContext, chunk_id: str) -> RunbookChunk | None:
        pool = self._require_pool()
        r = await pool.fetchrow(
            """
            SELECT * FROM runbook_chunks
            WHERE tenant_id = $1 AND chunk_id = $2 AND allowed_roles && $3::text[]
            """,
            auth.tenant_id,
            chunk_id,
            auth.sorted_roles,
        )
        if not r:
            return None
        return RunbookChunk(
            chunk_id=r["chunk_id"],
            tenant_id=r["tenant_id"],
            doc_id=r["doc_id"],
            doc_title=r["doc_title"],
            section_header=r["section_header"],
            table_header=r["table_header"],
            language=r["language"],
            allowed_roles=frozenset(Role(x) for x in r["allowed_roles"]),
            confidential_on_prem_only=bool(r["confidential_on_prem_only"]),
            error_codes=list(r["error_codes"]),
            content=r["content"],
        )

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
        pool = self._require_pool()
        roles = auth.sorted_roles
        on_prem_filter = " AND NOT confidential_on_prem_only" if exclude_on_prem_only else ""
        q_vec_values = self._embedder.embed_text(clean_query)
        has_nonzero_vec = any(abs(v) > 1e-9 for v in q_vec_values)
        q_vec = _vector_literal(q_vec_values)
        q_tokens = tokenize_for_bm25(
            f"{clean_query} {error_code_filter}" if error_code_filter else clean_query
        )
        # Use websearch_to_tsquery with OR so dotted IPs and hyphenated codes never raise tsquery syntax errors.
        tsquery_expr = " OR ".join(
            list(
                dict.fromkeys(
                    t.replace('"', "").replace("'", "") for t in q_tokens.split() if len(t) >= 2
                )
            )[:24]
        )
        target_codes = sorted(
            set(extract_error_codes(clean_query))
            | ({error_code_filter.strip().upper()} if error_code_filter else set())
        )

        # SQL-layer ACL pre-filtering in CTEs before BM25, exact error_codes, and pgvector RRF (AUD-10)
        rows = await pool.fetch(
            f"""
            WITH permitted AS (
                SELECT * FROM runbook_chunks
                WHERE tenant_id = $1
                  AND allowed_roles && $2::text[]
                  {on_prem_filter}
            ),
            exact_ranked AS (
                SELECT chunk_id,
                       ROW_NUMBER() OVER (ORDER BY chunk_id ASC) AS exact_rank
                FROM permitted
                WHERE cardinality($8::text[]) > 0 AND error_codes && $8::text[]
            ),
            bm25_ranked AS (
                SELECT chunk_id,
                       ROW_NUMBER() OVER (ORDER BY ts_rank_cd(search_tsv, websearch_to_tsquery('simple', $3)) DESC) AS bm25_rank
                FROM permitted
                WHERE $3 <> '' AND search_tsv @@ websearch_to_tsquery('simple', $3)
                ORDER BY ts_rank_cd(search_tsv, websearch_to_tsquery('simple', $3)) DESC
                LIMIT 30
            ),
            vec_ranked AS (
                SELECT chunk_id,
                       (1.0 - (embedding <=> $4::vector)) AS cosine_sim,
                       ROW_NUMBER() OVER (ORDER BY embedding <=> $4::vector ASC) AS vec_rank
                FROM permitted
                WHERE $7::boolean
                  AND (embedding <=> $4::vector) IS NOT NULL
                  AND (embedding <=> $4::vector) <> 'NaN'::double precision
                  AND (1.0 - (embedding <=> $4::vector)) >= 0.24
                ORDER BY embedding <=> $4::vector ASC
                LIMIT 30
            )
            SELECT p.*,
                   COALESCE(e.exact_rank, b.bm25_rank) AS bm25_rank,
                   v.vec_rank,
                   COALESCE(v.cosine_sim, 0.0::double precision) AS cosine_sim,
                   (CASE WHEN e.exact_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + e.exact_rank)
                         WHEN b.bm25_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + b.bm25_rank)
                         ELSE 0.0::double precision END) +
                   (CASE WHEN v.vec_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + v.vec_rank) ELSE 0.0::double precision END) AS rrf_score
            FROM permitted p
            LEFT JOIN exact_ranked e ON e.chunk_id = p.chunk_id
            LEFT JOIN bm25_ranked b ON b.chunk_id = p.chunk_id
            LEFT JOIN vec_ranked v ON v.chunk_id = p.chunk_id
            WHERE (
                ($5 = 'vector_only' AND v.vec_rank IS NOT NULL)
                OR ($5 = 'bm25_only' AND (e.exact_rank IS NOT NULL OR b.bm25_rank IS NOT NULL))
                OR ($5 = 'hybrid_rrf' AND (e.exact_rank IS NOT NULL OR b.bm25_rank IS NOT NULL OR v.vec_rank IS NOT NULL))
            )
            ORDER BY
                CASE
                    WHEN $5 = 'vector_only' THEN COALESCE(v.cosine_sim, 0.0::double precision)
                    WHEN $5 = 'bm25_only' THEN (
                        CASE WHEN e.exact_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + e.exact_rank)
                             WHEN b.bm25_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + b.bm25_rank)
                             ELSE 0.0::double precision END
                    )
                    ELSE (
                        (CASE WHEN e.exact_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + e.exact_rank)
                              WHEN b.bm25_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + b.bm25_rank)
                              ELSE 0.0::double precision END) +
                        (CASE WHEN v.vec_rank IS NOT NULL THEN 1.0::double precision / ({RRF_K} + v.vec_rank) ELSE 0.0::double precision END)
                    )
                END DESC
            LIMIT $6
            """,
            auth.tenant_id,
            roles,
            tsquery_expr,
            q_vec,
            mode,
            safe_top_k,
            has_nonzero_vec,
            target_codes,
        )
        return [
            RunbookChunk(
                chunk_id=r["chunk_id"],
                tenant_id=r["tenant_id"],
                doc_id=r["doc_id"],
                doc_title=r["doc_title"],
                section_header=r["section_header"],
                table_header=r["table_header"],
                language=r["language"],
                allowed_roles=frozenset(Role(x) for x in r["allowed_roles"]),
                confidential_on_prem_only=bool(r["confidential_on_prem_only"]),
                error_codes=list(r["error_codes"]),
                content=r["content"],
                rrf_score=round(float(r["rrf_score"]), 6),
                bm25_rank=int(r["bm25_rank"]) if r["bm25_rank"] is not None else None,
                vector_rank=int(r["vec_rank"]) if r["vec_rank"] is not None else None,
            )
            for r in rows
        ]
