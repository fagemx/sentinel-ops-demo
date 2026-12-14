"""Application composition root wiring adapters, services, seeding, and graceful shutdown."""
from __future__ import annotations

import asyncio
import json
import logging
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sentinel_ops.adapters.actuation_http import HttpWebhookActuationAdapter
from sentinel_ops.adapters.embeddings import HttpEmbeddingProvider, MultilingualHashSemanticEmbedder
from sentinel_ops.adapters.reranker import HttpCrossEncoderReranker, LexicalCrossEncoderReranker
from sentinel_ops.adapters.seed_data import seed_environment
from sentinel_ops.adapters.state_postgres import PostgresStateAndKnowledgeStore
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_clickhouse import ClickHouseTelemetryStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.api.admission import SSEAdmissionController
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.proposal_admission import parse_admission_rules
from sentinel_ops.ports.actuation import ActuationGateway
from sentinel_ops.ports.knowledge import EmbeddingProvider, KnowledgeStore, RerankerProvider
from sentinel_ops.ports.state_audit import StateAndAuditStore
from sentinel_ops.ports.telemetry import TelemetryStore
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.correlator import IncidentCorrelator
from sentinel_ops.services.ingest import TelemetryIngestService
from sentinel_ops.services.model_gateway import (
    DeterministicReplayProvider,
    ModelGateway,
    OpenAICompatibleProvider,
)
from sentinel_ops.services.observability import LLMOpsMetricsRegistry
from sentinel_ops.services.orchestrator import InvestigationOrchestrator
from sentinel_ops.services.outbox_dispatcher import OutboxDispatcher

logger = logging.getLogger("sentinel_ops.container")


def build_embedding_provider(settings: Settings) -> EmbeddingProvider:
    """Resolve configured embedding backend (`local_hash_multilingual` or live `http_bge_m3`)."""
    if settings.embedding_provider == "http_bge_m3":
        return HttpEmbeddingProvider(
            base_url=settings.embedding_base_url,
            model=settings.embedding_model,
            api_key=settings.embedding_api_key,
            dimensions=settings.embedding_dimensions,
        )
    return MultilingualHashSemanticEmbedder()


def build_reranker_provider(settings: Settings) -> RerankerProvider | None:
    """Resolve optional Stage-2 RAG reranker (`none`, `local_cross_scorer`, or `http_bge_reranker`)."""
    if settings.reranker_provider == "local_cross_scorer":
        return LexicalCrossEncoderReranker()
    if settings.reranker_provider == "http_bge_reranker":
        return HttpCrossEncoderReranker(
            base_url=settings.reranker_base_url,
            model=settings.reranker_model,
            api_key=settings.reranker_api_key,
        )
    return None


def _resolve_cloud_llm_cidrs(settings: Settings) -> tuple[str, ...]:
    """Optionally resolve Cloud LLM host IPs into extra protected CIDRs when egress is enabled (RT-02)."""
    if not settings.allow_cloud_egress or not settings.cloud_llm_base_url:
        return ()
    host = urlparse(settings.cloud_llm_base_url).hostname
    if not host:
        return ()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        cidrs = set()
        for info in infos:
            ip_str = str(info[4][0])
            suffix = "/128" if ":" in ip_str else "/32"
            cidrs.add(f"{ip_str}{suffix}")
        return tuple(sorted(cidrs))
    except OSError:
        return ()


class AppContainer:
    """Holds live storage adapters, AI gateway, orchestrator, and admission control."""

    def __init__(
        self,
        settings: Settings,
        *,
        seed_on_startup: bool = True,
        papercuts_path: Path | None = None,
        eval_report_path: Path | None = None,
    ) -> None:
        settings.validate_startup_invariants()
        self.settings = settings
        self._seed_on_startup = seed_on_startup
        self.draining = False
        self.active_sse_tasks: set[asyncio.Task[Any]] = set()

        repo_root = Path(__file__).resolve().parents[3]
        default_eval_report = repo_root / "evals" / "latest_report.json"
        if not default_eval_report.exists():
            cwd_eval_report = Path.cwd() / "evals" / "latest_report.json"
            if cwd_eval_report.exists():
                default_eval_report = cwd_eval_report
        self.papercuts_path = papercuts_path
        self.eval_report_path = eval_report_path or default_eval_report

        self.telemetry_store: TelemetryStore
        self.state_store: StateAndAuditStore
        self.knowledge_store: KnowledgeStore
        self._duck_store: DuckDBTelemetryStore | None = None
        self._sqlite_store: SQLiteStateAndKnowledgeStore | None = None
        self._pg_store: PostgresStateAndKnowledgeStore | None = None
        self._ch_store: ClickHouseTelemetryStore | None = None

        embedder = build_embedding_provider(settings)
        if settings.storage_profile == "microservice":
            ch = ClickHouseTelemetryStore(
                http_url=settings.clickhouse_http_url,
                database=settings.clickhouse_db,
                ingest_user=settings.clickhouse_ingest_user,
                ingest_password=settings.clickhouse_ingest_password,
                ro_user=settings.clickhouse_ro_user,
                ro_password=settings.clickhouse_ro_password,
            )
            pg = PostgresStateAndKnowledgeStore(settings.postgres_dsn, embedder=embedder)
            self._ch_store = ch
            self._pg_store = pg
            self.telemetry_store = ch
            self.state_store = pg
            self.knowledge_store = pg
        else:
            duck = DuckDBTelemetryStore(settings.duckdb_path)
            sqlite = SQLiteStateAndKnowledgeStore(settings.sqlite_path, embedder=embedder)
            self._duck_store = duck
            self._sqlite_store = sqlite
            self.telemetry_store = duck
            self.state_store = sqlite
            self.knowledge_store = sqlite

        self.metrics = LLMOpsMetricsRegistry()
        self.reranker = build_reranker_provider(settings)
        extra_protected = tuple(settings.protected_cidr_list) + _resolve_cloud_llm_cidrs(settings)
        self.tool_executor = CapabilityToolExecutor(
            telemetry_store=self.telemetry_store,
            knowledge_store=self.knowledge_store,
            state_store=self.state_store,
            extra_protected_cidrs=extra_protected,
            reranker=self.reranker,
            metrics=self.metrics,
        )
        self.model_gateway = ModelGateway(
            initial_mode=settings.llm_mode,
            allow_cloud_egress=settings.allow_cloud_egress,
            concurrency_limit=settings.llm_concurrency_limit,
            queue_acquire_timeout_seconds=settings.llm_queue_acquire_timeout_seconds,
            inference_timeout_seconds=settings.llm_timeout_seconds,
            replay_provider=DeterministicReplayProvider(),
            local_provider=OpenAICompatibleProvider(
                mode="local",
                base_url=settings.local_llm_base_url,
                model_id=settings.local_llm_model,
                http_timeout_seconds=settings.llm_timeout_seconds,
                reasoning_effort=settings.local_llm_reasoning_effort or None,
            ),
            cloud_provider=OpenAICompatibleProvider(
                mode="cloud",
                base_url=settings.cloud_llm_base_url,
                model_id=settings.cloud_llm_model,
                api_key=settings.cloud_llm_api_key,
                http_timeout_seconds=settings.llm_timeout_seconds,
            ),
            metrics=self.metrics,
        )
        self.orchestrator = InvestigationOrchestrator(
            tool_executor=self.tool_executor,
            model_gateway=self.model_gateway,
            state_store=self.state_store,
            max_tool_steps=settings.llm_max_tool_steps,
            metrics=self.metrics,
            proposal_admission_rules=parse_admission_rules(settings.proposal_admission_rules),
        )
        self.admission = SSEAdmissionController(
            max_per_user=settings.sse_max_per_user,
            max_per_tenant=settings.sse_max_per_tenant,
            max_global=settings.sse_max_global_inflight,
        )
        self.ingest_service = TelemetryIngestService(
            telemetry_store=self.telemetry_store,
            state_store=self.state_store,
        )
        self.correlator = IncidentCorrelator(
            telemetry_store=self.telemetry_store,
            state_store=self.state_store,
        )
        self.actuation_gateway: ActuationGateway | None = (
            HttpWebhookActuationAdapter(
                base_url=settings.actuation_webhook_url,
                secret=settings.actuation_webhook_secret,
                timeout_seconds=settings.actuation_timeout_seconds,
            )
            if settings.actuation_webhook_url.strip()
            else None
        )
        self.outbox_dispatcher = OutboxDispatcher(
            state_store=self.state_store,
            actuation_gateway=self.actuation_gateway,
            max_attempts=settings.actuation_max_attempts,
        )
        self._outbox_wakeup = asyncio.Event()
        self._bg_tasks: list[asyncio.Task[Any]] = []

    def trigger_outbox_dispatch(self) -> None:
        """Wake the async outbox dispatcher immediately after an ACID approve/rollback."""
        self._outbox_wakeup.set()

    async def _correlator_loop(self) -> None:
        while not self.draining:
            try:
                for tenant_id in self.settings.configured_tenants:
                    await self.correlator.correlate_tenant(tenant_id)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Background correlator iteration failed")
            await asyncio.sleep(self.settings.correlator_interval_seconds)

    async def _outbox_loop(self) -> None:
        while not self.draining:
            try:
                await self.outbox_dispatcher.dispatch_pending_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Background outbox dispatcher iteration failed")
            try:
                await asyncio.wait_for(
                    self._outbox_wakeup.wait(),
                    timeout=self.settings.outbox_poll_interval_seconds,
                )
            except TimeoutError:
                pass
            finally:
                self._outbox_wakeup.clear()

    async def startup(self) -> None:
        if self._pg_store is not None:
            await self._pg_store.connect()
        if self._ch_store is not None:
            await self._ch_store.bootstrap_schema()
        if self._seed_on_startup:
            summary = await seed_environment(
                self.telemetry_store, self.state_store, self.knowledge_store
            )
            logger.info(
                "SentinelOps seeded (%s): logs=%d incidents=%d chunks=%d",
                self.settings.storage_profile,
                summary.logs_ingested,
                summary.incidents_seeded,
                summary.runbook_chunks_seeded,
            )
        if self.settings.correlator_enabled:
            self._bg_tasks.append(asyncio.create_task(self._correlator_loop()))
            logger.info(
                "Background IncidentCorrelator started (interval=%.1fs)",
                self.settings.correlator_interval_seconds,
            )
        if self.actuation_gateway is not None:
            self._bg_tasks.append(asyncio.create_task(self._outbox_loop()))
            logger.info(
                "Background OutboxDispatcher started (webhook configured, poll=%.1fs)",
                self.settings.outbox_poll_interval_seconds,
            )

    async def shutdown(self) -> None:
        self.draining = True
        self._outbox_wakeup.set()
        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()
        if self.active_sse_tasks:
            done, pending = await asyncio.wait(self.active_sse_tasks, timeout=3.0)
            for task in pending:
                task.cancel()
        if self._ch_store is not None:
            await self._ch_store.close()
        if self._pg_store is not None:
            await self._pg_store.close()
        if self._duck_store is not None:
            self._duck_store.close()
        if self._sqlite_store is not None:
            self._sqlite_store.close()

    def record_rejection_signal(
        self,
        *,
        tenant_id: str,
        proposal_id: str,
        action_type: str,
        reason: str,
        actor_user_id: str,
    ) -> None:
        """Append human proposal rejection feedback to signals/papercuts.jsonl when configured."""
        if self.papercuts_path is None:
            return
        try:
            self.papercuts_path.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": format_utc_iso(utc_now()),
                "source": "proposal_rejected",
                "tenant_id": tenant_id,
                "proposal_id": proposal_id,
                "action_type": action_type,
                "actor_user_id": actor_user_id,
                "reason": reason,
            }
            with self.papercuts_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            logger.warning("Unable to write papercut feedback for %s", proposal_id)
