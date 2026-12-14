# SentinelOps — Agent Instructions & Repository Router

> **Context Budget Rule**: Keep this file **< 8,000 characters** (100–220 lines). It is a router, not a diary. Put detailed schemas in `docs/CONTRACTS_*.md` and friction notes in `signals/papercuts.jsonl` (Not-Canon).

## 1. System Identity & Archetype
**SentinelOps** is an enterprise network/security observability console paired with an embedded, context-aware AI Sidecar Copilot.
- **Archetype**: `Type C` (Enterprise Telemetry & Production Operations: availability & safe rollback first) + `Type B` (Human-in-the-Loop Sidecar Workbench: hard spend/mutation isolation).
- **Core Architectural Split**:
  1. **Dynamic Telemetry (`Syslog`, `NetFlow`, `SNMP`)** lives in an **OLAP Columnar Store (`ClickHouse` / `DuckDB`)** and is queried ONLY via **bounded, read-only Tool Calling** (never vectorized into a RAG store).
  2. **Static Runbooks & Post-mortems (PDF/Markdown/Tables)** are parsed via **`Docling`** and queried via **ACL Pre-filtered Hybrid RAG (BM25 + Vector RRF)** in **`PostgreSQL + pgvector`** (with embedded SQLite/FTS5 test adapter).
  3. **Mutations (`BLOCK_EXTERNAL_IP`, `ENABLE_DYNAMIC_THRESHOLD`, `CREATE_INCIDENT_TICKET`)** are NEVER executed directly by the LLM; the AI emits a `PENDING_APPROVAL` Diff Proposal approved only by an authorized human (`sec_admin`) in a single ACID transaction with an append-only SHA-256 hash-chained audit ledger.

## 2. Canon Map (Single Source of Truth)
- Architecture, Non-Goals, 4 Blueprints & 6 Invariants: [`docs/RFC_001_SENTINEL_OPS.md`](./docs/RFC_001_SENTINEL_OPS.md)
- API, SSE, 4 Capability Tools, DB Lock Order & Audit Hash Formula: [`docs/CONTRACTS_API_AND_TOOLS.md`](./docs/CONTRACTS_API_AND_TOOLS.md)
- Atomic Implementation Batches (Batch 1 → Batch 6): [`docs/EXECUTION_BATCHES.md`](./docs/EXECUTION_BATCHES.md)
- E2E Feature Map & Frozen 25-Case Golden Evaluation Rubric: [`evals/FEATURE_MAP.md`](./evals/FEATURE_MAP.md)
- Risk-Tiered Adversarial Code Review Rules (`main`-pinned): [`REVIEW.md`](./REVIEW.md)

## 3. Non-Negotiable Hard Invariants (Enforced by `scripts/check_arch.py` & Tests)
1. **Zero-Trust Tenant & Role Injection**: `tenant_id` and `roles` come exclusively from verified server `AuthContext`. **NEVER** expose `tenant_id` in LLM Tool JSON Schemas or accept it from client query/body payloads.
2. **Read-Only AI / Web-Only Human Approval**: Tool handlers must never mutate `device_policies`. Approvals require `Role.SEC_ADMIN`, `Idempotency-Key`, valid `expires_at`, matching `base_config_version`, and write policy + `audit_ledger` in **one transaction**.
3. **Global DB Lock Order**: Always acquire row locks in strict order: `incidents -> action_proposals -> device_policies -> audit_ledger` (plus `pg_advisory_xact_lock` per `tenant_id` for ledger hash chaining). Never open a second outer DB connection inside an active transaction.
4. **Bounded Resources**: Enforce `lookback_minutes <= 4320` (72h), `limit <= 200`, `max_tool_steps <= 3`, `LLM_CONCURRENCY_LIMIT` semaphore, `12s` inference timeout, and `<= 5MB` magic-byte-verified image uploads.
5. **No Silent Lies (Runtime Gate & Graceful Degradation)**: Every `[LOG-*]`, `[FLOW-*]`, `[SOP-*]` citation in AI output must exist in the current turn's retrieved set. On citation mismatch or LLM timeout/outage, degrade honestly (`mode="degraded_deterministic"`) returning raw telemetry & SOP snippets with `0` HTTP 500s.
6. **Unidirectional Backend Layers**: `domain -> ports -> adapters -> services -> api`. Lower layers must never import upper layers. No `os.system`, `shell=True`, `eval()`, `pickle.loads()`, or raw exception strings in HTTP 500 responses.
7. **Protected Evaluation Harness**: Implementation tasks must NEVER weaken assertions or edit locked benchmark cases in `evals/` to make tests pass (Anti-Reward-Hacking).

## 4. Verification & Anti-Flaky Discipline
- Run cheap deterministic gates first; never use `sleep()`, `@pytest.mark.skip`, or blind retries to mask flaky tests.
- **3-Strike Circuit Breaker**: If a failing check cannot be resolved after 3 targeted fix attempts, stop and escalate with root-cause hypotheses.
- **Commands**:
  ```powershell
  # 1. Instant Mechanical Architecture & Security Linter (< 0.2s)
  python scripts/check_arch.py

  # 2. Fast Embedded Backend Unit + Property + E2E Suite (< 10s, zero network, STORAGE_PROFILE=embedded, LLM_MODE=replay)
  pytest backend/tests -q

  # 3. Frontend Typecheck & Component Tests
  npm --prefix frontend run check

  # 4. Golden 25-Case RCA & Hybrid RAG Regression Gate
  python -m backend.eval_runner --mode replay
  ```
