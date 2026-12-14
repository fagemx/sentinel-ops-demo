# Risk-Tiered Adversarial Review Specification (`REVIEW.md`)

> **Anti-Tampering Rule**: Reviewers MUST read `REVIEW.md` from the `main` branch (`git show main:REVIEW.md`), never from the unmerged PR branch. A review verdict is valid only for the exact commit SHA inspected.

---

## 1. Risk Classification Matrix

Classify every PR / batch diff before choosing review depth:

| Tier | Trigger Conditions | Required Gate |
| :--- | :--- | :--- |
| **`trivial`** | Docs typos, CSS spacing/colors, comments, pure copy edits | `python scripts/check_arch.py` + fast lint/typecheck |
| **`lite`** | Read-only UI widgets, chart formatting, isolated pure-function helpers, adding non-security unit tests | `check_arch.py` + `pytest` / `npm run check` + single-pass contract & error-handling check |
| **`full`** | Any change touching `auth`, `rbac`, `proposals` state machine, `audit_ledger`, SQL/ClickHouse queries, `ModelGateway`, Tool Schemas, upload handlers, `docker-compose.yml`, or `evals/` | Full **P0 → P4 Read-Only Adversarial Audit** + **Independent Disprove / False-Positive Check** on P0/P1 findings + concurrency/negative tests |

---

## 2. Diff-Triggered Reliability & Security Checklist

Reviewers inspect `git diff` and evaluate **only the rules triggered by touched paths/patterns**:

### [P0] Trust Boundary, Multi-Tenant Isolation & Command Safety
- **Trigger**: Diff touches `adapters/`, `api/`, `tools`, SQL queries, or file uploads.
  - [ ] **P0-1 Tenant Pinning**: Every `SELECT / UPDATE` on telemetry, incidents, investigations, proposals, attachments, runbooks, and audit records binds `tenant_id` from server `AuthContext` via parameterized query placeholders (zero f-string SQL interpolation; zero regex/unescaped `LIKE` on log keywords).
  - [ ] **P0-2 Tool Schema Purity & Outbound Privacy**: None of the LLM tool schemas accept `tenant_id`, `user_id`, or `roles`. `OutboundScrubber` redacts secrets *before* `ModelGateway` calls, and `ALLOW_CLOUD_EGRESS=false` blocks cloud mode by default.
  - [ ] **P0-3 Anti-Self-DoS Protected Network Targets**: `BLOCK_EXTERNAL_IP` accepts single `/32` or `/128` host IPs only, unwraps IPv4-mapped/NAT64/6to4 IPv6, checks `is_global is True`, AND blocks all `PROTECTED_NEVER_BLOCK_CIDRS` (root public DNS `1.1.1.1/8.8.8.8/9.9.9.9`, tenant WAN/IdP/NTP, and resolved `CLOUD_LLM_BASE_URL` IPs).
  - [ ] **P0-4 Upload Ownership & Pixel-Bomb Hardening**: Attachment uploads bind `(attachment_id, tenant_id, uploader_user_id, expires_at)`, stream-enforce `<= 5MB`, verify magic bytes + pre-decode dimensions (`<= 4096x4096`, `<= 12M` pixels), and strip EXIF/text metadata.
  - [ ] **P0-5 Fail-Closed Prod Secrets, True CH Readonly & Universal CSRF**: `APP_ENV=production` refuses default JWT/CSRF/DB passwords and disables persona-switching; ClickHouse AI queries use engine-enforced `readonly=1` `sentinel_ro`; all Cookie-authenticated `POST` endpoints validate `Origin` + session-bound HMAC `X-CSRF-Token`, `/api/v1/*` sets `Cache-Control: no-store`, and SSE re-verifies `session_epoch` before emitting conclusions.

### [P1] State Conservation, Concurrency, Lock Ordering & Audit Chain
- **Trigger**: Diff touches `proposals`, `audit_ledger`, transactions, or async tasks.
  - [ ] **P1-1 Single ACID Approval & Rollback Fencing**: Policy mutation, proposal transition, and `audit_ledger` append execute inside **one** DB transaction. `/rollback` enforces `device_policies.current_version == proposal.applied_config_version` (`409` if newer changes exist, preventing Lost Updates).
  - [ ] **P1-2 Strict Lock Order & Dual-Engine Ledger Serialization**: Multi-table locks follow `idempotency_keys (Step 0) -> incidents -> action_proposals -> device_policies -> audit_ledger`; ledger writes serialize via `pg_advisory_xact_lock` (Postgres) or `asyncio.Lock` + `BEGIN IMMEDIATE` (SQLite) with `UNIQUE(tenant_id, seq_no)` & verbatim UTC `created_at_iso`.
  - [ ] **P1-3 Optimistic Version & Expiry Fencing**: Approval rejects stale proposals (`now > expires_at` → `410`) and concurrent config drift (`current_version != base_config_version` → `409`).
  - [ ] **P1-4 Atomic Idempotency & Request Fingerprint**: Step-0 `INSERT ... ON CONFLICT DO NOTHING` on `(tenant_id, idempotency_key)` verifies `request_hash = SHA256(method + path + canonical_body)` (`422` on cross-proposal reuse; replays exact `200` payload on concurrent duplicate).

### [P2] Bounded Resources, Runtime Citation Gate & Honest Degradation
- **Trigger**: Diff touches `ModelGateway`, `investigate` orchestrator, RAG retrieval, or SSE streaming.
  - [ ] **P2-1 Hard Query & Loop Bounds**: `lookback_minutes <= 4320`, `limit <= 200`, `max_tool_steps <= 3`, GPU `asyncio.Semaphore`, and strict `asyncio.wait_for` timeout around model calls.
  - [ ] **P2-2 Citation Set Verification**: Every `[LOG-*]`, `[FLOW-*]`, `[SOP-*]` tag in final output is verified against the turn's retrieved ID whitelist; secret patterns (`password=`, `api_key=`, `Bearer `) are redacted before emission and persistence.
  - [ ] **P2-3 Graceful Degradation**: Model timeout, connection error, or persistent citation failure degrades cleanly to `mode="degraded_deterministic"` with deterministic telemetry stats + raw SOP hits (never HTTP 500 or fabricated prose).

### [P3/P4] Frontend Resilience, Error Sanitization & Test Integrity
- **Trigger**: Diff touches `frontend/`, exception handlers, or `tests/` / `evals/`.
  - [ ] **P3-1 Stream Fencing & Draft Safety**: Switching selected device/incident cancels stale SSE via `AbortController` and ignores mismatched `request_id` events without wiping unsent input text.
  - [ ] **P4-1 Sanitized 500s**: Global exception handler logs full structured traceback internally with `trace_id` and returns only `{"error": {"code": "INTERNAL_ERROR", ...}}` externally.
  - [ ] **P4-2 No Flaky Hacks or Eval Tampering**: Zero `time.sleep` / `skip` Band-Aids in tests; zero unauthorized edits to locked `evals/` cases.
