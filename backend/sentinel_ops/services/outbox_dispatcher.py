"""Asynchronous Transactional Outbox dispatcher for external device actuation.

Delivers `PENDING` outbox events written atomically during human `approve`/`rollback`
transactions to an external `ActuationGateway` (firewall/switch/ITSM webhook):
1. Captures pre-change device config snapshot before pushing mutations.
2. Retries transient failures up to `max_attempts`.
3. On terminal failure, triggers snapshot-based compensation and records a
   tamper-evident `POLICY_ACTUATION_FAILED_COMPENSATED` entry in `audit_ledger`
   (never silently pretending a DB commit equaled network convergence).
"""
from __future__ import annotations

import logging

from sentinel_ops.domain.models import AuthContext, OutboxEvent, OutboxStatus, Role
from sentinel_ops.ports.actuation import ActuationGateway
from sentinel_ops.ports.state_audit import StateAndAuditStore

logger = logging.getLogger("sentinel_ops.outbox")


class OutboxDispatcher:
    """Drains `PENDING` outbox events outside policy DB locks with audit chain logging."""

    def __init__(
        self,
        *,
        state_store: StateAndAuditStore,
        actuation_gateway: ActuationGateway | None,
        max_attempts: int = 3,
    ) -> None:
        self._state = state_store
        self._gateway = actuation_gateway
        self._max_attempts = max(1, max_attempts)

    async def dispatch_pending_once(self, *, limit: int = 25) -> list[OutboxEvent]:
        """Process up to `limit` pending outbox events and return updated records."""
        if self._gateway is None:
            return []
        pending = await self._state.list_pending_outbox_events(limit=limit)
        processed: list[OutboxEvent] = []

        for event in pending:
            attempts = event.attempts + 1
            pre_snapshot = event.device_snapshot_json or await self._gateway.fetch_snapshot(
                tenant_id=event.tenant_id,
                target_resource=event.target_resource,
            )
            result = await self._gateway.dispatch(event, pre_snapshot=pre_snapshot)
            sys_auth = AuthContext(
                user_id="system-outbox",
                tenant_id=event.tenant_id,
                roles=frozenset({Role.SEC_ADMIN}),
            )
            trace_id = str(event.payload_json.get("trace_id") or f"outbox-{event.outbox_id}")

            if result.ok:
                updated = await self._state.update_outbox_event(
                    event.tenant_id,
                    event.outbox_id,
                    status=OutboxStatus.DISPATCHED,
                    attempts=attempts,
                    last_error=None,
                    device_snapshot_json=result.device_snapshot or pre_snapshot,
                )
                await self._state.append_audit(
                    sys_auth,
                    trace_id=trace_id,
                    event_type="POLICY_ACTUATION_DISPATCHED",
                    target_id=event.proposal_id,
                    payload_diff={
                        "outbox_id": event.outbox_id,
                        "operation": event.operation.value,
                        "action_type": event.action_type.value,
                        "target_resource": event.target_resource,
                        "attempts": attempts,
                        "detail": result.detail,
                    },
                )
                if updated is not None:
                    processed.append(updated)
                continue

            if attempts >= self._max_attempts:
                comp = await self._gateway.compensate(event, pre_snapshot=pre_snapshot)
                err_msg = f"{result.detail} | compensation={comp.detail}"
                updated = await self._state.update_outbox_event(
                    event.tenant_id,
                    event.outbox_id,
                    status=OutboxStatus.FAILED_COMPENSATED,
                    attempts=attempts,
                    last_error=err_msg[:300],
                    device_snapshot_json=pre_snapshot,
                )
                await self._state.append_audit(
                    sys_auth,
                    trace_id=trace_id,
                    event_type="POLICY_ACTUATION_FAILED_COMPENSATED",
                    target_id=event.proposal_id,
                    gate_status="actuation_failed",
                    payload_diff={
                        "outbox_id": event.outbox_id,
                        "operation": event.operation.value,
                        "target_resource": event.target_resource,
                        "attempts": attempts,
                        "error": err_msg[:300],
                    },
                )
                if updated is not None:
                    processed.append(updated)
            else:
                updated = await self._state.update_outbox_event(
                    event.tenant_id,
                    event.outbox_id,
                    status=OutboxStatus.PENDING,
                    attempts=attempts,
                    last_error=result.detail[:300],
                    device_snapshot_json=pre_snapshot,
                )
                if updated is not None:
                    processed.append(updated)

        return processed
