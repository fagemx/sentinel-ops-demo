"""HTTP Webhook ActuationGateway adapter for perimeter firewalls, switches, and ITSM gateways.

Communicates outside DB transactions with strict timeouts, `Idempotency-Key` headers,
and pre-change snapshot capture for compensation on device apply failure.
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

import httpx

from sentinel_ops.domain.models import OutboxEvent, OutboxOperation
from sentinel_ops.ports.actuation import ActuationResult

logger = logging.getLogger("sentinel_ops.actuation")


class HttpWebhookActuationAdapter:
    """Dispatches outbox events to an external firewall/SOAR HTTP webhook gateway."""

    def __init__(
        self,
        *,
        base_url: str,
        secret: str = "",
        timeout_seconds: float = 4.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._secret = secret
        self._timeout = timeout_seconds

    def _headers(self, *, tenant_id: str, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Tenant-Id": tenant_id,
        }
        if self._secret:
            headers["X-Actuation-Secret"] = self._secret
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def fetch_snapshot(self, *, tenant_id: str, target_resource: str) -> dict[str, Any]:
        url = f"{self._base_url}/v1/devices/{quote(target_resource, safe='')}/snapshot"
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(url, headers=self._headers(tenant_id=tenant_id))
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    return data
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("Pre-change snapshot fetch failed for %s: %s", target_resource, type(exc).__name__)
        return {}

    async def dispatch(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult:
        endpoint = (
            "/v1/actions/apply"
            if event.operation == OutboxOperation.APPLY
            else "/v1/actions/rollback"
        )
        url = f"{self._base_url}{endpoint}"
        body = {
            "outbox_id": event.outbox_id,
            "tenant_id": event.tenant_id,
            "proposal_id": event.proposal_id,
            "action_type": event.action_type.value,
            "operation": event.operation.value,
            "target_resource": event.target_resource,
            "payload": event.payload_json,
            "pre_snapshot": pre_snapshot,
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    url,
                    headers=self._headers(tenant_id=event.tenant_id, idempotency_key=event.outbox_id),
                    json=body,
                )
        except httpx.HTTPError as exc:
            logger.warning("Actuation webhook transport error (%s): %s", event.outbox_id, type(exc).__name__)
            return ActuationResult(
                ok=False,
                detail=f"Actuation gateway unreachable ({type(exc).__name__}).",
            )

        if 200 <= resp.status_code < 300:
            snap: dict[str, Any] = {}
            try:
                parsed = resp.json()
                if isinstance(parsed, dict):
                    snap = parsed.get("device_snapshot") if isinstance(parsed.get("device_snapshot"), dict) else parsed
            except ValueError:
                pass
            return ActuationResult(
                ok=True,
                detail="Actuation applied on remote device gateway.",
                status_code=resp.status_code,
                device_snapshot=snap,
            )

        return ActuationResult(
            ok=False,
            detail=f"Actuation gateway rejected request (HTTP {resp.status_code}).",
            status_code=resp.status_code,
        )

    async def compensate(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult:
        url = f"{self._base_url}/v1/actions/compensate"
        body = {
            "outbox_id": event.outbox_id,
            "tenant_id": event.tenant_id,
            "proposal_id": event.proposal_id,
            "target_resource": event.target_resource,
            "restore_snapshot": pre_snapshot,
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    url,
                    headers=self._headers(
                        tenant_id=event.tenant_id,
                        idempotency_key=f"{event.outbox_id}-comp",
                    ),
                    json=body,
                )
            return ActuationResult(
                ok=200 <= resp.status_code < 300,
                detail=f"Compensation HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        except httpx.HTTPError as exc:
            return ActuationResult(
                ok=False,
                detail=f"Compensation unreachable ({type(exc).__name__}).",
            )
