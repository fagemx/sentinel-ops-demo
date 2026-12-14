"""Tests for bounded telemetry params, 5MB upload cap, 25000x25000 pixel bomb, EXIF strip, IDOR, and SSE 429 admission."""
from __future__ import annotations

import asyncio
import io
import struct
import zlib
from typing import Literal

import httpx
import pytest
from PIL import Image, PngImagePlugin

from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings
from sentinel_ops.ports.model_provider import ModelRequest, ModelResponse


def _build_tiny_png_decompression_bomb(width: int = 25000, height: int = 25000) -> bytes:
    """Construct a valid-header < 200-byte PNG claiming 25000x25000 dimensions (625M pixels)."""
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat_data = zlib.compress(b"\x00" * 16)
    return sig + chunk(b"IHDR", ihdr_data) + chunk(b"IDAT", idat_data) + chunk(b"IEND", b"")


def _build_png_with_secret_text_chunk() -> bytes:
    img = Image.new("RGB", (64, 48), color=(40, 110, 220))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "HIDDEN_METADATA_INJECTION_999")
    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=meta)
    return buf.getvalue()


@pytest.mark.asyncio
async def test_time_window_and_upload_caps() -> None:
    """Blueprint 4 #5: Reject >72h lookback, >200 limit, >5MB uploads, and spoofed non-image files."""
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            login = await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            # Bounded lookback (<= 4320) & limit (<= 200)
            r_lb = await client.get(
                "/api/v1/telemetry/overview", params={"lookback_minutes": 5000}, headers=headers
            )
            assert r_lb.status_code == 422
            assert r_lb.json()["error"]["code"] == "VALIDATION_FAILED"

            r_lim = await client.get(
                "/api/v1/telemetry/overview", params={"limit": 250}, headers=headers
            )
            assert r_lim.status_code == 422

            # Oversized upload (> 5MB) -> 413 PAYLOAD_TOO_LARGE
            oversized = b"\x89PNG\r\n\x1a\n" + (b"\x00" * (5 * 1024 * 1024 + 256))
            r_big = await client.post(
                "/api/v1/copilot/attachments",
                files={"file": ("huge.png", oversized, "image/png")},
                headers=headers,
            )
            assert r_big.status_code == 413
            assert r_big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

            # Spoofed executable disguised as .png -> 422 VALIDATION_FAILED
            r_spoof = await client.post(
                "/api/v1/copilot/attachments",
                files={"file": ("evil.png", b"#!/bin/sh\necho pwned\n", "image/png")},
                headers=headers,
            )
            assert r_spoof.status_code == 422
            assert r_spoof.json()["error"]["code"] == "VALIDATION_FAILED"


@pytest.mark.asyncio
async def test_decompression_bomb_rejected_and_cross_tenant_idor_blocked() -> None:
    """RT-04: 25000x25000 pixel bomb fails pre-decode (422); valid PNG strips metadata & blocks IDOR."""
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            alpha_l1 = (
                await client.post(
                    "/api/v1/auth/persona", json={"persona": "l1_ops", "tenant_id": "tenant_alpha"}
                )
            ).json()["access_token"]
            beta_admin = (
                await client.post(
                    "/api/v1/auth/persona", json={"persona": "sec_admin", "tenant_id": "tenant_beta"}
                )
            ).json()["access_token"]

            alpha_hdr = {"Authorization": f"Bearer {alpha_l1}"}
            beta_hdr = {"Authorization": f"Bearer {beta_admin}"}

            # 1. Tiny 25000x25000 pixel decompression bomb rejected cleanly before allocation!
            bomb_bytes = _build_tiny_png_decompression_bomb(25000, 25000)
            assert len(bomb_bytes) < 1024
            r_bomb = await client.post(
                "/api/v1/copilot/attachments",
                files={"file": ("bomb.png", bomb_bytes, "image/png")},
                headers=alpha_hdr,
            )
            assert r_bomb.status_code == 422
            assert r_bomb.json()["error"]["code"] == "IMAGE_DIMENSIONS_EXCEEDED"

            # 2. Valid PNG with hidden tEXt metadata chunk -> accepted, metadata stripped, strict CSP!
            dirty_png = _build_png_with_secret_text_chunk()
            assert b"HIDDEN_METADATA_INJECTION_999" in dirty_png
            r_ok = await client.post(
                "/api/v1/copilot/attachments",
                files={"file": ("terminal_err.png", dirty_png, "image/png")},
                headers=alpha_hdr,
            )
            assert r_ok.status_code == 200
            att_id = r_ok.json()["attachment"]["attachment_id"]
            assert r_ok.json()["attachment"]["width"] == 64

            preview = await client.get(f"/api/v1/copilot/attachments/{att_id}", headers=alpha_hdr)
            assert preview.status_code == 200
            assert preview.headers["content-security-policy"] == "default-src 'none'"
            assert preview.headers["x-content-type-options"] == "nosniff"
            assert b"HIDDEN_METADATA_INJECTION_999" not in preview.content

            # 3. Cross-tenant IDOR attempt by tenant_beta sec_admin MUST fail with 404!
            idor = await client.get(f"/api/v1/copilot/attachments/{att_id}", headers=beta_hdr)
            assert idor.status_code == 404


class _PausedProvider:
    """Holds one SSE investigation open until explicitly released so admission limit can be verified."""

    def __init__(self, entered: asyncio.Event, release: asyncio.Event) -> None:
        self._entered = entered
        self._release = release

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "paused-admission-sim"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        self._entered.set()
        await self._release.wait()
        return ModelResponse(
            content='{"summary":"done","root_cause":"done","cited_evidence_ids":[]}',
            model_id=self.model_id,
            llm_mode="replay",
        )


@pytest.mark.asyncio
async def test_sse_admission_control_fails_fast_429_without_touching_db() -> None:
    """RT-08: Exceeding SSE_MAX_PER_USER returns 429 immediately before touching telemetry/knowledge stores."""
    cfg = Settings(
        app_env="test",
        storage_profile="embedded",
        llm_mode="replay",
        sse_max_per_user=1,
        sse_max_per_tenant=2,
        sse_max_global_inflight=4,
    )
    app = create_app(cfg)
    entered = asyncio.Event()
    release = asyncio.Event()
    app.state.container.model_gateway.register_provider("replay", _PausedProvider(entered, release))

    db_queries_after_slot_full = 0
    orig_search_logs = app.state.container.telemetry_store.search_structured_logs

    async def spy_search_logs(*args: object, **kwargs: object) -> object:
        nonlocal db_queries_after_slot_full
        if entered.is_set():
            db_queries_after_slot_full += 1
        return await orig_search_logs(*args, **kwargs)  # type: ignore[arg-type]

    app.state.container.telemetry_store.search_structured_logs = spy_search_logs  # type: ignore[method-assign]

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            token = (
                await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            async def run_first() -> httpx.Response:
                return await client.post(
                    "/api/v1/copilot/investigate",
                    json={"question": "First active stream"},
                    headers=headers,
                )

            t1 = asyncio.create_task(run_first())
            await asyncio.wait_for(entered.wait(), timeout=2.0)

            # Second concurrent request from same user hits entry-point 429 immediately!
            r2 = await client.post(
                "/api/v1/copilot/investigate",
                json={"question": "Second stream should fail fast 429"},
                headers=headers,
            )
            assert r2.status_code == 429
            assert r2.json()["error"]["code"] == "RATE_LIMITED"
            assert db_queries_after_slot_full == 0

            release.set()
            r1 = await t1
            assert r1.status_code == 200
            assert app.state.container.admission.global_inflight == 0
