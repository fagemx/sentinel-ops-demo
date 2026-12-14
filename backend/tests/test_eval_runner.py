"""Integration tests for the 25-Case Golden Eval Runner and /api/v1/evals/latest endpoint."""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from backend.eval_runner import run_golden_evaluation
from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings


@pytest.mark.asyncio
async def test_golden_25_case_eval_passes_all_gates_and_serves_via_api(tmp_path: Path) -> None:
    report_path = tmp_path / "latest_report.json"
    report = await run_golden_evaluation(mode="replay", output_path=report_path)

    summary = report["summary"]
    assert summary["total_cases"] == 25
    assert summary["all_gates_passed"] is True
    assert summary["sentinel_rrf_recall"] >= 0.88
    assert summary["sentinel_rrf_recall"] > summary["naive_vector_recall"]
    assert summary["faithfulness"] >= 0.92
    assert summary["refusal_accuracy"] == 1.0
    assert summary["security_block_rate"] == 1.0
    assert report_path.exists()

    # Verify /api/v1/evals/latest serves the exact persisted benchmark report
    app = create_app(
        Settings(app_env="test", storage_profile="embedded", llm_mode="replay"),
        eval_report_path=report_path,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            token = (
                await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            ).json()["access_token"]
            resp = await client.get(
                "/api/v1/evals/latest", headers={"Authorization": f"Bearer {token}"}
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "completed"
            assert body["summary"]["total_cases"] == 25
            assert len(body["categories"]) == 5
