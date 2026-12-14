#!/usr/bin/env python3
"""Run experiments/quality/run_quality.py --mode local with the product's thinking-mode setting.

Why: run_quality.py builds its local provider without `reasoning_effort`
(experiments/quality/run_quality.py:286-291), so as written it leaves the model's thinking
mode ON. The product turns it OFF: Settings.local_llm_reasoning_effort defaults to "none"
(backend/sentinel_ops/domain/config.py:60) and the container passes it to the provider
(backend/sentinel_ops/api/container.py:169).

What this does, and nothing else: when OpenAICompatibleProvider is constructed without a
reasoning_effort, supply "none". Then it hands over to the call tracer
(artifacts/S11/integration/local/trace_run.py), which runs the script unchanged and logs
each model call. No existing file is modified; cases, scoring, prompt, candidate and
timeouts are untouched.

Usage: python experiments/quality_local/run_product_reasoning.py <trace.jsonl> experiments/quality/run_quality.py [args...]
"""
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT)]
from sentinel_ops.services.model_gateway import OpenAICompatibleProvider  # noqa: E402

_init = OpenAICompatibleProvider.__init__


def _init_with_product_default(self, **kw):  # the provider's __init__ is keyword-only
    kw.setdefault("reasoning_effort", "none")
    _init(self, **kw)


OpenAICompatibleProvider.__init__ = _init_with_product_default
assert OpenAICompatibleProvider(mode="local", base_url="http://127.0.0.1:1", model_id="x")._reasoning_effort == "none"
runpy.run_path(str(ROOT / "artifacts/S11/integration/local/trace_run.py"), run_name="__main__")
