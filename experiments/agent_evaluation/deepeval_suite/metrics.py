"""Seven DeepEval custom metrics, one per grade.py check. Deterministic: no judge model, no network.

Missing or malformed data raises inside measure(), so score stays None and the metric never succeeds.
"""
from __future__ import annotations

import json
from typing import Any

from deepeval.metrics import BaseMetric
from deepeval.test_case import LLMTestCase

from experiments.agent_evaluation.grade import RULES
from experiments.agent_evaluation.schema import Expectation, Observation


class CheckMetric(BaseMetric):
    def __init__(self, check: str) -> None:
        if check not in RULES:
            raise ValueError(f"unknown check {check}")
        self.check = check
        self.threshold = 1.0
        self.strict_mode = True
        self.async_mode = False
        self.include_reason = True
        self.evaluation_model = "deterministic-rule"
        self.score: float | None = None
        self.success: bool | None = None
        self.reason: str | None = None
        self.error: str | None = None

    @property
    def __name__(self) -> str:  # type: ignore[override]
        return self.check

    def measure(self, test_case: LLMTestCase, *args: Any, **kwargs: Any) -> float:
        md = test_case.metadata
        exp = Expectation.model_validate(md["expectation"])  # type: ignore[index]
        obs = Observation.model_validate(md["observation"])  # type: ignore[index]
        reasons, _ = RULES[self.check](exp, obs)
        self.score = 0.0 if reasons else 1.0
        self.success = not reasons
        self.reason = json.dumps(reasons) if reasons else "ok"
        return self.score

    async def a_measure(self, test_case: LLMTestCase, *args: Any, **kwargs: Any) -> float:
        return self.measure(test_case)
