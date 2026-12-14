"""Port protocol for pluggable 3-mode AI Model Providers (cloud | local | replay)."""
from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ModelMessage(BaseModel):
    model_config = ConfigDict(frozen=True)

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCallRequest] = Field(default_factory=list)
    tool_call_id: str | None = None
    tool_name: str | None = None
    image_b64: str | None = None
    image_mime: str | None = None


class ModelRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    messages: list[ModelMessage]
    tools: list[dict[str, Any]] = Field(default_factory=list)
    temperature: float = 0.0
    max_tokens: int = 1200
    response_format_json: bool = False
    trace_id: str = "system"
    scenario_hint: str | None = None


class ModelResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    content: str = ""
    tool_calls: list[ToolCallRequest] = Field(default_factory=list)
    model_id: str = "deterministic-replay"
    llm_mode: Literal["replay", "local", "cloud"] = "replay"
    latency_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0


@runtime_checkable
class ModelProvider(Protocol):
    @property
    def mode(self) -> Literal["replay", "local", "cloud"]: ...

    @property
    def model_id(self) -> str: ...

    async def generate(self, request: ModelRequest) -> ModelResponse: ...
