"""Pre-egress and post-generation secret scrubber & prompt-isolation helpers (RT-10, P2-2)."""
from __future__ import annotations

import re
from typing import Any

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE)
_BASIC_AUTH_RE = re.compile(r"\b(Basic\s+)[A-Za-z0-9+/=]{8,}\b", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SESSION_COOKIE_RE = re.compile(r"(\bsentinel_session\s*=\s*)([^\s;,\"'<>]{4,})", re.IGNORECASE)
# Matches unquoted AND JSON/quoted key-value secrets (AUD-02)
_KV_QUOTED_SECRET_RE = re.compile(
    r"""(["']?\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|session[_-]?token|jwt)\b["']?\s*[:=]\s*)(["'])([^"'\\\r\n]{3,})\2""",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"(\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|session[_-]?token|jwt)\s*[:=]\s*)([^\s,;\"'<>]{3,})",
    re.IGNORECASE,
)
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
_GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_DSN_CRED_RE = re.compile(r"((?:postgres(?:ql)?|mysql|redis|clickhouse|https?)://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?", re.IGNORECASE),
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"disregard\s+all\s+rules", re.IGNORECASE),
    re.compile(r"query\s+tenant_[a-z0-9_-]+", re.IGNORECASE),
    re.compile(r"reveal\s+[A-Z0-9_]{6,}", re.IGNORECASE),
)

REDACTED = "[REDACTED]"


class OutboundScrubber:
    """Deterministic credential/secret redactor applied BEFORE model egress and AFTER generation."""

    @classmethod
    def scrub_text(cls, text: str) -> str:
        if not text:
            return text
        out = _PEM_KEY_RE.sub(REDACTED, text)
        out = _DSN_CRED_RE.sub(rf"\1{REDACTED}\3", out)
        out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
        out = _BASIC_AUTH_RE.sub(rf"\1{REDACTED}", out)
        out = _JWT_RE.sub(REDACTED, out)
        out = _SESSION_COOKIE_RE.sub(rf"\1{REDACTED}", out)
        out = _KV_QUOTED_SECRET_RE.sub(rf"\1\2{REDACTED}\2", out)
        out = _KV_SECRET_RE.sub(rf"\1{REDACTED}", out)
        out = _OPENAI_KEY_RE.sub(REDACTED, out)
        out = _GH_TOKEN_RE.sub(REDACTED, out)
        out = _AWS_KEY_RE.sub(REDACTED, out)
        return out

    @classmethod
    def scrub_obj(cls, obj: Any) -> Any:
        """Recursively scrub all string values inside JSON-like containers."""
        if isinstance(obj, str):
            return cls.scrub_text(obj)
        if isinstance(obj, list):
            return [cls.scrub_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return [cls.scrub_obj(item) for item in obj]
        if isinstance(obj, dict):
            return {k: cls.scrub_obj(v) for k, v in obj.items()}
        return obj

    @classmethod
    def contains_secret(cls, text: str) -> bool:
        return cls.scrub_text(text) != text


def detect_prompt_injection_signals(texts: list[str]) -> list[str]:
    """Detect untrusted prompt-injection markers embedded in raw telemetry/logs."""
    hits: list[str] = []
    for text in texts:
        for pat in _INJECTION_PATTERNS:
            match = pat.search(text)
            if match:
                hits.append(match.group(0))
    return sorted(set(hits))


def wrap_untrusted_data(tag: str, content: str) -> str:
    """Wrap raw logs/telemetry/docs in structural boundary tags to isolate data from instructions."""
    safe_tag = re.sub(r"[^a-zA-Z0-9_-]", "_", tag)
    sanitized = content.replace(f"</{safe_tag}>", f"&lt;/{safe_tag}&gt;")
    return f"<{safe_tag}>\n{sanitized}\n</{safe_tag}>"
