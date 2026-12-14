"""Deterministic Drain-style log template miner.

Normalizes volatile tokens (IPv4/IPv6, MAC addresses, ports, hex identifiers,
numeric counters, session PIDs, quoted usernames) into stable structural
templates so DuckDB and ClickHouse produce identical Drain template groups.
"""
from __future__ import annotations

import hashlib
import re

_IPV4_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_PORT_KW_RE = re.compile(r"\b(port\s+)\d+\b", re.IGNORECASE)
_PID_RE = re.compile(r"\[(\d+)\]")
_USER_RE = re.compile(r"\b(for\s+(?:invalid\s+)?user\s+)(\"[^\"]*\"|\S+)", re.IGNORECASE)
_KV_NUM_RE = re.compile(r"(\b[a-zA-Z_][a-zA-Z0-9_-]*=)-?\d+(?:\.\d+)?\b")
_BARE_NUM_RE = re.compile(r"(?<![A-Za-z0-9_/-])\d+(?:\.\d+)?(?![A-Za-z0-9_/-])")
_WS_RE = re.compile(r"\s+")


def extract_log_template(message: str) -> tuple[str, str]:
    """Return `(template_id, pattern)` for a raw syslog message."""
    pattern = message.strip()
    pattern = _MAC_RE.sub("<MAC>", pattern)
    pattern = _IPV4_PORT_RE.sub("<IP>", pattern)
    pattern = _IPV6_RE.sub("<IPV6>", pattern)
    pattern = _USER_RE.sub(r"\1<USER>", pattern)
    pattern = _PORT_KW_RE.sub(r"\1<PORT>", pattern)
    pattern = _PID_RE.sub("[<PID>]", pattern)
    pattern = _HEX_RE.sub("<HEX>", pattern)
    pattern = _KV_NUM_RE.sub(r"\1<NUM>", pattern)
    pattern = _BARE_NUM_RE.sub("<NUM>", pattern)
    pattern = _WS_RE.sub(" ", pattern)
    digest = hashlib.sha1(pattern.encode("utf-8"), usedforsecurity=False).hexdigest()[:8].upper()
    return f"TPL-{digest}", pattern
