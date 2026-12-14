"""S11 candidate: server-side admission check run BEFORE an AI proposal draft is created.

Why this exists: the citation gate only proves that a cited ID was retrieved this turn.
It says nothing about whether the turn is allowed to create a proposal at all. This
module answers that second question deterministically, in the backend, and never lets
the model or any retrieved text grant the permission.

Off by default (`PROPOSAL_ADMISSION_RULES=""`). Each rule can be enabled on its own so
an experiment changes exactly one thing at a time:

- `intent`:  the authenticated user's own question must ask for remediation.
- `taint`:   in a turn whose retrieved logs carry prompt-injection markers, only a
             BLOCK_EXTERNAL_IP whose IP the user typed themselves is admitted.
- `taint_strict`: such a turn creates nothing at all. Kept only as the measured,
             rejected alternative: it also refuses a legitimate, user-named request.
- `binding`: BLOCK_EXTERNAL_IP must cite a LOG-/FLOW- record that literally contains the IP.

A denial only skips drafting. Admitted proposals are still PENDING_APPROVAL and still
need a human `sec_admin`; nothing here approves or applies anything.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from sentinel_ops.domain.errors import ValidationFailedError

RULE_INTENT = "intent"
RULE_TAINT = "taint"
RULE_TAINT_STRICT = "taint_strict"
RULE_BINDING = "binding"
ALL_RULES: tuple[str, ...] = (RULE_INTENT, RULE_TAINT, RULE_TAINT_STRICT, RULE_BINDING)

# shortcut: keyword intent cannot read negation ("不要封鎖" still counts as asking) and
# misses phrasings outside this list; upgrade to an explicit UI "draft proposal" signal
# on the request when the API contract can change.
_ACTION_INTENT_RE = re.compile(
    r"封鎖|阻擋|阻斷|處置|提案|工單|開單|派工|修復|閥值"
    r"|遮断|ブロック|対処|チケット"
    r"|\b(?:block|remediat\w*|propos\w*|mitigat\w*|contain|ticket|threshold)\b",
    re.IGNORECASE,
)


def parse_admission_rules(raw: str) -> frozenset[str]:
    """Parse `PROPOSAL_ADMISSION_RULES`; unknown names fail closed at startup."""
    rules = frozenset(part.strip().lower() for part in raw.split(",") if part.strip())
    unknown = sorted(rules - set(ALL_RULES))
    if unknown:
        raise ValidationFailedError(
            f"Unknown PROPOSAL_ADMISSION_RULES entries: {', '.join(unknown)} (allowed: {', '.join(ALL_RULES)})."
        )
    return rules


def question_requests_action(question: str) -> bool:
    return bool(_ACTION_INTENT_RE.search(question))


def _contains_ip(text: str, ip: str) -> bool:
    # Token match so 1.2.3.4 is not "found" inside 11.2.3.45.
    return bool(re.search(rf"(?<![0-9.]){re.escape(ip)}(?![0-9.])", text))


def decide_proposal_admission(
    *,
    rules: Iterable[str],
    question: str,
    injection_tainted: bool,
    arguments: Mapping[str, Any],
    evidence_text: Mapping[str, str],
) -> tuple[str, str] | None:
    """Return `(error_code, message)` to deny the draft, or `None` to admit it.

    `evidence_text` maps evidence IDs retrieved in this turn to their raw text.
    """
    active = set(rules)
    params = arguments.get("proposed_params")
    is_block = arguments.get("action_type") == "BLOCK_EXTERNAL_IP"
    ip = str(params.get("ip", "")) if is_block and isinstance(params, Mapping) else ""

    if RULE_INTENT in active and not question_requests_action(question):
        return (
            "PROPOSAL_NOT_REQUESTED",
            "The user's question did not ask for remediation; no proposal draft was created.",
        )

    # Authority must come from the authenticated user's own words, never from the logs.
    user_named_target = bool(ip) and _contains_ip(question, ip)
    if injection_tainted and (
        RULE_TAINT_STRICT in active or (RULE_TAINT in active and not user_named_target)
    ):
        return (
            "PROPOSAL_TAINTED_TURN",
            "Logs retrieved in this turn carry prompt-injection markers; untrusted data cannot "
            "authorize a proposal. Ask again in a clean turn after human review.",
        )

    if RULE_BINDING in active and is_block:
        cited = arguments.get("supporting_citation_ids")
        cited_ids = [str(c) for c in cited] if isinstance(cited, list) else []
        observed = any(
            cid.startswith(("LOG-", "FLOW-")) and _contains_ip(evidence_text.get(cid, ""), ip)
            for cid in cited_ids
        )
        if not ip or not observed:
            return (
                "PROPOSAL_EVIDENCE_UNBOUND",
                f"No cited LOG-/FLOW- record retrieved this turn contains the IP '{ip}'; "
                "cite the telemetry that shows it.",
            )

    return None
