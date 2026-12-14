"""Stable domain error hierarchy for SentinelOps.

Maps directly to the canonical HTTP status codes and stable error codes in
docs/CONTRACTS_API_AND_TOOLS.md without exposing internal stack traces.
"""
from __future__ import annotations


class SentinelOpsError(Exception):
    """Base error with stable external error code and HTTP status."""

    code: str = "INTERNAL_ERROR"
    status_code: int = 500

    def __init__(self, message: str, *, code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code


class AuthRequiredError(SentinelOpsError):
    code = "AUTH_REQUIRED"
    status_code = 401


class InsufficientRoleError(SentinelOpsError):
    code = "INSUFFICIENT_ROLE"
    status_code = 403


class CsrfValidationError(SentinelOpsError):
    code = "CSRF_VALIDATION_FAILED"
    status_code = 403


class ResourceNotFoundError(SentinelOpsError):
    code = "NOT_FOUND"
    status_code = 404


class VersionConflictError(SentinelOpsError):
    code = "VERSION_CONFLICT"
    status_code = 409


class RollbackSupersededError(SentinelOpsError):
    code = "ROLLBACK_SUPERSEDED_BY_NEWER_CHANGE"
    status_code = 409


class ProposalStateError(SentinelOpsError):
    code = "INVALID_PROPOSAL_STATE"
    status_code = 409


class ProposalExpiredError(SentinelOpsError):
    code = "PROPOSAL_EXPIRED"
    status_code = 410


class PayloadTooLargeError(SentinelOpsError):
    code = "PAYLOAD_TOO_LARGE"
    status_code = 413


class ValidationFailedError(SentinelOpsError):
    code = "VALIDATION_FAILED"
    status_code = 422


class ImageDimensionsExceededError(SentinelOpsError):
    code = "IMAGE_DIMENSIONS_EXCEEDED"
    status_code = 422


class IdempotencyMismatchError(SentinelOpsError):
    code = "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH"
    status_code = 422


class ProtectedTargetError(SentinelOpsError):
    code = "PROTECTED_TARGET_REJECTED"
    status_code = 422


class RateLimitedError(SentinelOpsError):
    code = "RATE_LIMITED"
    status_code = 429


class StorageUnavailableError(SentinelOpsError):
    code = "STORAGE_UNAVAILABLE"
    status_code = 503
