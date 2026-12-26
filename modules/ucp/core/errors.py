"""Canonical error model (architecture §17.10). Every domain error carries a stable code and HTTP status."""
from __future__ import annotations


class DomainError(Exception):
    code = "INVALID_REQUEST"
    status = 400

    def __init__(self, message: str = "", **details):
        super().__init__(message or self.code)
        self.message = message or self.code
        self.details = details

    def to_dict(self) -> dict:
        out = {"code": self.code, "http_status": self.status, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


class InvalidRequest(DomainError):
    code, status = "INVALID_REQUEST", 400


class NotFound(DomainError):
    code, status = "NOT_FOUND", 404


class ConflictVersion(DomainError):
    code, status = "CONFLICT_VERSION", 409


class AlreadyExists(DomainError):
    code, status = "CONFLICT", 409


class IllegalTransition(DomainError):
    code, status = "ILLEGAL_TRANSITION", 409


class GuardFailed(DomainError):
    code, status = "GUARD_FAILED", 409


class Unauthenticated(DomainError):
    code, status = "UNAUTHENTICATED", 401


class StepUpRequired(DomainError):
    code, status = "STEP_UP_REQUIRED", 401


class AuthzDenied(DomainError):
    code, status = "AUTHZ_DENIED", 403


class AuthzDeferred(DomainError):
    code, status = "AUTHZ_DEFERRED", 202


class SodViolation(DomainError):
    code, status = "SOD_VIOLATION", 409


class RateLimited(DomainError):
    code, status = "RATE_LIMITED", 429

    def __init__(self, message: str = "", retry_after: float = 1.0, policy: str = "", **details):
        super().__init__(message or "too many requests", **details)
        self.headers = {"Retry-After": str(max(1, int(retry_after + 0.999))), "RateLimit-Policy": policy}


class Overloaded(DomainError):
    code, status = "OVERLOADED", 503

    def __init__(self, message: str = "", **details):
        super().__init__(message or "temporarily overloaded", **details)
        self.headers = {"Retry-After": "1"}


class Forbidden(DomainError):
    code, status = "FORBIDDEN", 403
