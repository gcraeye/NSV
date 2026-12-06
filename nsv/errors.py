"""Stable error codes and API-facing exceptions."""

from __future__ import annotations

from enum import StrEnum
from typing import Any


class ErrorCode(StrEnum):
    """Stable error codes exposed by the REST API."""

    INVALID_REQUEST = "INVALID_REQUEST"
    AUTH_FAILED = "AUTH_FAILED"
    GATEWAY_UNREACHABLE = "GATEWAY_UNREACHABLE"
    OBJECT_NOT_FOUND = "OBJECT_NOT_FOUND"
    MANAGEMENT_API_ERROR = "MANAGEMENT_API_ERROR"
    CONFIGURATION_ERROR = "CONFIGURATION_ERROR"


class NsvError(Exception):
    """Base class for errors that map to a stable API error response."""

    code: ErrorCode = ErrorCode.MANAGEMENT_API_ERROR
    http_status: int = 502

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_payload(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code.value, "message": self.message}
        if self.details:
            error["details"] = self.details
        return {"error": error}


class InvalidRequestError(NsvError):
    code = ErrorCode.INVALID_REQUEST
    http_status = 422


class AuthFailedError(NsvError):
    code = ErrorCode.AUTH_FAILED
    http_status = 502


class GatewayUnreachableError(NsvError):
    code = ErrorCode.GATEWAY_UNREACHABLE
    http_status = 503


class ObjectNotFoundError(NsvError):
    code = ErrorCode.OBJECT_NOT_FOUND
    http_status = 404


class ManagementApiError(NsvError):
    code = ErrorCode.MANAGEMENT_API_ERROR
    http_status = 502


class UnsupportedConstructError(ManagementApiError):
    """A rule construct cannot be evaluated safely.

    Adapters raise this for rule-local problems so the verifier can degrade the
    affected rule to ``unknown`` without failing the whole request.
    """

    def __init__(
        self,
        message: str,
        *,
        warning_code: str = "UNSUPPORTED_OBJECT",
        construct: str | None = None,
    ) -> None:
        super().__init__(message)
        self.warning_code = warning_code
        self.construct = construct


class ConfigurationError(NsvError):
    code = ErrorCode.CONFIGURATION_ERROR
    http_status = 500
