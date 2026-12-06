"""HTTP transport abstraction for the Check Point Management API."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import requests

from nsv.errors import GatewayUnreachableError


@dataclass(frozen=True, slots=True)
class ApiResponse:
    """Minimal HTTP response used by the adapter and its tests."""

    status: int
    body: dict[str, Any] = field(default_factory=dict)
    text: str = ""


class JsonTransport(Protocol):
    """Transport contract; injectable so tests never touch the network."""

    def post(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> ApiResponse: ...


class RequestsTransport:
    """Default transport backed by :mod:`requests`."""

    def __init__(self, *, timeout: float, verify_tls: bool) -> None:
        self._timeout = timeout
        self._verify_tls = verify_tls
        self._session = requests.Session()

    def post(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> ApiResponse:
        try:
            response = self._session.post(
                url,
                json=dict(payload),
                headers=dict(headers),
                timeout=self._timeout,
                verify=self._verify_tls,
            )
        except requests.RequestException as exc:
            raise GatewayUnreachableError(
                f"Check Point Management API is unreachable: {exc}"
            ) from exc

        try:
            decoded = response.json()
        except ValueError:
            decoded = {}
        body = decoded if isinstance(decoded, dict) else {}
        return ApiResponse(status=response.status_code, body=body, text=response.text)

    def close(self) -> None:
        self._session.close()
