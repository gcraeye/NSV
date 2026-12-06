"""API-level tests through FastAPI's TestClient."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from nsv.api.app import create_app
from nsv.core.types import RulebaseSnapshot
from nsv.errors import (
    AuthFailedError,
    ConfigurationError,
    GatewayUnreachableError,
    ObjectNotFoundError,
)
from tests.fakes import FakeBackend, implicit_drop, make_rule


class ErrorBackend(FakeBackend):
    def __init__(self, error: Exception) -> None:
        super().__init__([])
        self._error = error

    def snapshot(self, *, refresh: bool = False) -> RulebaseSnapshot:
        self.snapshot_calls.append(refresh)
        raise self._error


def client_for(backend: FakeBackend) -> TestClient:
    return TestClient(create_app(backend))


def summary(rule_id: str = "r1", **overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "id": rule_id,
        "name": "Allow web",
        "order": 1,
        "action": "accept",
        "sources": [],
        "destinations": [],
        "services": ["tcp/443"],
        "rule_type": "explicit",
        "enabled": True,
        "applicable": True,
        "section": None,
        "source_negate": False,
        "destination_negate": False,
        "service_negate": False,
        "unsupported_constructs": [],
    }
    value.update(overrides)
    return value


def test_flow_verify_success_shape() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="r1",
                name="Allow web",
                order=1,
                action="accept",
                services=("tcp/443",),
            )
        ]
    )
    client = client_for(backend)

    response = client.post(
        "/api/v1/flow-verify",
        json={
            "source": "10.0.0.1",
            "destination": "192.0.2.10",
            "protocol": "tcp",
            "port": 443,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["contract_version"] == 2
    assert body["allowed"] is True
    assert body["verdict"] == "accept"
    assert body["source"] == "10.0.0.1"
    assert body["destination"] == "192.0.2.10"
    assert body["protocol"] == "tcp"
    assert body["port"] == 443
    assert body["resolved_source"] == "10.0.0.1"
    assert body["resolved_destination"] == "192.0.2.10"
    assert body["source_object"] is None
    assert body["destination_object"] is None
    assert body["matched_rules"] == [summary()]
    assert body["decisive_rule"] == body["matched_rules"][0]
    assert body["warnings"] == []
    assert body["scope"]["vendor"] == "checkpoint"
    assert body["scope"]["package"] == "Standard"
    assert body["scope"]["layer"] == "Network"
    assert body["scope"]["gateway"] is None
    assert body["scope"]["source"] == "management"
    assert len(body["scope"]["policy_fingerprint"]) == 64


def test_flow_verify_unknown_shape() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="ask", order=1, action=None)],
        implicit_cleanup=implicit_drop(),
    )
    client = client_for(backend)

    response = client.post(
        "/api/v1/flow-verify",
        json={
            "source": "10.0.0.1",
            "destination": "192.0.2.10",
            "protocol": "tcp",
            "port": 443,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["allowed"] is None
    assert body["verdict"] == "unknown"
    assert body["decisive_rule"] is None
    assert body["warnings"][0]["code"] == "UNSUPPORTED_ACTION"
    assert body["warnings"][0]["rule_id"] == "ask"


@pytest.mark.parametrize(
    "payload",
    [
        {"source": "10.0.0.1", "destination": "10.0.0.2", "protocol": "tcp"},
        {
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "protocol": "icmp",
            "port": 443,
        },
        {
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "protocol": "tcp",
            "port": 70000,
        },
        {
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "protocol": "tcp",
            "port": 443,
            "extra": "forbidden",
        },
    ],
)
def test_invalid_request_returns_stable_code(payload: dict[str, object]) -> None:
    client = client_for(FakeBackend([]))

    response = client.post("/api/v1/flow-verify", json=payload)

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "INVALID_REQUEST"
    assert body["error"]["message"] == "Request validation failed"
    assert body["error"]["details"]["errors"]


@pytest.mark.parametrize("reference", ["Any", "10.0.0.0/24"])
def test_non_host_flow_endpoint_returns_invalid_request(reference: str) -> None:
    client = client_for(FakeBackend([make_rule(rule_id="r1", order=1)]))

    response = client.post(
        "/api/v1/flow-verify",
        json={
            "source": reference,
            "destination": "10.0.0.2",
            "protocol": "tcp",
            "port": 443,
        },
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_REQUEST"


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (ObjectNotFoundError("missing"), 404, "OBJECT_NOT_FOUND"),
        (AuthFailedError("bad credentials"), 502, "AUTH_FAILED"),
        (GatewayUnreachableError("down"), 503, "GATEWAY_UNREACHABLE"),
        (ConfigurationError("missing env"), 500, "CONFIGURATION_ERROR"),
    ],
)
def test_backend_errors_map_to_stable_codes(error: Exception, status: int, code: str) -> None:
    client = client_for(ErrorBackend(error))

    response = client.post(
        "/api/v1/flow-verify",
        json={
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "protocol": "tcp",
            "port": 443,
        },
    )

    assert response.status_code == status
    assert response.json() == {"error": {"code": code, "message": str(error)}}


def test_rules_retrieve_is_sorted_and_counted() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="r2", order=2, action="drop", is_cleanup=True),
            make_rule(rule_id="r1", order=1, services=("tcp/443",)),
        ]
    )
    client = client_for(backend)

    response = client.get("/api/v1/rules/retrieve")

    assert response.status_code == 200
    body = response.json()
    assert body["contract_version"] == 2
    assert body["count"] == 2
    assert [rule["id"] for rule in body["rules"]] == ["r1", "r2"]
    assert [rule["rule_type"] for rule in body["rules"]] == ["explicit", "cleanup"]
    assert body["implicit_cleanup"] is None
    assert body["warnings"] == []
    assert body["skipped_count"] == 0
    assert len(body["scope"]["policy_fingerprint"]) == 64


def test_rules_retrieve_exposes_implicit_cleanup_separately() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="r1", order=1)],
        implicit_cleanup=implicit_drop(),
    )
    client = client_for(backend)

    body = client.get("/api/v1/rules/retrieve").json()

    assert body["count"] == 1
    assert body["implicit_cleanup"]["id"] == "implicit-cleanup"
    assert body["implicit_cleanup"]["rule_type"] == "cleanup"
    assert body["implicit_cleanup"]["services"] == []


def test_refresh_parameter_is_forwarded() -> None:
    backend = FakeBackend([make_rule(rule_id="r1", order=1)])
    client = client_for(backend)

    client.post(
        "/api/v1/flow-verify?refresh=true",
        json={
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "protocol": "tcp",
            "port": 443,
        },
    )
    client.get("/api/v1/rules/retrieve?refresh=true")

    assert backend.snapshot_calls == [True, True]


def test_openapi_exposes_both_endpoints() -> None:
    schema = create_app(FakeBackend([])).openapi()

    assert "/api/v1/flow-verify" in schema["paths"]
    assert "/api/v1/rules/retrieve" in schema["paths"]


def test_api_exposes_no_mutating_routes() -> None:
    app = create_app(FakeBackend([]))
    methods = {method for route in app.routes for method in getattr(route, "methods", set())}

    assert "PUT" not in methods
    assert "PATCH" not in methods
    assert "DELETE" not in methods
