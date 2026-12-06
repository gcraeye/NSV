"""End-to-end integration: API -> verifier -> Check Point adapter -> fixtures."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nsv.api.app import create_app
from nsv.vendors.checkpoint.config import ManagementApiConfig
from nsv.vendors.checkpoint.management_api import CheckpointManagementApi
from nsv.vendors.checkpoint.transport import ApiResponse

FIXTURES = Path(__file__).parent / "fixtures"

pytestmark = pytest.mark.integration


def load(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text())


class FixtureTransport:
    def __init__(
        self,
        rulebase: dict[str, Any],
        *,
        layer: dict[str, Any] | None = None,
        objects: Mapping[str, dict[str, Any]] | None = None,
    ) -> None:
        self._rulebase = rulebase
        self._layer = layer
        self._objects = dict(objects or {})
        self.calls: list[str] = []

    def post(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> ApiResponse:
        command = url.rsplit("/", 1)[-1]
        self.calls.append(command)
        if command == "login":
            return ApiResponse(status=200, body={"sid": "sid-1"})
        if command == "show-access-rulebase":
            return ApiResponse(status=200, body=self._rulebase)
        if command == "show-access-layer":
            if self._layer is None:
                raise AssertionError("Unexpected show-access-layer call")
            return ApiResponse(status=200, body=self._layer)
        if command == "show-object":
            name = str(payload.get("name", ""))
            if name in self._objects:
                return ApiResponse(status=200, body={"object": self._objects[name]})
            return ApiResponse(status=404, body={"message": f"Object {name} not found"})
        raise AssertionError(f"Unexpected command: {command}")


def build_client(
    transport: FixtureTransport,
    *,
    package: str | None = "Standard",
) -> tuple[TestClient, CheckpointManagementApi]:
    backend = CheckpointManagementApi(
        ManagementApiConfig(
            base_url="https://mgmt.example.invalid",
            username="readonly",
            password="secret",
            layer="Network",
            package=package,
        ),
        transport=transport,
    )
    return TestClient(create_app(backend)), backend


def summary(**overrides: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "id": "rule-allow-web",
        "name": "Allow web",
        "order": 0,
        "action": "accept",
        "sources": ["src-host"],
        "destinations": ["web-servers"],
        "services": ["https"],
        "rule_type": "explicit",
        "enabled": True,
        "applicable": True,
        "section": "Web",
        "source_negate": False,
        "destination_negate": False,
        "service_negate": False,
        "unsupported_constructs": [],
    }
    value.update(overrides)
    return value


def cleanup_summary() -> dict[str, Any]:
    return {
        "id": "rule-cleanup",
        "name": "Cleanup rule",
        "order": 2,
        "action": "drop",
        "sources": ["Any"],
        "destinations": ["Any"],
        "services": ["Any"],
        "rule_type": "cleanup",
        "enabled": True,
        "applicable": True,
        "section": None,
        "source_negate": False,
        "destination_negate": False,
        "service_negate": False,
        "unsupported_constructs": [],
    }


def implicit_cleanup_summary() -> dict[str, Any]:
    return {
        "id": "implicit-cleanup",
        "name": "Implicit cleanup",
        "order": 1,
        "action": "drop",
        "sources": [],
        "destinations": [],
        "services": [],
        "rule_type": "cleanup",
        "enabled": True,
        "applicable": True,
        "section": None,
        "source_negate": False,
        "destination_negate": False,
        "service_negate": False,
        "unsupported_constructs": [],
    }


def flow_payload(port: int = 443) -> dict[str, Any]:
    return {
        "source": "10.1.2.3",
        "destination": "192.0.2.10",
        "protocol": "tcp",
        "port": port,
    }


def test_inline_fixture_end_to_end_full_payload() -> None:
    transport = FixtureTransport(load("checkpoint_rulebase_inline.json"))
    client, backend = build_client(transport)

    response = client.post("/api/v1/flow-verify", json=flow_payload())

    assert response.status_code == 200
    expected = {
        "contract_version": 2,
        "allowed": True,
        "verdict": "accept",
        "source": "10.1.2.3",
        "destination": "192.0.2.10",
        "protocol": "tcp",
        "port": 443,
        "resolved_source": "10.1.2.3",
        "resolved_destination": "192.0.2.10",
        "source_object": None,
        "destination_object": None,
        "decisive_rule": summary(),
        "matched_rules": [summary(), cleanup_summary()],
        "warnings": [],
        "scope": backend.snapshot().scope.model_dump(),
    }
    assert response.json() == expected


def test_inline_fixture_first_decisive_drop() -> None:
    transport = FixtureTransport(load("checkpoint_rulebase_inline.json"))
    client, _ = build_client(transport)

    response = client.post("/api/v1/flow-verify", json=flow_payload(port=22))

    assert response.status_code == 200
    body = response.json()
    assert body["allowed"] is False
    assert body["verdict"] == "drop"
    assert body["decisive_rule"]["id"] == "rule-deny-ssh"
    assert [rule["id"] for rule in body["matched_rules"]] == [
        "rule-deny-ssh",
        "rule-cleanup",
    ]


def test_inline_fixture_falls_through_to_explicit_cleanup() -> None:
    transport = FixtureTransport(load("checkpoint_rulebase_inline.json"))
    client, _ = build_client(transport)

    response = client.post("/api/v1/flow-verify", json=flow_payload(port=8443))

    assert response.status_code == 200
    body = response.json()
    assert body["allowed"] is False
    assert body["verdict"] == "drop"
    assert body["decisive_rule"]["id"] == "rule-cleanup"
    assert [rule["id"] for rule in body["matched_rules"]] == ["rule-cleanup"]


def test_dictionary_fixture_end_to_end() -> None:
    transport = FixtureTransport(
        load("checkpoint_rulebase_dictionary.json"),
        layer=load("checkpoint_layer.json"),
    )
    client, _ = build_client(transport)

    response = client.post("/api/v1/flow-verify", json=flow_payload())

    assert response.status_code == 200
    body = response.json()
    assert body["allowed"] is True
    assert body["verdict"] == "accept"
    assert body["decisive_rule"] == summary()
    assert [rule["id"] for rule in body["matched_rules"]] == [
        "rule-allow-web",
        "implicit-cleanup",
    ]
    assert body["matched_rules"][1] == implicit_cleanup_summary()


def test_dictionary_fixture_rules_retrieval_full_payload() -> None:
    transport = FixtureTransport(
        load("checkpoint_rulebase_dictionary.json"),
        layer=load("checkpoint_layer.json"),
    )
    client, backend = build_client(transport)

    response = client.get("/api/v1/rules/retrieve")

    assert response.status_code == 200
    assert response.json() == {
        "contract_version": 2,
        "scope": backend.snapshot().scope.model_dump(),
        "rules": [summary()],
        "count": 1,
        "implicit_cleanup": implicit_cleanup_summary(),
        "warnings": [],
        "skipped_count": 0,
    }


def test_named_host_flow_endpoints_are_resolved() -> None:
    transport = FixtureTransport(
        load("checkpoint_rulebase_dictionary.json"),
        layer=load("checkpoint_layer.json"),
        objects={
            "flow-src": {
                "name": "flow-src",
                "type": "host",
                "ipv4-address": "10.1.2.3",
            },
            "flow-dst": {
                "name": "flow-dst",
                "type": "host",
                "ipv4-address": "192.0.2.10",
            },
        },
    )
    client, _ = build_client(transport)

    response = client.post(
        "/api/v1/flow-verify",
        json={
            "source": "flow-src",
            "destination": "flow-dst",
            "protocol": "tcp",
            "port": 443,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["source_object"] == "flow-src"
    assert body["destination_object"] == "flow-dst"
    assert body["resolved_source"] == "10.1.2.3"
    assert body["resolved_destination"] == "192.0.2.10"
    assert body["allowed"] is True


def test_refresh_forces_a_new_rulebase_read() -> None:
    transport = FixtureTransport(load("checkpoint_rulebase_inline.json"))
    client, _ = build_client(transport)

    client.post("/api/v1/flow-verify", json=flow_payload())
    client.post("/api/v1/flow-verify", json=flow_payload())
    client.post("/api/v1/flow-verify?refresh=true", json=flow_payload())

    assert transport.calls == [
        "login",
        "show-access-rulebase",
        "show-access-rulebase",
    ]
