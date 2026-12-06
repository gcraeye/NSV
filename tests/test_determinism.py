"""Deterministic output and fingerprint guarantees."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from nsv.api.app import create_app
from nsv.core.verification import FlowVerifier
from nsv.models import FlowQuery
from tests.fakes import FakeBackend, addresses, make_rule, make_scope


def backend_with_unsorted_references() -> FakeBackend:
    return FakeBackend(
        [
            make_rule(
                rule_id="r2",
                order=2,
                action="drop",
                sources=("z-group", "a-group"),
                destinations=("z-dst", "a-dst"),
                services=("udp/53", "tcp/443"),
            ),
            make_rule(rule_id="r1", order=1, action="accept"),
        ],
        address_objects={
            "a-group": addresses("10.0.0.0/24"),
            "z-group": addresses("10.0.1.0/24"),
            "a-dst": addresses("192.0.2.0/24"),
            "z-dst": addresses("192.0.3.0/24"),
        },
    )


def test_repeated_verifications_are_byte_identical() -> None:
    query = FlowQuery(
        source="10.0.0.1",
        destination="192.0.2.5",
        protocol="tcp",
        port=443,
    )
    verifier = FlowVerifier(backend_with_unsorted_references())

    first = verifier.verify(query).model_dump_json()
    second = verifier.verify(query).model_dump_json()

    assert first == second
    assert json.loads(first)["matched_rules"][0]["id"] == "r1"


def test_rule_output_lists_are_sorted() -> None:
    query = FlowQuery(
        source="10.0.0.1",
        destination="192.0.2.5",
        protocol="tcp",
        port=443,
    )

    result = FlowVerifier(backend_with_unsorted_references()).verify(query)
    rule = result.matched_rules[1]

    assert rule.id == "r2"
    assert rule.sources == ["a-group", "z-group"]
    assert rule.destinations == ["a-dst", "z-dst"]
    assert rule.services == ["tcp/443", "udp/53"]


def test_api_responses_are_repeatable() -> None:
    client = TestClient(create_app(backend_with_unsorted_references()))
    payload = {
        "source": "10.0.0.1",
        "destination": "192.0.2.5",
        "protocol": "tcp",
        "port": 443,
    }

    first = client.post("/api/v1/flow-verify", json=payload)
    second = client.post("/api/v1/flow-verify", json=payload)

    assert first.status_code == second.status_code == 200
    assert first.text == second.text


def test_fingerprint_is_independent_of_reference_order() -> None:
    first = make_scope(
        [make_rule(rule_id="r1", order=1, sources=("z", "a"))],
        None,
    )
    second = make_scope(
        [make_rule(rule_id="r1", order=1, sources=("a", "z"))],
        None,
    )

    assert first.policy_fingerprint == second.policy_fingerprint


def test_fingerprint_changes_when_the_policy_changes() -> None:
    first = make_scope([make_rule(rule_id="r1", order=1, sources=("a",))], None)
    second = make_scope([make_rule(rule_id="r1", order=1, sources=("b",))], None)

    assert first.policy_fingerprint != second.policy_fingerprint


def test_scope_has_no_timestamp() -> None:
    scope = make_scope([make_rule(rule_id="r1", order=1)], None)

    assert set(scope.model_dump()) == {
        "vendor",
        "package",
        "layer",
        "gateway",
        "source",
        "policy_fingerprint",
    }
