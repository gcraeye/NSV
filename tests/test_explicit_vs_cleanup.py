"""Tests for the explicit vs cleanup rule distinction."""

from __future__ import annotations

from nsv.core.verification import FlowVerifier
from nsv.models import FlowQuery
from tests.fakes import FakeBackend, make_rule


def test_explicit_and_cleanup_rules_are_both_reported() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="explicit-1",
                name="Allow HTTPS",
                order=1,
                action="accept",
                services=("tcp/443",),
            ),
            make_rule(
                rule_id="cleanup-1",
                name="Cleanup rule",
                order=2,
                action="drop",
                is_cleanup=True,
            ),
        ]
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="10.0.0.1", destination="10.0.0.2", protocol="tcp", port=443)
    )

    assert result.verdict == "accept"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "explicit-1"
    assert result.decisive_rule.rule_type == "explicit"
    assert [rule.id for rule in result.matched_rules] == ["explicit-1", "cleanup-1"]
    assert result.matched_rules[1].rule_type == "cleanup"


def test_cleanup_only_match_is_decisive() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="cleanup-1",
                name="Cleanup rule",
                order=10,
                action="drop",
                is_cleanup=True,
            )
        ]
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="10.0.0.1", destination="10.0.0.2", protocol="tcp", port=8443)
    )

    assert result.allowed is False
    assert result.verdict == "drop"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "cleanup-1"
    assert result.decisive_rule.rule_type == "cleanup"


def test_explicit_reject_rule_prevents_accept() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="reject-1",
                order=1,
                action="reject",
                services=("tcp/22",),
            )
        ]
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="10.0.0.1", destination="10.0.0.2", protocol="tcp", port=22)
    )

    assert result.allowed is False
    assert result.verdict == "reject"
    assert result.decisive_rule is not None
    assert result.decisive_rule.action == "reject"


def test_unsupported_cleanup_is_indeterminate() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="implicit-cleanup",
                name="Implicit cleanup",
                order=10,
                action=None,
                is_cleanup=True,
            )
        ]
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="10.0.0.1", destination="10.0.0.2", protocol="tcp", port=8443)
    )

    assert result.verdict == "unknown"
    assert result.allowed is None
    assert result.decisive_rule is None
