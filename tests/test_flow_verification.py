"""Tests for the pure flow verification engine."""

from __future__ import annotations

import pytest

from nsv.core.verification import FlowVerifier
from nsv.errors import InvalidRequestError, ObjectNotFoundError
from nsv.models import FlowQuery, WarningCode
from tests.fakes import (
    FakeBackend,
    addresses,
    implicit_drop,
    make_rule,
    service,
)


def query(
    source: str = "10.0.0.1",
    destination: str = "10.0.0.2",
    protocol: str = "tcp",
    port: int | None = 443,
) -> FlowQuery:
    return FlowQuery(
        source=source,
        destination=destination,
        protocol=protocol,  # type: ignore[arg-type]
        port=port,
    )


def test_accept_match_returns_allowed_and_rule_details() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="r1",
                name="Allow web",
                order=1,
                action="accept",
                sources=("src-group",),
                destinations=("dst-group",),
                services=("tcp/443",),
            )
        ],
        address_objects={
            "src-group": addresses("10.0.0.0/8"),
            "dst-group": addresses("192.168.1.10/32"),
        },
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(
            source="10.1.2.3",
            destination="192.168.1.10",
            protocol="tcp",
            port=443,
        )
    )

    assert result.contract_version == 2
    assert result.allowed is True
    assert result.verdict == "accept"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "r1"
    assert [rule.id for rule in result.matched_rules] == ["r1"]
    assert result.warnings == []
    assert result.resolved_source == "10.1.2.3"
    assert result.resolved_destination == "192.168.1.10"
    assert result.source_object is None
    assert result.destination_object is None
    assert result.scope.layer == "Network"
    assert len(result.scope.policy_fingerprint) == 64


def test_host_objects_are_resolved_and_named() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="r1", order=1)],
        host_objects={"src-host": "10.0.0.1", "dst-host": "10.0.0.2"},
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="src-host", destination="dst-host", protocol="tcp", port=443)
    )

    assert result.allowed is True
    assert result.resolved_source == "10.0.0.1"
    assert result.resolved_destination == "10.0.0.2"
    assert result.source_object == "src-host"
    assert result.destination_object == "dst-host"


@pytest.mark.parametrize("reference", ["Any", "10.0.0.0/24", "10.0.0.1/24"])
def test_broad_flow_endpoints_are_invalid(reference: str) -> None:
    with pytest.raises(InvalidRequestError):
        FlowVerifier(FakeBackend([])).verify(
            FlowQuery(
                source=reference,
                destination="10.0.0.2",
                protocol="tcp",
                port=443,
            )
        )


def test_group_flow_endpoint_is_invalid() -> None:
    backend = FakeBackend(
        [],
        address_objects={"web-servers": addresses("10.0.0.1/32", "10.0.0.2/32")},
    )

    with pytest.raises(InvalidRequestError):
        FlowVerifier(backend).verify(
            FlowQuery(
                source="web-servers",
                destination="10.0.0.2",
                protocol="tcp",
                port=443,
            )
        )


def test_first_matching_rule_wins() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="allow", order=1, action="accept", services=("tcp/443",)),
            make_rule(rule_id="drop", order=2, action="drop", services=("tcp/443",)),
        ]
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "accept"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "allow"
    assert [rule.id for rule in result.matched_rules] == ["allow", "drop"]


def test_disabled_rule_is_ignored() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="disabled-drop", order=1, action="drop", enabled=False),
            make_rule(rule_id="allow", order=2, action="accept"),
        ]
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "accept"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "allow"
    assert [rule.id for rule in result.matched_rules] == ["allow"]


def test_non_applicable_rule_is_ignored() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="other-gateway", order=1, action="drop", applicable=False),
            make_rule(rule_id="allow", order=2, action="accept"),
        ]
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "accept"
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "allow"
    assert [rule.id for rule in result.matched_rules] == ["allow"]


def test_source_negation_inverts_matching() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="not-blocked",
                order=1,
                action="accept",
                sources=("blocked",),
                source_negate=True,
            )
        ],
        address_objects={"blocked": addresses("10.0.0.1/32")},
        implicit_cleanup=implicit_drop(),
    )

    blocked = FlowVerifier(backend).verify(query(source="10.0.0.1"))
    allowed = FlowVerifier(backend).verify(query(source="10.0.0.9"))

    assert blocked.verdict == "drop"
    assert blocked.decisive_rule is not None
    assert blocked.decisive_rule.id == "implicit-cleanup"
    assert allowed.verdict == "accept"
    assert allowed.decisive_rule is not None
    assert allowed.decisive_rule.id == "not-blocked"


def test_destination_negation_inverts_matching() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="not-internal",
                order=1,
                action="accept",
                destinations=("internal",),
                destination_negate=True,
            )
        ],
        address_objects={"internal": addresses("10.0.0.2/32")},
        implicit_cleanup=implicit_drop(),
    )

    internal = FlowVerifier(backend).verify(query(destination="10.0.0.2"))
    external = FlowVerifier(backend).verify(query(destination="192.0.2.10"))

    assert internal.verdict == "drop"
    assert external.verdict == "accept"


def test_service_negation_inverts_matching() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="not-ssh",
                order=1,
                action="accept",
                services=("tcp/22",),
                service_negate=True,
            )
        ],
        implicit_cleanup=implicit_drop(),
    )

    ssh = FlowVerifier(backend).verify(query(port=22))
    https = FlowVerifier(backend).verify(query(port=443))

    assert ssh.verdict == "drop"
    assert https.verdict == "accept"


def test_no_matching_rule_without_cleanup_returns_deny() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="allow", order=1, action="accept", services=("tcp/80",))]
    )

    result = FlowVerifier(backend).verify(query(port=443))

    assert result.allowed is False
    assert result.verdict == "deny"
    assert result.matched_rules == []
    assert result.decisive_rule is None
    assert result.warnings == []


def test_no_matching_rule_with_implicit_cleanup_returns_drop() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="allow", order=1, action="accept", services=("tcp/80",))],
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query(port=443))

    assert result.allowed is False
    assert result.verdict == "drop"
    assert [rule.id for rule in result.matched_rules] == ["implicit-cleanup"]
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "implicit-cleanup"


def test_empty_rulebase_without_cleanup_is_object_not_found() -> None:
    with pytest.raises(ObjectNotFoundError):
        FlowVerifier(FakeBackend([])).verify(query())


def test_empty_rulebase_with_implicit_cleanup_is_decided() -> None:
    backend = FakeBackend([], implicit_cleanup=implicit_drop())

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "drop"
    assert [rule.id for rule in result.matched_rules] == ["implicit-cleanup"]


def test_unresolved_group_is_object_not_found() -> None:
    backend = FakeBackend([make_rule(rule_id="r1", order=1, sources=("missing",))])

    with pytest.raises(ObjectNotFoundError):
        FlowVerifier(backend).verify(query())


def test_icmp_with_named_service() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="ping", order=1, services=("ping-service",))],
        service_objects={"ping-service": (service("icmp", 0, 0),)},
    )

    result = FlowVerifier(backend).verify(
        FlowQuery(source="10.0.0.1", destination="10.0.0.2", protocol="icmp")
    )

    assert result.allowed is True
    assert result.matched_rules[0].id == "ping"


@pytest.mark.parametrize(
    ("port", "expected"),
    [(7999, False), (8000, True), (8100, True), (8101, False)],
)
def test_service_port_range_boundaries(port: int, expected: bool) -> None:
    backend = FakeBackend(
        [make_rule(rule_id="r1", order=1, services=("udp/8000-8100",))],
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query(protocol="udp", port=port))

    assert result.allowed is expected


def test_rule_with_any_dimensions_matches_everything() -> None:
    backend = FakeBackend([make_rule(rule_id="any", order=1)])

    result = FlowVerifier(backend).verify(
        FlowQuery(source="2001:db8::1", destination="2001:db8::2", protocol="tcp", port=1)
    )

    assert result.allowed is True


def test_indeterminate_rule_before_decisive_returns_unknown() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="time-rule",
                order=1,
                unsupported_constructs=(WarningCode.UNSUPPORTED_TIME,),
            ),
            make_rule(rule_id="allow", order=2, action="accept"),
        ]
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "unknown"
    assert result.allowed is None
    assert result.decisive_rule is None
    assert [rule.id for rule in result.matched_rules] == ["allow"]
    assert [warning.code for warning in result.warnings] == [WarningCode.UNSUPPORTED_TIME]
    assert result.warnings[0].rule_id == "time-rule"


def test_indeterminate_rule_after_decisive_does_not_change_verdict() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="allow", order=1, action="accept"),
            make_rule(
                rule_id="time-rule",
                order=2,
                unsupported_constructs=(WarningCode.UNSUPPORTED_TIME,),
            ),
        ]
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "accept"
    assert result.allowed is True
    assert result.warnings == []
    assert result.decisive_rule is not None
    assert result.decisive_rule.id == "allow"


def test_unknown_action_is_indeterminate() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="ask", order=1, action=None)],
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "unknown"
    assert result.allowed is None
    assert [warning.code for warning in result.warnings] == [WarningCode.UNSUPPORTED_ACTION]


def test_multiple_unsupported_constructs_emit_sorted_warnings() -> None:
    backend = FakeBackend(
        [
            make_rule(
                rule_id="complex",
                order=1,
                unsupported_constructs=(
                    WarningCode.UNSUPPORTED_VPN,
                    WarningCode.UNSUPPORTED_TIME,
                ),
            )
        ],
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query())

    assert [warning.code for warning in result.warnings] == [
        WarningCode.UNSUPPORTED_TIME,
        WarningCode.UNSUPPORTED_VPN,
    ]
    assert result.verdict == "unknown"


def test_unsupported_rule_object_degrades_to_unknown() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="bad-object", order=1, sources=("dynamic",))],
        unsupported_addresses=("dynamic",),
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "unknown"
    assert [warning.code for warning in result.warnings] == [WarningCode.UNSUPPORTED_OBJECT]


def test_unsupported_service_protocol_degrades_to_unknown() -> None:
    backend = FakeBackend(
        [make_rule(rule_id="weird-proto", order=1, services=("weird",))],
        unsupported_protocols=("weird",),
        implicit_cleanup=implicit_drop(),
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "unknown"
    assert [warning.code for warning in result.warnings] == [WarningCode.UNSUPPORTED_PROTOCOL]


def test_unsupported_rule_after_decisive_is_not_signalled() -> None:
    backend = FakeBackend(
        [
            make_rule(rule_id="allow", order=1, action="accept"),
            make_rule(rule_id="bad-object", order=2, sources=("dynamic",)),
        ],
        unsupported_addresses=("dynamic",),
    )

    result = FlowVerifier(backend).verify(query())

    assert result.verdict == "accept"
    assert result.warnings == []


def test_refresh_is_forwarded_to_the_snapshot() -> None:
    backend = FakeBackend([make_rule(rule_id="r1", order=1)])

    FlowVerifier(backend).verify(query(), refresh=True)

    assert backend.snapshot_calls == [True]
