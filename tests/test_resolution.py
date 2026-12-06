"""Tests for host-only flow resolution and object resolution."""

from __future__ import annotations

import ipaddress

import pytest

from nsv.core.resolution import ResolutionService, parse_service_literal
from nsv.core.types import ServiceRange
from nsv.errors import (
    InvalidRequestError,
    ManagementApiError,
    ObjectNotFoundError,
)
from tests.fakes import FakeBackend, addresses, service


def test_resolve_exact_ipv4_and_ipv6_hosts() -> None:
    resolution = ResolutionService(FakeBackend([]))

    ipv4 = resolution.resolve_host("10.0.0.1")
    ipv6 = resolution.resolve_host("2001:db8::1")

    assert ipv4.address == ipaddress.ip_address("10.0.0.1")
    assert ipv4.object_name is None
    assert ipv6.address == ipaddress.ip_address("2001:db8::1")


def test_resolve_explicit_host_prefixes() -> None:
    resolution = ResolutionService(FakeBackend([]))

    assert resolution.resolve_host("10.0.0.1/32").address == ipaddress.ip_address("10.0.0.1")
    assert resolution.resolve_host("2001:db8::1/128").address == ipaddress.ip_address("2001:db8::1")


def test_resolve_named_host_object() -> None:
    backend = FakeBackend([], host_objects={"web-host": "192.0.2.10"})
    resolution = ResolutionService(backend)

    resolved = resolution.resolve_host("web-host")

    assert resolved.address == ipaddress.ip_address("192.0.2.10")
    assert resolved.object_name == "web-host"
    assert backend.host_calls == ["web-host"]


def test_resolve_named_host_from_single_address_set() -> None:
    backend = FakeBackend(
        [],
        address_objects={"web-host": addresses("192.0.2.10/32")},
    )

    resolved = ResolutionService(backend).resolve_host("web-host")

    assert resolved.address == ipaddress.ip_address("192.0.2.10")
    assert resolved.object_name == "web-host"


@pytest.mark.parametrize(
    "reference",
    ["Any", "any", "10.0.0.0/24", "192.0.2.0/24", "2001:db8::/32", "10.0.0.1/31"],
)
def test_resolve_host_rejects_broad_or_any_endpoints(reference: str) -> None:
    with pytest.raises(InvalidRequestError):
        ResolutionService(FakeBackend([])).resolve_host(reference)


def test_resolve_host_rejects_network_range_and_group_objects() -> None:
    backend = FakeBackend(
        [],
        address_objects={
            "network-object": addresses("192.0.2.0/24"),
            "range-object": addresses("192.0.2.1/32", "192.0.2.2/32"),
        },
    )
    resolution = ResolutionService(backend)

    with pytest.raises(InvalidRequestError):
        resolution.resolve_host("network-object")
    with pytest.raises(InvalidRequestError):
        resolution.resolve_host("range-object")


def test_object_name_with_slash_is_not_mistaken_for_a_cidr() -> None:
    backend = FakeBackend(
        [],
        address_objects={"odd/name": addresses("192.0.2.10/32")},
    )

    resolved = ResolutionService(backend).resolve_host("odd/name")

    assert resolved.address == ipaddress.ip_address("192.0.2.10")


def test_resolve_inline_ip_and_cidr_for_rule_dimensions() -> None:
    resolution = ResolutionService(FakeBackend([]))

    assert resolution.resolve_address("10.0.0.1") == addresses("10.0.0.1/32")
    assert resolution.resolve_address("192.0.2.0/24") == addresses("192.0.2.0/24")
    assert resolution.resolve_address("2001:db8::/32") == addresses("2001:db8::/32")


def test_resolve_any() -> None:
    resolution = ResolutionService(FakeBackend([]))

    assert resolution.resolve_address("Any").any is True
    assert resolution.resolve_service("any") == (ServiceRange.any_service(),)


def test_named_group_is_resolved_and_cached() -> None:
    backend = FakeBackend(
        [],
        address_objects={"web-servers": addresses("192.0.2.10/32", "192.0.2.11/32")},
    )
    resolution = ResolutionService(backend)

    first = resolution.resolve_address("web-servers")
    second = resolution.resolve_address("web-servers")

    assert first == second
    assert first.networks == addresses("192.0.2.10/32", "192.0.2.11/32").networks
    assert backend.address_calls == ["web-servers"]


def test_named_service_is_resolved_and_cached() -> None:
    backend = FakeBackend(
        [],
        service_objects={"web": (service("tcp", 80), service("tcp", 443))},
    )
    resolution = ResolutionService(backend)

    assert resolution.resolve_service("web") == (service("tcp", 80), service("tcp", 443))
    assert resolution.resolve_service("web") == (service("tcp", 80), service("tcp", 443))
    assert backend.service_calls == ["web"]


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("tcp/443", ServiceRange("tcp", 443, 443)),
        ("udp/8000-8100", ServiceRange("udp", 8000, 8100)),
        ("ICMP", ServiceRange("icmp")),
        ("https", None),
    ],
)
def test_parse_service_literal(literal: str, expected: ServiceRange | None) -> None:
    assert parse_service_literal(literal) == expected


def test_invalid_inline_service_range_is_rejected() -> None:
    with pytest.raises(ManagementApiError):
        parse_service_literal("tcp/9000-8000")


def test_missing_object_is_object_not_found() -> None:
    resolution = ResolutionService(FakeBackend([]))

    with pytest.raises(ObjectNotFoundError):
        resolution.resolve_address("does-not-exist")


def test_empty_resolved_group_is_object_not_found() -> None:
    backend = FakeBackend([], address_objects={"empty": addresses()})

    with pytest.raises(ObjectNotFoundError):
        ResolutionService(backend).resolve_address("empty")
