"""Unit tests for vendor-independent value objects."""

from __future__ import annotations

import ipaddress

import pytest

from nsv.core.types import AddressSet, ServiceRange, network_sort_key


def test_address_set_union_with_any_is_any() -> None:
    result = AddressSet.from_networks(["10.0.0.0/24"]).union(AddressSet.any_address())

    assert result.any is True
    assert result.networks == ()


def test_address_set_union_deduplicates_and_sorts_networks() -> None:
    result = AddressSet.from_networks(["10.0.1.0/24", "10.0.0.0/24", "10.0.1.0/24"])

    assert [str(network) for network in result.networks] == [
        "10.0.0.0/24",
        "10.0.1.0/24",
    ]


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("10.0.0.0/24", "10.0.0.128/25", True),
        ("10.0.0.0/24", "10.0.1.0/24", False),
        ("10.0.0.0/24", "2001:db8::/32", False),
        ("2001:db8::/32", "2001:db8::/48", True),
    ],
)
def test_address_set_intersects_networks(left: str, right: str, expected: bool) -> None:
    result = AddressSet.from_networks([left]).intersects(AddressSet.from_networks([right]))

    assert result is expected


def test_address_set_intersects_any_in_either_direction() -> None:
    network = AddressSet.from_networks(["10.0.0.0/24"])

    assert network.intersects(AddressSet.any_address()) is True
    assert AddressSet.any_address().intersects(network) is True


def test_address_set_from_ip_uses_a_host_prefix() -> None:
    result = AddressSet.from_ip("10.1.2.3")

    assert [str(network) for network in result.networks] == ["10.1.2.3/32"]


def test_network_sort_key_orders_by_version_address_and_prefix() -> None:
    networks = [
        ipaddress.ip_network("2001:db8::/32"),
        ipaddress.ip_network("10.0.0.0/24"),
        ipaddress.ip_network("10.0.0.0/8"),
    ]

    assert sorted(networks, key=network_sort_key) == [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]


@pytest.mark.parametrize(
    ("service", "protocol", "port", "expected"),
    [
        (ServiceRange.any_service(), "tcp", 443, True),
        (ServiceRange("tcp", 443, 443), "any", None, True),
        (ServiceRange("tcp", 443, 443), "udp", 443, False),
        (ServiceRange("icmp"), "icmp", None, True),
        (ServiceRange("tcp", 443, 443), "tcp", None, False),
        (ServiceRange("tcp", 443, 443), "tcp", 442, False),
        (ServiceRange("tcp", 443, 443), "tcp", 443, True),
        (ServiceRange("tcp", 443, 443), "tcp", 444, False),
        (ServiceRange("udp", 8000, 8100), "udp", 7999, False),
        (ServiceRange("udp", 8000, 8100), "udp", 8000, True),
        (ServiceRange("udp", 8000, 8100), "udp", 8100, True),
        (ServiceRange("udp", 8000, 8100), "udp", 8101, False),
        (ServiceRange("tcp"), "tcp", 1, True),
        (ServiceRange("tcp"), "tcp", 65535, True),
    ],
)
def test_service_range_matches(
    service: ServiceRange,
    protocol: str,
    port: int | None,
    expected: bool,
) -> None:
    assert service.matches(protocol, port) is expected
