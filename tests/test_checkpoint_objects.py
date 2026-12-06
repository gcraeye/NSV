"""Group/range and service resolution against simulated Management API objects."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from nsv.core.types import ServiceRange
from nsv.errors import (
    InvalidRequestError,
    ManagementApiError,
    UnsupportedConstructError,
)
from nsv.models import WarningCode
from nsv.vendors.checkpoint.config import ManagementApiConfig
from nsv.vendors.checkpoint.management_api import CheckpointManagementApi
from nsv.vendors.checkpoint.transport import ApiResponse
from tests.fakes import addresses, service


class ObjectTransport:
    """Serves ``show-object`` from a name -> object mapping."""

    def __init__(self, objects: Mapping[str, dict[str, Any]]) -> None:
        self._objects = dict(objects)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> ApiResponse:
        command = url.rsplit("/", 1)[-1]
        self.calls.append((command, dict(payload)))
        if command == "login":
            return ApiResponse(status=200, body={"sid": "sid-1"})
        if command == "show-object":
            name = str(payload.get("name", ""))
            if name in self._objects:
                return ApiResponse(status=200, body={"object": self._objects[name]})
            return ApiResponse(status=404, body={"message": f"Object {name} not found"})
        raise AssertionError(f"Unexpected command: {command}")


def client(
    objects: Mapping[str, dict[str, Any]],
) -> tuple[CheckpointManagementApi, ObjectTransport]:
    transport = ObjectTransport(objects)
    config = ManagementApiConfig(
        base_url="https://mgmt.example.invalid",
        username="readonly",
        password="secret",
        layer="Network",
        package="Standard",
    )
    return CheckpointManagementApi(config, transport=transport), transport


def test_resolve_host_network_and_address_range() -> None:
    api, _ = client(
        {
            "host-a": {
                "name": "host-a",
                "type": "host",
                "ipv4-address": "192.0.2.10",
            },
            "net-a": {
                "name": "net-a",
                "type": "network",
                "subnet4": "10.0.0.0",
                "mask-length4": 24,
            },
            "range-a": {
                "name": "range-a",
                "type": "address-range",
                "ipv4-address-first": "192.0.2.1",
                "ipv4-address-last": "192.0.2.6",
            },
        }
    )

    assert api.resolve_address("host-a") == addresses("192.0.2.10/32")
    assert api.resolve_address("net-a") == addresses("10.0.0.0/24")
    assert api.resolve_address("range-a") == addresses(
        "192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/31", "192.0.2.6/32"
    )


def test_resolve_host_accepts_a_host_object() -> None:
    api, _ = client(
        {
            "host-a": {
                "name": "host-a",
                "type": "host",
                "ipv4-address": "192.0.2.10",
            }
        }
    )

    resolved = api.resolve_host("host-a")

    assert str(resolved.address) == "192.0.2.10"
    assert resolved.object_name == "host-a"


@pytest.mark.parametrize(
    "object_value",
    [
        {"name": "Any", "type": "CpmiAnyObject"},
        {"name": "net-a", "type": "network", "subnet4": "10.0.0.0", "mask-length4": 24},
        {
            "name": "range-a",
            "type": "address-range",
            "ipv4-address-first": "10.0.0.1",
            "ipv4-address-last": "10.0.0.2",
        },
        {
            "name": "group-a",
            "type": "group",
            "members": [{"name": "host-a", "type": "host", "ipv4-address": "10.0.0.1"}],
        },
    ],
)
def test_resolve_host_rejects_non_host_objects(object_value: dict[str, Any]) -> None:
    api, _ = client({str(object_value["name"]): object_value})

    with pytest.raises(InvalidRequestError):
        api.resolve_host(str(object_value["name"]))


def test_nested_group_with_full_members() -> None:
    api, transport = client(
        {
            "outer": {
                "name": "outer",
                "type": "group",
                "members": [
                    {
                        "name": "inner",
                        "type": "group",
                        "members": [
                            {
                                "name": "host-a",
                                "type": "host",
                                "ipv4-address": "10.0.0.10",
                            }
                        ],
                    },
                    {
                        "name": "host-b",
                        "type": "host",
                        "ipv4-address": "10.0.0.11",
                    },
                ],
            }
        }
    )

    assert api.resolve_address("outer") == addresses("10.0.0.10/32", "10.0.0.11/32")
    assert [name for name, _ in transport.calls] == ["login", "show-object"]
    assert transport.calls[1][1]["name"] == "outer"


def test_nested_group_without_details_is_fetched_lazily() -> None:
    api, transport = client(
        {
            "outer": {
                "name": "outer",
                "type": "group",
                "members": [{"name": "inner", "type": "group"}],
            },
            "inner": {
                "name": "inner",
                "type": "group",
                "members": [{"name": "host-a", "type": "host", "ipv4-address": "10.0.0.10"}],
            },
        }
    )

    assert api.resolve_address("outer") == addresses("10.0.0.10/32")
    assert [call[1].get("name") for call in transport.calls if call[0] == "show-object"] == [
        "outer",
        "inner",
    ]


def test_any_object_matches_every_address_and_service() -> None:
    api, _ = client({"Any": {"name": "Any", "type": "CpmiAnyObject"}})

    assert api.resolve_address("Any").any is True
    assert api.resolve_service("Any") == (ServiceRange.any_service(),)


def test_cyclic_group_is_rejected() -> None:
    api, _ = client(
        {
            "loop-a": {
                "name": "loop-a",
                "type": "group",
                "members": [
                    {
                        "name": "loop-b",
                        "type": "group",
                        "members": [{"name": "loop-a", "type": "group", "members": []}],
                    }
                ],
            }
        }
    )

    with pytest.raises(ManagementApiError, match="Cyclic group"):
        api.resolve_address("loop-a")


def test_resolution_is_cached() -> None:
    api, transport = client(
        {
            "host-a": {
                "name": "host-a",
                "type": "host",
                "ipv4-address": "192.0.2.10",
            }
        }
    )

    first = api.resolve_address("host-a")
    second = api.resolve_address("host-a")

    assert first == second
    assert [name for name, _ in transport.calls] == ["login", "show-object"]


def test_resolve_tcp_udp_icmp_and_service_group() -> None:
    api, _ = client(
        {
            "https": {"name": "https", "type": "service-tcp", "port": "443"},
            "dns": {"name": "dns", "type": "service-udp", "port": "53-54"},
            "ping": {"name": "ping", "type": "service-icmp"},
            "web": {
                "name": "web",
                "type": "service-group",
                "members": [
                    {"name": "https", "type": "service-tcp", "port": "443"},
                    {"name": "http", "type": "service-tcp", "port": "80"},
                ],
            },
            "gre": {"name": "gre", "type": "service-other", "ip-protocol": "gre"},
            "tcp6": {"name": "tcp6", "type": "service-other", "ip-protocol": "6"},
        }
    )

    assert api.resolve_service("https") == (service("tcp", 443),)
    assert api.resolve_service("dns") == (ServiceRange("udp", 53, 54),)
    assert api.resolve_service("ping") == (ServiceRange("icmp"),)
    assert api.resolve_service("web") == (service("tcp", 80), service("tcp", 443))
    assert api.resolve_service("gre") == (ServiceRange("gre"),)
    assert api.resolve_service("tcp6") == (ServiceRange("tcp", 1, 65535),)


def test_invalid_port_range_is_a_construct_error() -> None:
    api, _ = client({"bad": {"name": "bad", "type": "service-tcp", "port": "70000"}})

    with pytest.raises(UnsupportedConstructError):
        api.resolve_service("bad")


def test_unsupported_address_type_is_a_construct_error() -> None:
    api, _ = client({"dynamic": {"name": "dynamic", "type": "dynamic-object"}})

    with pytest.raises(UnsupportedConstructError) as caught:
        api.resolve_address("dynamic")

    assert caught.value.warning_code == WarningCode.UNSUPPORTED_OBJECT.value


def test_unsupported_service_protocol_is_a_construct_error() -> None:
    api, _ = client({"other": {"name": "other", "type": "service-other", "ip-protocol": "other"}})

    with pytest.raises(UnsupportedConstructError) as caught:
        api.resolve_service("other")

    assert caught.value.warning_code == WarningCode.UNSUPPORTED_PROTOCOL.value
