"""Group/range resolution with per-request caching."""

from __future__ import annotations

import ipaddress
import re

from nsv.core.types import AddressSet, HostResolution, ObjectResolver, ServiceRange
from nsv.errors import (
    InvalidRequestError,
    ManagementApiError,
    ObjectNotFoundError,
)

_SERVICE_LITERAL = re.compile(r"^(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?$", re.IGNORECASE)


def parse_service_literal(reference: str) -> ServiceRange | None:
    """Parse inline service notation such as ``tcp/443`` or ``udp/8000-8100``."""

    value = reference.strip()
    if value.casefold() == "icmp":
        return ServiceRange(protocol="icmp")

    match = _SERVICE_LITERAL.fullmatch(value)
    if match is None:
        return None

    protocol = match.group(1).casefold()
    start = int(match.group(2))
    end_text = match.group(3)
    end = int(end_text) if end_text is not None else start
    if not (1 <= start <= end <= 65535):
        raise ManagementApiError(f"Invalid service range literal: {reference!r}")
    return ServiceRange(protocol=protocol, start=start, end=end)


class ResolutionService:
    """Resolves inline values and named objects, caching successful lookups."""

    def __init__(self, resolver: ObjectResolver) -> None:
        self._resolver = resolver
        self._host_cache: dict[str, HostResolution] = {}
        self._address_cache: dict[str, AddressSet] = {}
        self._service_cache: dict[str, tuple[ServiceRange, ...]] = {}

    def resolve_host(self, reference: str) -> HostResolution:
        """Resolve a flow endpoint to exactly one IP address.

        Accepted forms are an exact IP address (``/32`` or ``/128`` when an
        explicit prefix is supplied) and a host object resolving to one IP.
        Everything broader is rejected so the verifier never evaluates a flow
        against a network, range or group.
        """

        value = reference.strip()
        if not value:
            raise InvalidRequestError("Empty host reference")
        if value.casefold() == "any":
            raise InvalidRequestError("Any is not a verifiable host")

        address = _parse_ip(value)
        if address is not None:
            return HostResolution(address=address)

        if "/" in value and _looks_like_cidr(value):
            network = _parse_host_network(value)
            return HostResolution(address=network.network_address)

        cached = self._host_cache.get(value)
        if cached is not None:
            return cached

        resolved = self._resolver.resolve_host(value)
        self._host_cache[value] = resolved
        return resolved

    def resolve_address(self, reference: str) -> AddressSet:
        value = reference.strip()
        if not value:
            raise ObjectNotFoundError("Empty object reference")
        if value.casefold() == "any":
            return AddressSet.any_address()

        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            pass
        else:
            return AddressSet.from_networks((network,))

        cached = self._address_cache.get(value)
        if cached is not None:
            return cached

        resolved = self._resolver.resolve_address(value)
        if not resolved.any and not resolved.networks:
            raise ObjectNotFoundError(f"Object {value!r} does not resolve to any address")
        self._address_cache[value] = resolved
        return resolved

    def resolve_service(self, reference: str) -> tuple[ServiceRange, ...]:
        value = reference.strip()
        if not value:
            raise ObjectNotFoundError("Empty service reference")
        if value.casefold() == "any":
            return (ServiceRange.any_service(),)

        literal = parse_service_literal(value)
        if literal is not None:
            return (literal,)

        cached = self._service_cache.get(value)
        if cached is not None:
            return cached

        resolved = self._resolver.resolve_service(value)
        if not resolved:
            raise ObjectNotFoundError(f"Service {value!r} does not resolve to any port range")
        self._service_cache[value] = resolved
        return resolved


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _looks_like_cidr(value: str) -> bool:
    base, _, _prefix = value.partition("/")
    return _parse_ip(base) is not None


def _parse_host_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise InvalidRequestError(f"Invalid host network: {value!r}") from exc
    if network.prefixlen != network.max_prefixlen:
        raise InvalidRequestError(
            "CIDR networks are not verifiable hosts; provide an exact IP address"
        )
    return network
