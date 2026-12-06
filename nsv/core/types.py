"""Vendor-independent value objects and backend protocols."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from typing import Protocol

from nsv.models import Rule, Scope, Warning

IPNetwork = IPv4Network | IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def network_sort_key(network: IPNetwork) -> tuple[int, int, int]:
    return (network.version, int(network.network_address), network.prefixlen)


@dataclass(frozen=True, slots=True)
class HostResolution:
    """A flow endpoint resolved to exactly one IP address."""

    address: IPAddress
    object_name: str | None = None


@dataclass(frozen=True, slots=True)
class RulebaseSnapshot:
    """A coherent, normalized view of one management policy."""

    rules: tuple[Rule, ...]
    implicit_cleanup: Rule | None
    scope: Scope
    warnings: tuple[Warning, ...] = ()
    skipped_count: int = 0


@dataclass(frozen=True, slots=True)
class AddressSet:
    """A set of IP networks; ``any`` matches every address."""

    networks: tuple[IPNetwork, ...] = ()
    any: bool = False

    @classmethod
    def any_address(cls) -> AddressSet:
        return cls(any=True)

    @classmethod
    def from_networks(cls, networks: Iterable[IPNetwork | str]) -> AddressSet:
        unique: dict[tuple[int, int, int], IPNetwork] = {}
        for candidate in networks:
            network = ipaddress.ip_network(candidate, strict=False)
            unique[network_sort_key(network)] = network
        return cls(networks=tuple(unique[key] for key in sorted(unique)))

    @classmethod
    def from_ip(cls, address: str) -> AddressSet:
        parsed = ipaddress.ip_address(address)
        network = ipaddress.ip_network(f"{parsed}/{parsed.max_prefixlen}", strict=False)
        return cls(networks=(network,))

    def union(self, other: AddressSet) -> AddressSet:
        if self.any or other.any:
            return AddressSet.any_address()
        return AddressSet.from_networks((*self.networks, *other.networks))

    def intersects(self, other: AddressSet) -> bool:
        if self.any or other.any:
            return True
        return any(
            left.version == right.version and left.overlaps(right)
            for left in self.networks
            for right in other.networks
        )


@dataclass(frozen=True, slots=True)
class ServiceRange:
    """A protocol/port range; ``protocol='any'`` matches everything."""

    protocol: str
    start: int | None = None
    end: int | None = None

    @classmethod
    def any_service(cls) -> ServiceRange:
        return cls(protocol="any")

    def matches(self, protocol: str, port: int | None) -> bool:
        if self.protocol == "any" or protocol == "any":
            return True
        if self.protocol != protocol:
            return False
        if protocol == "icmp":
            return True
        if port is None:
            return False
        start = self.start if self.start is not None else 0
        end = self.end if self.end is not None else 65535
        return start <= port <= end


def _canonical_rule(rule: Rule) -> dict[str, object]:
    return {
        "id": rule.id,
        "name": rule.name,
        "order": rule.order,
        "action": rule.action,
        "sources": sorted(rule.sources),
        "destinations": sorted(rule.destinations),
        "services": sorted(rule.services),
        "is_cleanup": rule.is_cleanup,
        "section": rule.section,
        "enabled": rule.enabled,
        "applicable": rule.applicable,
        "source_negate": rule.source_negate,
        "destination_negate": rule.destination_negate,
        "service_negate": rule.service_negate,
        "unsupported_constructs": sorted(code.value for code in rule.unsupported_constructs),
    }


def compute_policy_fingerprint(
    *,
    vendor: str,
    package: str | None,
    layer: str,
    gateway: str | None,
    rules: Iterable[Rule],
    implicit_cleanup: Rule | None,
) -> str:
    """Return a stable SHA-256 fingerprint of a normalized policy."""

    payload: dict[str, object] = {
        "vendor": vendor,
        "package": package,
        "layer": layer,
        "gateway": gateway,
        "rules": [
            _canonical_rule(rule) for rule in sorted(rules, key=lambda item: (item.order, item.id))
        ],
        "implicit_cleanup": (
            _canonical_rule(implicit_cleanup) if implicit_cleanup is not None else None
        ),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ObjectResolver(Protocol):
    """Resolves named Management API objects to normalized values."""

    def resolve_address(self, name: str) -> AddressSet: ...

    def resolve_service(self, name: str) -> tuple[ServiceRange, ...]: ...

    def resolve_host(self, name: str) -> HostResolution: ...


class RulebaseProvider(Protocol):
    """Provides a coherent snapshot of the ordered rulebase."""

    def snapshot(self, *, refresh: bool = False) -> RulebaseSnapshot: ...


class RulebaseBackend(ObjectResolver, RulebaseProvider, Protocol):
    """A backend that both provides a rulebase snapshot and resolves objects."""
