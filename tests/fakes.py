"""Test doubles and builders shared by the test suite."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence

from nsv.core.types import (
    AddressSet,
    HostResolution,
    RulebaseSnapshot,
    ServiceRange,
    compute_policy_fingerprint,
)
from nsv.errors import InvalidRequestError, ObjectNotFoundError, UnsupportedConstructError
from nsv.models import Action, Rule, Scope, Warning, WarningCode


def addresses(*cidrs: str) -> AddressSet:
    return AddressSet.from_networks(cidrs)


def service(protocol: str, start: int, end: int | None = None) -> ServiceRange:
    return ServiceRange(protocol=protocol, start=start, end=end if end is not None else start)


def make_rule(
    *,
    rule_id: str,
    order: int,
    action: Action | None = "accept",
    sources: Sequence[str] = (),
    destinations: Sequence[str] = (),
    services: Sequence[str] = (),
    name: str | None = None,
    is_cleanup: bool = False,
    section: str | None = None,
    enabled: bool = True,
    applicable: bool = True,
    source_negate: bool = False,
    destination_negate: bool = False,
    service_negate: bool = False,
    unsupported_constructs: Sequence[WarningCode] = (),
) -> Rule:
    return Rule(
        id=rule_id,
        name=name or rule_id,
        order=order,
        action=action,
        sources=tuple(sources),
        destinations=tuple(destinations),
        services=tuple(services),
        is_cleanup=is_cleanup,
        section=section,
        enabled=enabled,
        applicable=applicable,
        source_negate=source_negate,
        destination_negate=destination_negate,
        service_negate=service_negate,
        unsupported_constructs=tuple(unsupported_constructs),
    )


def make_scope(
    rules: Sequence[Rule],
    implicit_cleanup: Rule | None,
    *,
    package: str | None = "Standard",
    layer: str = "Network",
    gateway: str | None = None,
) -> Scope:
    fingerprint = compute_policy_fingerprint(
        vendor="checkpoint",
        package=package,
        layer=layer,
        gateway=gateway,
        rules=rules,
        implicit_cleanup=implicit_cleanup,
    )
    return Scope(
        vendor="checkpoint",
        package=package,
        layer=layer,
        gateway=gateway,
        source="management",
        policy_fingerprint=fingerprint,
    )


class FakeBackend:
    """In-memory backend that records resolution calls."""

    def __init__(
        self,
        rules: Sequence[Rule],
        *,
        implicit_cleanup: Rule | None = None,
        address_objects: Mapping[str, AddressSet] | None = None,
        service_objects: Mapping[str, tuple[ServiceRange, ...]] | None = None,
        host_objects: Mapping[str, str] | None = None,
        unsupported_addresses: Sequence[str] = (),
        unsupported_services: Sequence[str] = (),
        unsupported_protocols: Sequence[str] = (),
        scope: Scope | None = None,
        warnings: Sequence[Warning] = (),
        skipped_count: int = 0,
    ) -> None:
        self._rules = tuple(rules)
        self._implicit_cleanup = implicit_cleanup
        self._addresses = dict(address_objects or {})
        self._services = dict(service_objects or {})
        self._hosts = dict(host_objects or {})
        self._unsupported_addresses = set(unsupported_addresses)
        self._unsupported_services = set(unsupported_services)
        self._unsupported_protocols = set(unsupported_protocols)
        self._warnings = tuple(warnings)
        self._skipped_count = skipped_count
        self._scope = scope or make_scope(self._rules, implicit_cleanup)
        self.address_calls: list[str] = []
        self.service_calls: list[str] = []
        self.host_calls: list[str] = []
        self.snapshot_calls: list[bool] = []

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    @property
    def implicit_cleanup(self) -> Rule | None:
        return self._implicit_cleanup

    def snapshot(self, *, refresh: bool = False) -> RulebaseSnapshot:
        self.snapshot_calls.append(refresh)
        return RulebaseSnapshot(
            rules=self._rules,
            implicit_cleanup=self._implicit_cleanup,
            scope=self._scope,
            warnings=self._warnings,
            skipped_count=self._skipped_count,
        )

    def resolve_host(self, name: str) -> HostResolution:
        self.host_calls.append(name)
        known = self._hosts.get(name)
        if known is not None:
            return HostResolution(address=ipaddress.ip_address(known), object_name=name)

        resolved = self.resolve_address(name)
        if (
            not resolved.any
            and len(resolved.networks) == 1
            and resolved.networks[0].prefixlen == resolved.networks[0].max_prefixlen
        ):
            return HostResolution(
                address=resolved.networks[0].network_address,
                object_name=name,
            )
        raise InvalidRequestError(f"Object {name!r} is not a single-IP host object")

    def resolve_address(self, name: str) -> AddressSet:
        self.address_calls.append(name)
        if name in self._unsupported_addresses:
            raise UnsupportedConstructError(
                f"Unsupported object {name!r}",
                warning_code=WarningCode.UNSUPPORTED_OBJECT.value,
            )
        try:
            return self._addresses[name]
        except KeyError as exc:
            raise ObjectNotFoundError(f"Object {name!r} was not found") from exc

    def resolve_service(self, name: str) -> tuple[ServiceRange, ...]:
        self.service_calls.append(name)
        if name in self._unsupported_protocols:
            raise UnsupportedConstructError(
                f"Unsupported protocol for {name!r}",
                warning_code=WarningCode.UNSUPPORTED_PROTOCOL.value,
            )
        if name in self._unsupported_services:
            raise UnsupportedConstructError(
                f"Unsupported service {name!r}",
                warning_code=WarningCode.UNSUPPORTED_OBJECT.value,
            )
        try:
            return self._services[name]
        except KeyError as exc:
            raise ObjectNotFoundError(f"Service {name!r} was not found") from exc


def implicit_drop(order: int = 999) -> Rule:
    return make_rule(
        rule_id="implicit-cleanup",
        name="Implicit cleanup",
        order=order,
        action="drop",
        is_cleanup=True,
    )
