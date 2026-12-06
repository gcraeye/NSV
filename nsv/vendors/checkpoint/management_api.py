"""Check Point Management API adapter (read-only)."""

from __future__ import annotations

import contextlib
import ipaddress
import threading
import time
from collections.abc import Mapping
from typing import Any

from nsv.core.types import (
    AddressSet,
    HostResolution,
    RulebaseSnapshot,
    ServiceRange,
    compute_policy_fingerprint,
)
from nsv.core.warnings import make_warning
from nsv.errors import (
    AuthFailedError,
    GatewayUnreachableError,
    InvalidRequestError,
    ManagementApiError,
    ObjectNotFoundError,
    UnsupportedConstructError,
)
from nsv.models import Action, Rule, Scope, Warning, WarningCode
from nsv.vendors.checkpoint.config import ManagementApiConfig
from nsv.vendors.checkpoint.transport import (
    ApiResponse,
    JsonTransport,
    RequestsTransport,
)

_ACTION_MAP: dict[str, Action] = {
    "accept": "accept",
    "drop": "drop",
    "reject": "reject",
}

_ALLOWED_COMMANDS = frozenset(
    {
        "login",
        "logout",
        "show-access-rulebase",
        "show-access-layer",
        "show-object",
    }
)

_GATEWAY_TYPES = {
    "simplegateway",
    "simplecluster",
    "clustermember",
    "gateway",
    "checkpointgateway",
}

_ANY_TYPES = {"any", "cpminyobject", "anyobject"}

_SECTION_TYPES = {"accesssection", "rulebasesection"}

_GENERIC_INSTALL_TARGETS = {"any", "all", "policy targets"}

_PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp"}

_DETAIL_KEYS = {
    "members",
    "ipv4-address",
    "ipv6-address",
    "ip-address",
    "subnet4",
    "subnet6",
    "subnet",
    "ipv4-address-first",
    "ipv6-address-first",
    "port",
    "ip-protocol",
}


def _is_auth_error(code: str, message: str) -> bool:
    haystack = f"{code} {message}".casefold()
    return any(
        marker in haystack
        for marker in ("authentication", "authorization", "unauthorized", "permission", "login")
    )


def _is_not_found(code: str, message: str) -> bool:
    haystack = f"{code} {message}".casefold()
    return any(marker in haystack for marker in ("not_found", "not found", "does not exist"))


def _normalized_type(value: Any) -> str:
    return str(value or "").casefold().replace("-", "").replace("_", "")


def _as_bool(value: Any, *, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    return default


def _construct_present(value: Any) -> bool:
    """Return whether a construct field carries a meaningful, non-Any value."""

    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().casefold() not in {"", "any", "none"}
    if isinstance(value, Mapping):
        name = value.get("name")
        if isinstance(name, str) and name.strip().casefold() in {"any", "none", ""}:
            return len(value) > 1
        return bool(value)
    if isinstance(value, (list, tuple, set)):
        return any(_construct_present(item) for item in value)
    return bool(value)


class _ObjectDictionary:
    """Indexes ``objects-dictionary`` by UID and by name."""

    def __init__(self, raw: Any = None) -> None:
        self._by_uid: dict[str, dict[str, Any]] = {}
        self._by_name: dict[str, dict[str, Any]] = {}
        if isinstance(raw, Mapping):
            values: Any = raw.values()
        elif isinstance(raw, list):
            values = raw
        else:
            values = ()
        for item in values:
            if not isinstance(item, dict):
                continue
            uid = item.get("uid")
            if isinstance(uid, str) and uid:
                self._by_uid[uid] = item
            name = item.get("name")
            if isinstance(name, str) and name:
                self._by_name[name] = item

    def resolve(self, value: Any) -> dict[str, Any] | None:
        if isinstance(value, str):
            return self._by_uid.get(value)
        if isinstance(value, Mapping):
            uid = value.get("uid")
            if isinstance(uid, str) and uid in self._by_uid:
                merged = dict(self._by_uid[uid])
                merged.update(value)
                return merged
            return dict(value)
        return None

    def by_name(self, name: str) -> dict[str, Any] | None:
        return self._by_name.get(name)


class CheckpointManagementApi:
    """Read-only client for the Check Point Management API.

    Implements both ``RulebaseProvider`` and ``ObjectResolver`` so the pure
    verifier can evaluate flows against a coherent policy snapshot.
    """

    def __init__(
        self,
        config: ManagementApiConfig,
        *,
        transport: JsonTransport | None = None,
    ) -> None:
        self._config = config
        self._base_url = config.base_url.rstrip("/")
        self._transport: JsonTransport = transport or RequestsTransport(
            timeout=config.timeout,
            verify_tls=config.verify_tls,
        )
        self._lock = threading.RLock()
        self._sid: str | None = None
        self._snapshot: RulebaseSnapshot | None = None
        self._snapshot_at: float = 0.0
        self._dictionary = _ObjectDictionary()
        self._object_cache: dict[str, dict[str, Any]] = {}
        self._address_cache: dict[str, AddressSet] = {}
        self._service_cache: dict[str, tuple[ServiceRange, ...]] = {}

    # ------------------------------------------------------------------
    # HTTP / session handling
    # ------------------------------------------------------------------

    def login(self) -> None:
        with self._lock:
            body = self._command(
                "login",
                {"user": self._config.username, "password": self._config.password},
                authenticated=False,
            )
            sid = body.get("sid")
            if not isinstance(sid, str) or not sid:
                raise AuthFailedError("Management API login did not return a session id")
            self._sid = sid

    def _command(
        self,
        command: str,
        payload: Mapping[str, Any],
        *,
        authenticated: bool = True,
        allow_reauth: bool = True,
    ) -> dict[str, Any]:
        if command not in _ALLOWED_COMMANDS:
            raise ManagementApiError(
                f"Management API command {command!r} is not allowed by the read-only adapter"
            )

        if authenticated and self._sid is None:
            self.login()

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if authenticated:
            if self._sid is None:
                raise AuthFailedError("No Management API session is available")
            headers["X-chkp-sid"] = self._sid

        response = self._transport.post(
            f"{self._base_url}/web_api/{command}",
            payload,
            headers,
        )

        if authenticated and allow_reauth and response.status in (401, 403):
            self._sid = None
            self.login()
            return self._command(
                command,
                payload,
                authenticated=authenticated,
                allow_reauth=False,
            )

        return self._handle_response(command, response)

    def _handle_response(self, command: str, response: ApiResponse) -> dict[str, Any]:
        body = response.body
        status = response.status
        message = str(
            body.get("message")
            or response.text
            or f"Management API command {command!r} failed with HTTP {status}"
        )
        code = str(body.get("code") or "")
        api_error = status >= 400 or ("code" in body and "message" in body)
        if not api_error:
            return body

        if status in (401, 403) or _is_auth_error(code, message):
            raise AuthFailedError(message)
        if status == 404 or _is_not_found(code, message):
            raise ObjectNotFoundError(message)
        if status >= 500:
            raise GatewayUnreachableError(message)
        raise ManagementApiError(
            message,
            details={"command": command, "status": status, "code": code},
        )

    def close(self) -> None:
        with self._lock:
            if self._sid is not None:
                with contextlib.suppress(Exception):
                    self._command("logout", {})
                self._sid = None
            close = getattr(self._transport, "close", None)
            if callable(close):
                close()

    # ------------------------------------------------------------------
    # Snapshot retrieval
    # ------------------------------------------------------------------

    def snapshot(self, *, refresh: bool = False) -> RulebaseSnapshot:
        with self._lock:
            now = time.monotonic()
            if (
                not refresh
                and self._snapshot is not None
                and self._config.cache_ttl > 0
                and now - self._snapshot_at < self._config.cache_ttl
            ):
                return self._snapshot

            snapshot = self._load_snapshot()
            self._snapshot = snapshot
            self._snapshot_at = time.monotonic()
            return snapshot

    def _load_snapshot(self) -> RulebaseSnapshot:
        self._object_cache.clear()
        self._address_cache.clear()
        self._service_cache.clear()
        self._dictionary = _ObjectDictionary()

        entries, dictionary = self._fetch_rulebase()
        self._dictionary = dictionary

        rules: list[Rule] = []
        skipped = 0
        for entry in entries:
            skipped += self._append_entry(entry, rules, section=None)

        implicit_cleanup: Rule | None = None
        if not any(rule.is_cleanup for rule in rules):
            implicit_cleanup = self._load_implicit_cleanup(order=len(rules))

        scope = self._build_scope(rules, implicit_cleanup)
        warnings = self._snapshot_warnings(rules, implicit_cleanup)
        return RulebaseSnapshot(
            rules=tuple(rules),
            implicit_cleanup=implicit_cleanup,
            scope=scope,
            warnings=warnings,
            skipped_count=skipped,
        )

    def _fetch_rulebase(self) -> tuple[list[Any], _ObjectDictionary]:
        entries: list[Any] = []
        dictionary_values: list[Any] = []
        offset = 0

        while True:
            payload: dict[str, Any] = {
                "name": self._config.layer,
                "details-level": "standard",
                "limit": self._config.page_size,
                "offset": offset,
                "use-object-dictionary": True,
            }
            if self._config.package is not None:
                payload["package"] = self._config.package

            body = self._command("show-access-rulebase", payload)
            page = body.get("rulebase")
            if not isinstance(page, list):
                raise ManagementApiError("Management API response did not include a rulebase list")
            entries.extend(page)
            dictionary_values.extend(_dictionary_values(body.get("objects-dictionary")))

            total = body.get("total")
            if not isinstance(total, int) or total < 0:
                raise ManagementApiError("Management API response did not include a valid total")
            if total == 0:
                if page:
                    raise ManagementApiError(
                        "Management API announced an empty rulebase but returned entries"
                    )
                break

            to = body.get("to")
            next_offset = to if isinstance(to, int) and to >= offset else offset + len(page)
            if next_offset <= offset:
                raise ManagementApiError("Management API pagination did not advance")
            offset = next_offset
            if offset >= total:
                break
            if not page:
                raise ManagementApiError(
                    "Management API returned an empty page before the announced total"
                )

        if offset < total:
            raise ManagementApiError(
                f"Management API returned a truncated rulebase ({offset} of {total} entries)"
            )

        return entries, _ObjectDictionary(dictionary_values)

    def _build_scope(
        self,
        rules: list[Rule],
        implicit_cleanup: Rule | None,
    ) -> Scope:
        fingerprint = compute_policy_fingerprint(
            vendor="checkpoint",
            package=self._config.package,
            layer=self._config.layer,
            gateway=self._config.gateway,
            rules=rules,
            implicit_cleanup=implicit_cleanup,
        )
        return Scope(
            vendor="checkpoint",
            package=self._config.package,
            layer=self._config.layer,
            gateway=self._config.gateway,
            source="management",
            policy_fingerprint=fingerprint,
        )

    def _snapshot_warnings(
        self,
        rules: list[Rule],
        implicit_cleanup: Rule | None,
    ) -> tuple[Warning, ...]:
        warnings: list[Warning] = []
        for rule in rules:
            for code in sorted(set(rule.unsupported_constructs), key=lambda item: item.value):
                warnings.append(make_warning(rule, code))
        if implicit_cleanup is not None:
            for code in sorted(
                set(implicit_cleanup.unsupported_constructs),
                key=lambda item: item.value,
            ):
                warnings.append(make_warning(implicit_cleanup, code))
        return tuple(warnings)

    # ------------------------------------------------------------------
    # Rulebase parsing
    # ------------------------------------------------------------------

    def _append_entry(
        self,
        entry: Any,
        rules: list[Rule],
        *,
        section: str | None,
    ) -> int:
        if not isinstance(entry, dict):
            rules.append(
                self._placeholder(
                    order=len(rules),
                    raw=None,
                    code=WarningCode.MALFORMED_RULE,
                )
            )
            return 1

        nested = entry.get("rulebase")
        entry_type = _normalized_type(entry.get("type"))
        if isinstance(nested, list) or entry_type in _SECTION_TYPES:
            if not isinstance(nested, list):
                raise ManagementApiError("Management API returned an invalid section")
            section_name = str(entry.get("name") or section or "") or section
            skipped = 0
            for child in nested:
                skipped += self._append_entry(child, rules, section=section_name)
            return skipped

        if "action" in entry and any(key in entry for key in ("source", "destination", "service")):
            rules.append(self._parse_rule(entry, order=len(rules), section=section))
            return 0

        rules.append(
            self._placeholder(
                order=len(rules),
                raw=entry,
                code=WarningCode.UNSUPPORTED_RULE_ENTRY,
            )
        )
        return 1

    def _placeholder(
        self,
        *,
        order: int,
        raw: Any,
        code: WarningCode,
    ) -> Rule:
        rule_id = f"unsupported-{order + 1}"
        name = "Malformed rule" if code is WarningCode.MALFORMED_RULE else "Unsupported rule entry"
        if isinstance(raw, Mapping):
            candidate = raw.get("uid") or raw.get("name")
            if isinstance(candidate, str) and candidate:
                rule_id = candidate
            raw_name = raw.get("name")
            if isinstance(raw_name, str) and raw_name:
                name = raw_name
        return Rule(
            id=rule_id,
            name=name,
            order=order,
            action=None,
            section=None,
            unsupported_constructs=(code,),
        )

    def _parse_rule(
        self,
        entry: Mapping[str, Any],
        *,
        order: int,
        section: str | None,
    ) -> Rule:
        unsupported: list[WarningCode] = []

        rule_id = _string(entry.get("uid")) or f"rule-{order + 1}"
        name = _string(entry.get("name")) or rule_id

        if _construct_present(entry.get("time")):
            unsupported.append(WarningCode.UNSUPPORTED_TIME)
        if _construct_present(entry.get("vpn")):
            unsupported.append(WarningCode.UNSUPPORTED_VPN)

        applicable, install_unknown = self._install_on(entry.get("install-on"))
        if install_unknown:
            unsupported.append(WarningCode.UNSUPPORTED_INSTALL_ON)

        if _construct_present(entry.get("content")):
            unsupported.append(WarningCode.UNSUPPORTED_CONTENT)
        if _construct_present(entry.get("inline-layer")):
            unsupported.append(WarningCode.UNSUPPORTED_INLINE_LAYER)
        if _construct_present(entry.get("user-check")):
            unsupported.append(WarningCode.UNSUPPORTED_USER_CHECK)

        action_name = self._object_field_name(entry.get("action"))
        action = _ACTION_MAP.get(action_name.casefold()) if action_name else None
        if action is None:
            unsupported.append(WarningCode.UNSUPPORTED_ACTION)

        sources, sources_bad = self._object_refs(entry.get("source"))
        destinations, destinations_bad = self._object_refs(entry.get("destination"))
        services, services_bad = self._object_refs(entry.get("service"))
        if sources_bad or destinations_bad or services_bad:
            unsupported.append(WarningCode.MALFORMED_RULE)

        is_cleanup = self._is_cleanup(entry, name)
        return Rule(
            id=rule_id,
            name=name,
            order=order,
            action=action,
            sources=sources,
            destinations=destinations,
            services=services,
            is_cleanup=is_cleanup,
            section=section,
            enabled=_as_bool(entry.get("enabled"), default=True),
            applicable=applicable,
            source_negate=_as_bool(entry.get("source-negate"), default=False),
            destination_negate=_as_bool(
                entry.get("destination-negate"),
                default=False,
            ),
            service_negate=_as_bool(entry.get("service-negate"), default=False),
            unsupported_constructs=tuple(dict.fromkeys(unsupported)),
        )

    def _object_refs(self, value: Any) -> tuple[tuple[str, ...], bool]:
        if value is None:
            return (), False
        if isinstance(value, str):
            items: list[Any] = [value]
        elif isinstance(value, list):
            items = value
        else:
            return (), True

        references: list[str] = []
        malformed = False
        for item in items:
            name = self._reference_name(item)
            if name is None:
                malformed = True
            else:
                references.append(name)
        return tuple(references), malformed

    def _reference_name(self, value: Any) -> str | None:
        obj = self._dictionary.resolve(value)
        if obj is not None:
            name = _string(obj.get("name"))
            if name is not None:
                if self._has_object_details(obj):
                    self._object_cache.setdefault(name, obj)
                return name
        if isinstance(value, str) and value:
            return value
        if isinstance(value, Mapping):
            name = _string(value.get("name"))
            if name is not None and self._has_object_details(value):
                self._object_cache.setdefault(name, dict(value))
            return name
        return None

    def _object_field_name(self, value: Any) -> str | None:
        obj = self._dictionary.resolve(value)
        if obj is not None:
            name = _string(obj.get("name"))
            if name is not None:
                return name
        if isinstance(value, str) and value:
            return value
        return None

    def _install_on(self, value: Any) -> tuple[bool, bool]:
        if value is None:
            return True, False

        targets, malformed = self._install_targets(value)
        if malformed:
            return True, True
        if not targets:
            return True, False
        if any(target.casefold() in _GENERIC_INSTALL_TARGETS for target in targets):
            return True, False

        gateway = self._config.gateway
        if gateway is None:
            return True, True
        normalized = gateway.casefold()
        return any(target.casefold() == normalized for target in targets), False

    def _install_targets(self, value: Any) -> tuple[list[str], bool]:
        if isinstance(value, str):
            items: list[Any] = [value]
        elif isinstance(value, list):
            items = value
        else:
            return [], True

        targets: list[str] = []
        malformed = False
        for item in items:
            obj = self._dictionary.resolve(item)
            if obj is not None:
                for key in ("name", "uid"):
                    candidate = _string(obj.get(key))
                    if candidate is not None:
                        targets.append(candidate)
            elif isinstance(item, str) and item:
                targets.append(item)
            else:
                malformed = True
        return targets, malformed

    @staticmethod
    def _is_cleanup(entry: Mapping[str, Any], name: str) -> bool:
        if entry.get("is-cleanup") is True:
            return True
        if _normalized_type(entry.get("type")) == "cleanuprule":
            return True
        normalized = name.strip().casefold()
        return normalized in {"cleanup", "cleanup rule"} or normalized.startswith("cleanup ")

    def _load_implicit_cleanup(self, *, order: int) -> Rule:
        body = self._command(
            "show-access-layer",
            {"name": self._config.layer, "details-level": "standard"},
        )
        layer: Mapping[str, Any] = body
        candidate = body.get("layer")
        if isinstance(candidate, Mapping):
            layer = candidate

        action_name = self._object_field_name(layer.get("implicit-cleanup-action"))
        action = _ACTION_MAP.get(action_name.casefold()) if action_name else None
        unsupported: tuple[WarningCode, ...] = (
            () if action is not None else (WarningCode.UNSUPPORTED_CLEANUP,)
        )
        return Rule(
            id="implicit-cleanup",
            name="Implicit cleanup",
            order=order,
            action=action,
            is_cleanup=True,
            unsupported_constructs=unsupported,
        )

    # ------------------------------------------------------------------
    # Object resolution
    # ------------------------------------------------------------------

    def resolve_host(self, name: str) -> HostResolution:
        with self._lock:
            obj = self._lookup_object(name)
            normalized = _normalized_type(obj.get("type"))
            if name.strip().casefold() == "any" or normalized in _ANY_TYPES:
                raise InvalidRequestError("Any is not a verifiable host")
            if normalized != "host":
                raise InvalidRequestError(f"Object {name!r} is not a host object")

            address = obj.get("ipv4-address") or obj.get("ipv6-address") or obj.get("ip-address")
            if not isinstance(address, str):
                raise InvalidRequestError(f"Host {name!r} does not define a single IP address")
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError as exc:
                raise InvalidRequestError(f"Host {name!r} defines an invalid IP address") from exc
            return HostResolution(address=parsed, object_name=name)

    def resolve_address(self, name: str) -> AddressSet:
        with self._lock:
            cached = self._address_cache.get(name)
            if cached is not None:
                return cached
            obj = self._lookup_object(name)
            resolved = self._object_address_set(obj, seen=set())
            self._address_cache[name] = resolved
            return resolved

    def resolve_service(self, name: str) -> tuple[ServiceRange, ...]:
        with self._lock:
            cached = self._service_cache.get(name)
            if cached is not None:
                return cached
            obj = self._lookup_object(name)
            resolved = self._object_services(obj, seen=set())
            if not resolved:
                raise ObjectNotFoundError(f"Service {name!r} does not define any port range")
            self._service_cache[name] = resolved
            return resolved

    def _lookup_object(self, name: str) -> dict[str, Any]:
        cached = self._object_cache.get(name)
        if cached is not None:
            return cached

        if name.strip().casefold() == "any":
            any_object = {"name": "Any", "type": "CpmiAnyObject"}
            self._object_cache[name] = any_object
            return any_object

        candidate = self._dictionary.by_name(name)
        if candidate is not None and self._has_object_details(candidate):
            self._object_cache[name] = candidate
            return candidate

        resolved = self._dictionary.resolve(name)
        if resolved is not None and self._has_object_details(resolved):
            resolved_name = _string(resolved.get("name"))
            if resolved_name is not None:
                self._object_cache[resolved_name] = resolved
            self._object_cache[name] = resolved
            return resolved

        body = self._command(
            "show-object",
            {"name": name, "details-level": "full"},
        )
        obj = body.get("object")
        if not isinstance(obj, dict):
            raise ObjectNotFoundError(f"Object {name!r} was not found")
        self._object_cache[name] = obj
        resolved_name = _string(obj.get("name"))
        if resolved_name is not None:
            self._object_cache.setdefault(resolved_name, obj)
        return obj

    def _member_object(self, member: Any) -> dict[str, Any]:
        obj = self._dictionary.resolve(member)
        if obj is None:
            if isinstance(member, Mapping):
                obj = dict(member)
            elif isinstance(member, str) and member:
                return self._lookup_object(member)
            else:
                raise UnsupportedConstructError("Management API returned an invalid object member")
        if not self._has_object_details(obj):
            name = _string(obj.get("name"))
            if name is not None:
                return self._lookup_object(name)
            raise UnsupportedConstructError(
                "Management API returned an object member without details"
            )
        return obj

    @staticmethod
    def _has_object_details(obj: Mapping[str, Any]) -> bool:
        return any(key in obj for key in _DETAIL_KEYS)

    def _object_address_set(
        self,
        obj: Mapping[str, Any],
        *,
        seen: set[str],
    ) -> AddressSet:
        name = str(obj.get("name") or "")
        obj_type = str(obj.get("type") or "")
        normalized = _normalized_type(obj_type)
        key = str(obj.get("uid") or name or normalized)
        if key in seen:
            raise ManagementApiError(f"Cyclic group reference detected at {name!r}")

        if name.strip().casefold() == "any" or normalized in _ANY_TYPES:
            return AddressSet.any_address()

        if normalized in {"group", "networkgroup"}:
            members = obj.get("members")
            if not isinstance(members, list):
                raise UnsupportedConstructError(f"Group {name!r} does not contain a members list")
            next_seen = seen | {key}
            result = AddressSet()
            for member in members:
                child = self._member_object(member)
                result = result.union(self._object_address_set(child, seen=next_seen))
            return result

        if normalized == "host":
            address = obj.get("ipv4-address") or obj.get("ipv6-address") or obj.get("ip-address")
            if isinstance(address, str):
                return AddressSet.from_ip(address)
            raise UnsupportedConstructError(f"Host {name!r} does not define an IP address")

        if normalized == "network":
            return AddressSet.from_networks((self._network_from_object(obj),))

        if normalized == "addressrange":
            return AddressSet.from_networks(self._networks_from_range(obj))

        if normalized in _GATEWAY_TYPES:
            address = obj.get("ipv4-address") or obj.get("ipv6-address")
            if isinstance(address, str):
                return AddressSet.from_ip(address)
            raise UnsupportedConstructError(f"Gateway {name!r} does not define an IP address")

        raise UnsupportedConstructError(
            f"Unsupported address object type {obj_type!r} for {name!r}",
            warning_code=WarningCode.UNSUPPORTED_OBJECT.value,
            construct=obj_type or None,
        )

    @staticmethod
    def _network_from_object(obj: Mapping[str, Any]) -> str:
        if "subnet4" in obj:
            subnet = str(obj["subnet4"])
            mask = obj.get("mask-length4", obj.get("subnet-mask"))
        elif "subnet6" in obj:
            subnet = str(obj["subnet6"])
            mask = obj.get("mask-length6", obj.get("subnet-mask"))
        else:
            subnet = str(obj.get("subnet") or "")
            mask = obj.get("mask-length", obj.get("subnet-mask"))

        if not subnet or mask is None:
            raise UnsupportedConstructError(f"Network {obj.get('name')!r} has no subnet or mask")
        return f"{subnet}/{mask}"

    @staticmethod
    def _networks_from_range(
        obj: Mapping[str, Any],
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        first = obj.get("ipv4-address-first") or obj.get("ipv6-address-first")
        last = obj.get("ipv4-address-last") or obj.get("ipv6-address-last")
        if not isinstance(first, str) or not isinstance(last, str):
            raise UnsupportedConstructError(f"Range {obj.get('name')!r} is incomplete")
        start = ipaddress.ip_address(first)
        end = ipaddress.ip_address(last)
        if start.version != end.version or int(start) > int(end):
            raise UnsupportedConstructError(f"Range {obj.get('name')!r} has invalid bounds")
        return list(ipaddress.summarize_address_range(start, end))

    def _object_services(
        self,
        obj: Mapping[str, Any],
        *,
        seen: set[str],
    ) -> tuple[ServiceRange, ...]:
        name = str(obj.get("name") or "")
        obj_type = str(obj.get("type") or "")
        normalized = _normalized_type(obj_type)
        key = str(obj.get("uid") or name or normalized)
        if key in seen:
            raise ManagementApiError(f"Cyclic service group reference detected at {name!r}")

        if name.strip().casefold() == "any" or normalized in _ANY_TYPES:
            return (ServiceRange.any_service(),)

        if normalized in {"servicegroup", "servicegroupobject"}:
            members = obj.get("members")
            if not isinstance(members, list):
                raise UnsupportedConstructError(f"Service group {name!r} has no members list")
            next_seen = seen | {key}
            services: list[ServiceRange] = []
            for member in members:
                child = self._member_object(member)
                services.extend(self._object_services(child, seen=next_seen))
            return _dedupe_services(services)

        if normalized in {"servicetcp", "serviceudp"}:
            protocol = "tcp" if normalized == "servicetcp" else "udp"
            return (self._parse_port_range(obj, protocol),)

        if normalized in {"serviceicmp", "serviceicmp6"}:
            return (ServiceRange(protocol="icmp"),)

        if normalized in {"serviceother", "service"}:
            raw_protocol = (
                str(obj.get("ip-protocol") or obj.get("protocol") or "").strip().casefold()
            )
            protocol = _PROTOCOL_NUMBERS.get(raw_protocol, raw_protocol)
            if protocol in {"tcp", "udp"}:
                return (self._parse_port_range(obj, protocol),)
            if protocol == "icmp":
                return (ServiceRange(protocol="icmp"),)
            if protocol in {"any", "none"}:
                return (ServiceRange.any_service(),)
            if protocol in {"", "other"}:
                raise UnsupportedConstructError(
                    f"Service {name!r} uses an unsupported protocol",
                    warning_code=WarningCode.UNSUPPORTED_PROTOCOL.value,
                    construct=raw_protocol or None,
                )
            return (ServiceRange(protocol=protocol),)

        raise UnsupportedConstructError(
            f"Unsupported service object type {obj_type!r} for {name!r}",
            warning_code=WarningCode.UNSUPPORTED_OBJECT.value,
            construct=obj_type or None,
        )

    @staticmethod
    def _parse_port_range(obj: Mapping[str, Any], protocol: str) -> ServiceRange:
        raw = obj.get("port")
        if raw is None:
            return ServiceRange(protocol=protocol, start=1, end=65535)
        if isinstance(raw, int):
            start = end = raw
        elif isinstance(raw, str):
            parts = raw.strip().split("-")
            try:
                if len(parts) == 1:
                    start = end = int(parts[0])
                elif len(parts) == 2:
                    start, end = int(parts[0]), int(parts[1])
                else:
                    raise ValueError
            except ValueError as exc:
                raise UnsupportedConstructError(
                    f"Invalid port range {raw!r} for {obj.get('name')!r}"
                ) from exc
        else:
            raise UnsupportedConstructError(f"Invalid port value {raw!r} for {obj.get('name')!r}")

        if not (1 <= start <= end <= 65535):
            raise UnsupportedConstructError(f"Invalid port range {raw!r} for {obj.get('name')!r}")
        return ServiceRange(protocol=protocol, start=start, end=end)


def _string(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _dictionary_values(raw: Any) -> list[Any]:
    if isinstance(raw, Mapping):
        return list(raw.values())
    if isinstance(raw, list):
        return list(raw)
    return []


def _dedupe_services(services: list[ServiceRange]) -> tuple[ServiceRange, ...]:
    unique: dict[tuple[str, int | None, int | None], ServiceRange] = {}
    for service in services:
        unique[(service.protocol, service.start, service.end)] = service
    return tuple(
        unique[key]
        for key in sorted(
            unique,
            key=lambda item: (
                item[0],
                -1 if item[1] is None else item[1],
                -1 if item[2] is None else item[2],
            ),
        )
    )
