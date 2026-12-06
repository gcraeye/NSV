"""Tests for the Check Point Management API client: snapshots, auth, errors."""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import pytest
import requests

import nsv.vendors.checkpoint.management_api as management_api
from nsv.errors import (
    AuthFailedError,
    GatewayUnreachableError,
    ManagementApiError,
    ObjectNotFoundError,
)
from nsv.models import WarningCode
from nsv.vendors.checkpoint.config import ManagementApiConfig
from nsv.vendors.checkpoint.management_api import CheckpointManagementApi
from nsv.vendors.checkpoint.transport import ApiResponse, RequestsTransport

FIXTURES = Path(__file__).parent / "fixtures"


class QueueTransport:
    def __init__(self, responses: Iterable[ApiResponse]) -> None:
        self._responses = deque(responses)
        self.calls: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    def post(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> ApiResponse:
        self.calls.append((url, dict(payload), dict(headers)))
        if not self._responses:
            raise AssertionError(f"Unexpected Management API call: {url}")
        return self._responses.popleft()


class FakeClock:
    """Mutable monotonic clock so TTL tests never sleep."""

    def __init__(self, start: float = 0.0) -> None:
        self._now = start

    def monotonic(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


def config(
    *,
    layer: str = "Network",
    package: str | None = "Standard",
    gateway: str | None = None,
    cache_ttl: float = 60.0,
) -> ManagementApiConfig:
    return ManagementApiConfig(
        base_url="https://mgmt.example.invalid",
        username="readonly",
        password="secret",
        layer=layer,
        package=package,
        gateway=gateway,
        cache_ttl=cache_ttl,
    )


def login(sid: str = "sid-1") -> ApiResponse:
    return ApiResponse(status=200, body={"sid": sid})


def rulebase(
    entries: list[Any],
    total: int | None = None,
    *,
    from_: int = 1,
    to: int | None = None,
    objects_dictionary: dict[str, Any] | None = None,
) -> ApiResponse:
    count = len(entries) if total is None else total
    body: dict[str, Any] = {
        "total": count,
        "from": from_,
        "to": (from_ + len(entries) - 1) if to is None else to,
        "rulebase": entries,
    }
    if objects_dictionary is not None:
        body["objects-dictionary"] = objects_dictionary
    return ApiResponse(status=200, body=body)


def layer(action: str | None = "Drop") -> ApiResponse:
    body: dict[str, Any] = {
        "uid": "layer-1",
        "name": "Network",
        "type": "access-layer",
    }
    if action is not None:
        body["implicit-cleanup-action"] = {"name": action, "type": "RulebaseAction"}
    return ApiResponse(status=200, body=body)


def rule_entry(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "type": "access-rule",
        "uid": "rule-1",
        "name": "Allow web",
        "action": {"name": "Accept"},
        "source": [{"name": "Any"}],
        "destination": [{"name": "web-servers"}],
        "service": [{"name": "https"}],
        "install-on": [{"name": "Policy Targets"}],
        "enabled": True,
        "source-negate": False,
        "destination-negate": False,
        "service-negate": False,
    }
    entry.update(overrides)
    return entry


def cleanup_entry(**overrides: Any) -> dict[str, Any]:
    entry = rule_entry(
        uid="cleanup-1",
        name="Cleanup rule",
        action={"name": "Drop"},
        source=[{"name": "Any"}],
        destination=[{"name": "Any"}],
        service=[{"name": "Any"}],
    )
    entry.update(overrides)
    return entry


def test_snapshot_logs_in_and_parses_sections() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase(
                [
                    {
                        "type": "access-section",
                        "name": "Web",
                        "rulebase": [rule_entry()],
                    },
                    cleanup_entry(),
                ]
            ),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert [rule.id for rule in snapshot.rules] == ["rule-1", "cleanup-1"]
    assert snapshot.rules[0].action == "accept"
    assert snapshot.rules[0].sources == ("Any",)
    assert snapshot.rules[0].section == "Web"
    assert snapshot.rules[1].is_cleanup is True
    assert snapshot.rules[1].order == 1
    assert snapshot.implicit_cleanup is None
    assert snapshot.scope.layer == "Network"
    assert snapshot.scope.package == "Standard"
    assert snapshot.scope.source == "management"
    assert len(snapshot.scope.policy_fingerprint) == 64
    assert snapshot.skipped_count == 0
    assert snapshot.warnings == ()
    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
    ]
    payload = transport.calls[1][1]
    assert payload["name"] == "Network"
    assert payload["package"] == "Standard"
    assert payload["use-object-dictionary"] is True


def test_snapshot_omits_package_when_not_configured() -> None:
    transport = QueueTransport([login(), rulebase([cleanup_entry()])])
    client = CheckpointManagementApi(config(package=None), transport=transport)

    client.snapshot()

    assert "package" not in transport.calls[1][1]


def test_snapshot_paginates() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([rule_entry(uid="r1")], total=2, from_=1, to=1),
            rulebase([rule_entry(uid="r2")], total=2, from_=2, to=2),
            layer("Drop"),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert [rule.id for rule in snapshot.rules] == ["r1", "r2"]
    assert transport.calls[1][1]["offset"] == 0
    assert transport.calls[2][1]["offset"] == 1


def test_truncated_rulebase_raises() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([rule_entry(uid="r1")], total=2, from_=1, to=1),
            ApiResponse(status=200, body={"total": 2, "rulebase": []}),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ManagementApiError, match="pagination"):
        client.snapshot()


def test_missing_rulebase_list_raises() -> None:
    transport = QueueTransport([login(), ApiResponse(status=200, body={"total": 1})])
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ManagementApiError, match="rulebase list"):
        client.snapshot()


def test_invalid_total_raises() -> None:
    transport = QueueTransport(
        [login(), ApiResponse(status=200, body={"total": "1", "rulebase": []})]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ManagementApiError, match="total"):
        client.snapshot()


def test_empty_rulebase_with_implicit_cleanup() -> None:
    transport = QueueTransport([login(), rulebase([], total=0), layer("Drop")])
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.rules == ()
    assert snapshot.implicit_cleanup is not None
    assert snapshot.implicit_cleanup.id == "implicit-cleanup"
    assert snapshot.implicit_cleanup.action == "drop"
    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
        "show-access-layer",
    ]


def test_implicit_cleanup_unknown_action_is_degraded() -> None:
    transport = QueueTransport([login(), rulebase([], total=0), layer("Ask")])
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.implicit_cleanup is not None
    assert snapshot.implicit_cleanup.action is None
    assert snapshot.implicit_cleanup.unsupported_constructs == (WarningCode.UNSUPPORTED_CLEANUP,)
    assert [warning.code for warning in snapshot.warnings] == [WarningCode.UNSUPPORTED_CLEANUP]


def test_snapshot_is_cached_and_refresh_bypasses_it() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([cleanup_entry(uid="r1")]),
            rulebase([cleanup_entry(uid="r2")]),
        ]
    )
    client = CheckpointManagementApi(config(cache_ttl=60), transport=transport)

    first = client.snapshot()
    second = client.snapshot()
    refreshed = client.snapshot(refresh=True)

    assert first is second
    assert [rule.id for rule in refreshed.rules] == ["r2"]
    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
        "show-access-rulebase",
    ]


def test_zero_ttl_reloads_each_time() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([cleanup_entry(uid="r1")]),
            rulebase([cleanup_entry(uid="r2")]),
        ]
    )
    client = CheckpointManagementApi(config(cache_ttl=0), transport=transport)

    first = client.snapshot()
    second = client.snapshot()

    assert first is not second
    assert [rule.id for rule in second.rules] == ["r2"]
    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
        "show-access-rulebase",
    ]


def test_snapshot_expires_after_cache_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(management_api, "time", clock)
    transport = QueueTransport(
        [
            login(),
            rulebase([cleanup_entry(uid="r1")]),
            rulebase([cleanup_entry(uid="r2")]),
        ]
    )
    client = CheckpointManagementApi(config(cache_ttl=10), transport=transport)

    first = client.snapshot()
    clock.advance(9.9)
    still_cached = client.snapshot()
    clock.advance(0.2)
    expired = client.snapshot()

    assert still_cached is first
    assert expired is not first
    assert [rule.id for rule in expired.rules] == ["r2"]
    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
        "show-access-rulebase",
    ]


def test_expired_session_triggers_one_relogin() -> None:
    transport = QueueTransport(
        [
            login("sid-1"),
            ApiResponse(status=401, body={"message": "Session expired"}),
            login("sid-2"),
            rulebase([cleanup_entry()]),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    client.snapshot()

    assert [call[2].get("X-chkp-sid") for call in transport.calls] == [
        None,
        "sid-1",
        None,
        "sid-2",
    ]


def test_reauthentication_gives_up_after_one_retry() -> None:
    transport = QueueTransport(
        [
            login("sid-1"),
            ApiResponse(status=401, body={"message": "Session expired"}),
            login("sid-2"),
            ApiResponse(status=401, body={"message": "Session expired"}),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(AuthFailedError, match="Session expired"):
        client.snapshot()

    assert [call[0].rsplit("/", 1)[-1] for call in transport.calls] == [
        "login",
        "show-access-rulebase",
        "login",
        "show-access-rulebase",
    ]


def test_login_failure_raises_auth_failed() -> None:
    transport = QueueTransport([ApiResponse(status=401, body={"message": "Invalid credentials"})])
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(AuthFailedError, match="Invalid credentials"):
        client.snapshot()


def test_object_not_found_from_show_object() -> None:
    transport = QueueTransport(
        [
            login(),
            ApiResponse(
                status=404,
                body={"code": "generic_err_object_not_found", "message": "Object not found"},
            ),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ObjectNotFoundError):
        client.resolve_address("missing")


def test_upstream_500_is_gateway_unreachable() -> None:
    transport = QueueTransport([login(), ApiResponse(status=500, body={"message": "Server error"})])
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(GatewayUnreachableError):
        client.snapshot()


def test_unexpected_api_error_is_management_api_error() -> None:
    transport = QueueTransport(
        [
            login(),
            ApiResponse(status=400, body={"code": "generic_err_invalid", "message": "Bad input"}),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ManagementApiError, match="Bad input"):
        client.snapshot()


def test_unknown_action_is_degraded_not_fatal() -> None:
    transport = QueueTransport(
        [login(), rulebase([rule_entry(action={"name": "Ask"}), cleanup_entry()])]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.rules[0].action is None
    assert WarningCode.UNSUPPORTED_ACTION in snapshot.rules[0].unsupported_constructs
    assert [warning.code for warning in snapshot.warnings] == [WarningCode.UNSUPPORTED_ACTION]


def test_malformed_entries_become_placeholders() -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([{"type": "weird"}, "not-a-dict", cleanup_entry()]),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.skipped_count == 2
    assert [rule.id for rule in snapshot.rules] == [
        "unsupported-1",
        "unsupported-2",
        "cleanup-1",
    ]
    assert snapshot.rules[0].unsupported_constructs == (WarningCode.UNSUPPORTED_RULE_ENTRY,)
    assert snapshot.rules[1].unsupported_constructs == (WarningCode.MALFORMED_RULE,)


@pytest.mark.parametrize(
    ("targets", "gateway", "applicable", "unsupported"),
    [
        ([{"name": "Policy Targets"}], None, True, False),
        ([{"name": "Any"}], "gw-1", True, False),
        ([{"name": "gw-2"}], "gw-1", False, False),
        ([{"name": "gw-1"}], "gw-1", True, False),
        ([{"name": "gw-1"}], None, True, True),
    ],
)
def test_install_on_applicability(
    targets: list[dict[str, str]],
    gateway: str | None,
    applicable: bool,
    unsupported: bool,
) -> None:
    transport = QueueTransport(
        [
            login(),
            rulebase([rule_entry(**{"install-on": targets}), cleanup_entry()]),
        ]
    )
    client = CheckpointManagementApi(config(gateway=gateway), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.rules[0].applicable is applicable
    assert (
        WarningCode.UNSUPPORTED_INSTALL_ON in snapshot.rules[0].unsupported_constructs
    ) is unsupported


def test_status_constructs_are_detected() -> None:
    entry = rule_entry(
        **{
            "time": [{"name": "Office hours"}],
            "vpn": [{"name": "Remote"}],
            "content": [{"name": "Anti-bot"}],
            "inline-layer": "Nested",
            "user-check": True,
        }
    )
    transport = QueueTransport([login(), rulebase([entry, cleanup_entry()])])
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert set(snapshot.rules[0].unsupported_constructs) == {
        WarningCode.UNSUPPORTED_TIME,
        WarningCode.UNSUPPORTED_VPN,
        WarningCode.UNSUPPORTED_CONTENT,
        WarningCode.UNSUPPORTED_INLINE_LAYER,
        WarningCode.UNSUPPORTED_USER_CHECK,
    }


def test_default_empty_construct_fields_are_not_flagged() -> None:
    entry = rule_entry(
        **{
            "time": [],
            "vpn": [{"name": "Any"}],
            "content": [],
            "install-on": [{"name": "Policy Targets"}],
        }
    )
    transport = QueueTransport([login(), rulebase([entry, cleanup_entry()])])
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert snapshot.rules[0].unsupported_constructs == ()


def test_object_dictionary_uid_resolution() -> None:
    fixture = json.loads((FIXTURES / "checkpoint_rulebase_dictionary.json").read_text())
    transport = QueueTransport(
        [
            login(),
            ApiResponse(status=200, body=fixture),
            layer("Drop"),
        ]
    )
    client = CheckpointManagementApi(config(), transport=transport)

    snapshot = client.snapshot()

    assert [rule.id for rule in snapshot.rules] == ["rule-allow-web"]
    rule = snapshot.rules[0]
    assert rule.sources == ("src-host",)
    assert rule.destinations == ("web-servers",)
    assert rule.services == ("https",)
    assert rule.action == "accept"
    assert rule.applicable is True
    assert rule.section == "Web"
    assert snapshot.implicit_cleanup is not None
    assert snapshot.implicit_cleanup.action == "drop"
    assert snapshot.scope.layer == "Network"


def test_allowlist_rejects_mutating_commands() -> None:
    transport = QueueTransport([])
    client = CheckpointManagementApi(config(), transport=transport)

    with pytest.raises(ManagementApiError, match="not allowed"):
        client._command("set-access-rule", {})

    assert transport.calls == []


def test_network_failure_is_gateway_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(requests.Session, "post", fail)
    transport = RequestsTransport(timeout=1.0, verify_tls=True)

    with pytest.raises(GatewayUnreachableError, match="unreachable"):
        transport.post("https://mgmt.invalid/web_api/login", {}, {})
