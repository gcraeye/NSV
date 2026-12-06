"""Stable warning construction shared by the verifier and vendor adapters."""

from __future__ import annotations

from nsv.models import Rule, Warning, WarningCode

_MESSAGES: dict[WarningCode, str] = {
    WarningCode.UNSUPPORTED_TIME: (
        "The rule uses a time object; its applicability over time is not evaluated."
    ),
    WarningCode.UNSUPPORTED_VPN: ("The rule uses a VPN community; VPN matching is not evaluated."),
    WarningCode.UNSUPPORTED_INSTALL_ON: (
        "The rule targets a specific gateway while no gateway is configured."
    ),
    WarningCode.UNSUPPORTED_CONTENT: (
        "The rule uses content inspection; application-layer matching is not evaluated."
    ),
    WarningCode.UNSUPPORTED_INLINE_LAYER: (
        "The rule uses an inline layer; nested rules are not evaluated."
    ),
    WarningCode.UNSUPPORTED_USER_CHECK: (
        "The rule uses user identity; user matching is not evaluated."
    ),
    WarningCode.UNSUPPORTED_PROTOCOL: (
        "The rule uses a service protocol that cannot be interpreted."
    ),
    WarningCode.UNSUPPORTED_ACTION: "The rule uses an action that is not supported.",
    WarningCode.UNSUPPORTED_OBJECT: (
        "The rule references an object type that cannot be normalized."
    ),
    WarningCode.UNSUPPORTED_RULE_ENTRY: (
        "The rulebase entry is not a supported access rule or section."
    ),
    WarningCode.MALFORMED_RULE: "The rulebase entry is malformed.",
    WarningCode.UNSUPPORTED_CLEANUP: ("The implicit cleanup action is missing or not supported."),
}


def make_warning(rule: Rule, code: WarningCode) -> Warning:
    """Build a deterministic warning tied to a normalized rule."""

    return Warning(
        code=code,
        message=_MESSAGES[code],
        rule_id=rule.id,
        rule_name=rule.name,
    )
