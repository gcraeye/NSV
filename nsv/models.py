"""Shared pydantic models: the single source of truth for REST and MCP later."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

CONTRACT_VERSION = 2

Protocol = Literal["tcp", "udp", "icmp", "any"]
Action = Literal["accept", "drop", "reject"]
Verdict = Literal["accept", "drop", "reject", "deny", "unknown"]
RuleType = Literal["explicit", "cleanup"]


class WarningCode(StrEnum):
    """Stable warning codes for constructs the verifier cannot evaluate."""

    UNSUPPORTED_TIME = "UNSUPPORTED_TIME"
    UNSUPPORTED_VPN = "UNSUPPORTED_VPN"
    UNSUPPORTED_INSTALL_ON = "UNSUPPORTED_INSTALL_ON"
    UNSUPPORTED_CONTENT = "UNSUPPORTED_CONTENT"
    UNSUPPORTED_INLINE_LAYER = "UNSUPPORTED_INLINE_LAYER"
    UNSUPPORTED_USER_CHECK = "UNSUPPORTED_USER_CHECK"
    UNSUPPORTED_PROTOCOL = "UNSUPPORTED_PROTOCOL"
    UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
    UNSUPPORTED_OBJECT = "UNSUPPORTED_OBJECT"
    UNSUPPORTED_RULE_ENTRY = "UNSUPPORTED_RULE_ENTRY"
    MALFORMED_RULE = "MALFORMED_RULE"
    UNSUPPORTED_CLEANUP = "UNSUPPORTED_CLEANUP"


class FlowQuery(BaseModel):
    """A flow to verify against the rulebase."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(
        min_length=1,
        description="Exact IP address or host object name resolving to a single IP.",
    )
    destination: str = Field(
        min_length=1,
        description="Exact IP address or host object name resolving to a single IP.",
    )
    protocol: Protocol = Field(description="Transport protocol of the flow.")
    port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Destination port; required for tcp/udp, forbidden for icmp/any.",
    )

    @model_validator(mode="after")
    def _validate_port(self) -> FlowQuery:
        if self.protocol in ("tcp", "udp") and self.port is None:
            raise ValueError("port is required when protocol is tcp or udp")
        if self.protocol in ("icmp", "any") and self.port is not None:
            raise ValueError("port must be omitted when protocol is icmp or any")
        return self


class Rule(BaseModel):
    """A normalized rule as returned by a vendor adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    order: int = Field(ge=0)
    action: Action | None = None
    sources: tuple[str, ...] = ()
    destinations: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    is_cleanup: bool = False
    section: str | None = None
    enabled: bool = True
    applicable: bool = True
    source_negate: bool = False
    destination_negate: bool = False
    service_negate: bool = False
    unsupported_constructs: tuple[WarningCode, ...] = ()


class RuleSummary(BaseModel):
    """Deterministic, immutable rule representation returned by the API."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    order: int
    action: Action | None
    sources: list[str]
    destinations: list[str]
    services: list[str]
    rule_type: RuleType
    enabled: bool
    applicable: bool
    section: str | None
    source_negate: bool
    destination_negate: bool
    service_negate: bool
    unsupported_constructs: list[WarningCode]

    @classmethod
    def from_rule(cls, rule: Rule) -> RuleSummary:
        return cls(
            id=rule.id,
            name=rule.name,
            order=rule.order,
            action=rule.action,
            sources=sorted(rule.sources),
            destinations=sorted(rule.destinations),
            services=sorted(rule.services),
            rule_type="cleanup" if rule.is_cleanup else "explicit",
            enabled=rule.enabled,
            applicable=rule.applicable,
            section=rule.section,
            source_negate=rule.source_negate,
            destination_negate=rule.destination_negate,
            service_negate=rule.service_negate,
            unsupported_constructs=sorted(
                rule.unsupported_constructs,
                key=lambda code: code.value,
            ),
        )


class Warning(BaseModel):
    """A stable, machine-readable warning attached to an indeterminate rule."""

    model_config = ConfigDict(frozen=True)

    code: WarningCode
    message: str
    rule_id: str | None = None
    rule_name: str | None = None


class Scope(BaseModel):
    """The exact policy snapshot a response was computed from."""

    model_config = ConfigDict(frozen=True)

    vendor: str
    package: str | None
    layer: str
    gateway: str | None
    source: Literal["management"]
    policy_fingerprint: str


class FlowResult(BaseModel):
    """Result of a flow verification."""

    contract_version: int = CONTRACT_VERSION
    allowed: bool | None
    verdict: Verdict
    source: str
    destination: str
    protocol: Protocol
    port: int | None
    resolved_source: str
    resolved_destination: str
    source_object: str | None
    destination_object: str | None
    decisive_rule: RuleSummary | None
    matched_rules: list[RuleSummary]
    warnings: list[Warning]
    scope: Scope


class RuleRetrievalResponse(BaseModel):
    """Response of the rule retrieval endpoint."""

    contract_version: int = CONTRACT_VERSION
    scope: Scope
    rules: list[RuleSummary]
    count: int
    implicit_cleanup: RuleSummary | None
    warnings: list[Warning]
    skipped_count: int
