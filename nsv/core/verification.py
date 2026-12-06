"""Pure flow verification engine, independent of vendors."""

from __future__ import annotations

from collections.abc import Sequence

from nsv.core.resolution import ResolutionService
from nsv.core.types import AddressSet, RulebaseBackend
from nsv.core.warnings import make_warning
from nsv.errors import ObjectNotFoundError, UnsupportedConstructError
from nsv.models import (
    FlowQuery,
    FlowResult,
    Rule,
    RuleSummary,
    Verdict,
    Warning,
    WarningCode,
)


class FlowVerifier:
    """Evaluates a flow against a policy snapshot (first decisive rule wins)."""

    def __init__(self, backend: RulebaseBackend) -> None:
        self._backend = backend
        self._resolution = ResolutionService(backend)

    def verify(self, query: FlowQuery, *, refresh: bool = False) -> FlowResult:
        snapshot = self._backend.snapshot(refresh=refresh)
        source = self._resolution.resolve_host(query.source)
        destination = self._resolution.resolve_host(query.destination)

        flow_source = AddressSet.from_ip(str(source.address))
        flow_destination = AddressSet.from_ip(str(destination.address))
        rules = sorted(snapshot.rules, key=lambda rule: (rule.order, rule.id))
        if not rules and snapshot.implicit_cleanup is None:
            raise ObjectNotFoundError("The rulebase is empty or was not found")

        matched: list[RuleSummary] = []
        warning_entries: list[tuple[int, Warning]] = []
        decisive_index: int | None = None
        decisive_summary: RuleSummary | None = None

        for index, rule in enumerate(rules):
            if not rule.enabled or not rule.applicable:
                continue
            is_match, warnings = self._evaluate_rule(
                rule,
                flow_source,
                flow_destination,
                query,
            )
            warning_entries.extend((index, warning) for warning in warnings)
            if is_match is None:
                continue
            if is_match:
                summary = RuleSummary.from_rule(rule)
                matched.append(summary)
                if decisive_index is None:
                    decisive_index = index
                    decisive_summary = summary

        cleanup_index = len(rules)
        cleanup = snapshot.implicit_cleanup
        if cleanup is not None and cleanup.enabled and cleanup.applicable:
            is_match, warnings = self._evaluate_rule(
                cleanup,
                flow_source,
                flow_destination,
                query,
            )
            warning_entries.extend((cleanup_index, warning) for warning in warnings)
            if is_match:
                summary = RuleSummary.from_rule(cleanup)
                matched.append(summary)
                if decisive_index is None:
                    decisive_index = cleanup_index
                    decisive_summary = summary

        if decisive_summary is not None and decisive_index is not None:
            effective_warnings = [
                warning for index, warning in warning_entries if index < decisive_index
            ]
            if effective_warnings:
                verdict: Verdict = "unknown"
                allowed: bool | None = None
                decisive_rule = None
            else:
                action = decisive_summary.action
                if action is None:
                    verdict = "unknown"
                    allowed = None
                    decisive_rule = None
                else:
                    verdict = action
                    allowed = action == "accept"
                    decisive_rule = decisive_summary
        else:
            effective_warnings = [warning for _index, warning in warning_entries]
            if effective_warnings:
                verdict = "unknown"
                allowed = None
                decisive_rule = None
            else:
                verdict = "deny"
                allowed = False
                decisive_rule = None

        return FlowResult(
            allowed=allowed,
            verdict=verdict,
            source=query.source,
            destination=query.destination,
            protocol=query.protocol,
            port=query.port,
            resolved_source=str(source.address),
            resolved_destination=str(destination.address),
            source_object=source.object_name,
            destination_object=destination.object_name,
            decisive_rule=decisive_rule,
            matched_rules=matched,
            warnings=effective_warnings,
            scope=snapshot.scope,
        )

    def _evaluate_rule(
        self,
        rule: Rule,
        source: AddressSet,
        destination: AddressSet,
        query: FlowQuery,
    ) -> tuple[bool | None, tuple[Warning, ...]]:
        codes = set(rule.unsupported_constructs)
        if rule.action is None:
            codes.add(WarningCode.UNSUPPORTED_ACTION)
        if codes:
            ordered = sorted(codes, key=lambda code: code.value)
            return None, tuple(make_warning(rule, code) for code in ordered)

        try:
            matches = self._matches(rule, source, destination, query)
        except UnsupportedConstructError as exc:
            return None, (make_warning(rule, _warning_code(exc)),)
        return matches, ()

    def _matches(
        self,
        rule: Rule,
        source: AddressSet,
        destination: AddressSet,
        query: FlowQuery,
    ) -> bool:
        return (
            self._matches_addresses(rule.sources, source, negate=rule.source_negate)
            and self._matches_addresses(
                rule.destinations,
                destination,
                negate=rule.destination_negate,
            )
            and self._matches_services(rule.services, query, negate=rule.service_negate)
        )

    def _matches_addresses(
        self,
        references: Sequence[str],
        address: AddressSet,
        *,
        negate: bool,
    ) -> bool:
        positive = not references or any(
            self._resolution.resolve_address(reference).intersects(address)
            for reference in references
        )
        return not positive if negate else positive

    def _matches_services(
        self,
        references: Sequence[str],
        query: FlowQuery,
        *,
        negate: bool,
    ) -> bool:
        positive = not references or any(
            service.matches(query.protocol, query.port)
            for reference in references
            for service in self._resolution.resolve_service(reference)
        )
        return not positive if negate else positive


def _warning_code(exc: UnsupportedConstructError) -> WarningCode:
    try:
        return WarningCode(exc.warning_code)
    except ValueError:
        return WarningCode.UNSUPPORTED_OBJECT
