"""FastAPI application exposing read-only verification endpoints."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from nsv import __version__
from nsv.core.types import RulebaseBackend
from nsv.core.verification import FlowVerifier
from nsv.errors import InvalidRequestError, NsvError
from nsv.models import FlowQuery, FlowResult, RuleRetrievalResponse, RuleSummary
from nsv.vendors.checkpoint.config import ManagementApiConfig
from nsv.vendors.checkpoint.management_api import CheckpointManagementApi


def create_app(backend: RulebaseBackend | None = None) -> FastAPI:
    """Build the REST app, optionally with an injected backend for tests."""

    app = FastAPI(
        title="NSV - Network State Verifier",
        version=__version__,
        description="Read-only network state verification for AI agents.",
    )

    selected = backend

    def get_backend() -> RulebaseBackend:
        nonlocal selected
        if selected is None:
            selected = CheckpointManagementApi(ManagementApiConfig.from_env())
        return selected

    @app.exception_handler(NsvError)
    async def _handle_nsv_error(_request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, NsvError):
            raise exc
        return JSONResponse(status_code=exc.http_status, content=exc.to_payload())

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, RequestValidationError):
            raise exc
        details = [
            {
                "location": list(error.get("loc", ())),
                "message": str(error.get("msg", "")),
                "type": str(error.get("type", "")),
            }
            for error in exc.errors()
        ]
        error = InvalidRequestError(
            "Request validation failed",
            details={"errors": details},
        )
        return JSONResponse(status_code=error.http_status, content=error.to_payload())

    @app.post(
        "/api/v1/flow-verify",
        response_model=FlowResult,
        tags=["flow"],
        summary="Verify a network flow against the rulebase",
    )
    def verify_flow(query: FlowQuery, refresh: bool = False) -> FlowResult:
        return FlowVerifier(get_backend()).verify(query, refresh=refresh)

    @app.get(
        "/api/v1/rules/retrieve",
        response_model=RuleRetrievalResponse,
        tags=["rules"],
        summary="Retrieve the normalized rulebase",
    )
    def retrieve_rules(refresh: bool = False) -> RuleRetrievalResponse:
        snapshot = get_backend().snapshot(refresh=refresh)
        rules = sorted(snapshot.rules, key=lambda rule: (rule.order, rule.id))
        summaries = [RuleSummary.from_rule(rule) for rule in rules]
        implicit_cleanup = (
            RuleSummary.from_rule(snapshot.implicit_cleanup)
            if snapshot.implicit_cleanup is not None
            else None
        )
        return RuleRetrievalResponse(
            scope=snapshot.scope,
            rules=summaries,
            count=len(summaries),
            implicit_cleanup=implicit_cleanup,
            warnings=list(snapshot.warnings),
            skipped_count=snapshot.skipped_count,
        )

    return app


app = create_app()
