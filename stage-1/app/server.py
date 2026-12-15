"""FastAPI HTTP server and uniform Stage-1 error handlers."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.state import ExposureState
from app.validation import ApiError


def _default_db_path() -> str:
    return os.environ.get("EXPOSURE_DB_PATH", "/app/data/exposure.db")


def create_app(db_path: Optional[str] = None) -> FastAPI:
    """Create a configured Stage-1 Exposure FastAPI application."""
    state_holder: dict[str, Optional[ExposureState]] = {"state": None}

    def get_state() -> ExposureState:
        st = state_holder["state"]
        if st is None:
            resolved = db_path if db_path is not None else _default_db_path()
            st = ExposureState(resolved)
            state_holder["state"] = st
        return st

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        get_state()
        try:
            yield
        finally:
            st = state_holder["state"]
            if st is not None:
                st.close()
                state_holder["state"] = None

    app = FastAPI(
        title="Exposure Stage-1 Service",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.exception_handler(ApiError)
    async def handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict())

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code_map = {
            401: "unauthenticated",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            422: "validation_failed",
        }
        code = code_map.get(exc.status_code, "http_error")
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": str(exc.detail)}},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_request_validation(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "validation_failed", "message": "invalid request"}},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(
        _request: Request, _exc: Exception
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "internal_error", "message": "internal server error"}},
        )

    # ---- Health & Test harness endpoints ----

    @app.get("/health")
    async def get_health() -> JSONResponse:
        get_state()
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.post("/_test/reset")
    async def post_test_reset(request: Request) -> Response:
        raw_body = await request.body()
        get_state().handle_reset(raw_body)
        return Response(status_code=204)

    @app.get("/_test/export")
    async def get_test_export() -> Response:
        doc_json = get_state().handle_export_json()
        return Response(content=doc_json, status_code=200, media_type="application/json")

    @app.post("/_test/import")
    async def post_test_import(request: Request) -> Response:
        raw_body = await request.body()
        get_state().handle_import(raw_body)
        return Response(status_code=204)

    # ---- Tokens (§5) ----

    @app.post("/tokens")
    async def post_tokens(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_tokens(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Releases (§6) ----

    @app.post("/releases")
    async def post_releases(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_releases(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Advisories (§7) ----

    @app.post("/advisories")
    async def post_advisories(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_advisories(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/advisories/{advisory_id}/exploited")
    async def post_advisory_exploited(advisory_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_advisory_exploited(
            request.headers, advisory_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.get("/advisories/{advisory_id}")
    async def get_advisory(advisory_id: str, request: Request) -> JSONResponse:
        payload = get_state().handle_get_advisory(request.headers, advisory_id)
        return JSONResponse(status_code=200, content=payload)

    # ---- Deployments & Scans (§8) ----

    @app.post("/deployments/{deployment_id}/scans")
    async def post_deployment_scan(deployment_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_scan(
            request.headers, deployment_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.get("/deployments/{deployment_id}")
    async def get_deployment(deployment_id: str, request: Request) -> JSONResponse:
        payload = get_state().handle_get_deployment(request.headers, deployment_id)
        return JSONResponse(status_code=200, content=payload)

    @app.post("/deployments/{deployment_id}/changes")
    async def post_deployment_change(deployment_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_deployment_change(
            request.headers, deployment_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Exposures (§9) ----

    @app.get("/exposures")
    async def get_exposures(request: Request) -> JSONResponse:
        payload = get_state().handle_get_exposures(request.headers, request.query_params)
        return JSONResponse(status_code=200, content=payload)

    # ---- Plans (§10) ----

    @app.post("/plans")
    async def post_plans(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_plans(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Summary (§11) ----

    @app.get("/summary")
    async def get_summary(request: Request) -> JSONResponse:
        payload = get_state().handle_get_summary(request.headers)
        return JSONResponse(status_code=200, content=payload)

    return app


app = create_app()
