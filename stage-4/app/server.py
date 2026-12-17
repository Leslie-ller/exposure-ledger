"""FastAPI HTTP server, dashboard/static asset serving, and uniform Stage-4 error handlers."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.state import ExposureState
from app.validation import ApiError

STATIC_DIR = Path(__file__).resolve().parent / "static"

_FALLBACK_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Operations Dashboard</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #111827; background: #f9fafb; }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 16px; }
  .hidden { display: none !important; }
  .error { color: #b91c1c; background: #fee2e2; padding: 10px 12px; border-radius: 6px; margin-bottom: 16px; }
  .summary { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }
  .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px 16px; min-width: 120px; }
  .card-label { font-size: 12px; color: #6b7280; }
  .card-value { font-size: 20px; font-weight: 600; }
  .row { display: grid; grid-template-columns: 2fr 1.5fr 1fr 1fr 1fr; gap: 8px; padding: 8px 12px; background: #fff; border-bottom: 1px solid #e5e7eb; }
</style>
</head>
<body>
  <h1>Exposure Operations Dashboard</h1>
  <div class="controls">
    <input type="password" data-testid="dashboard-token" placeholder="Ops token" autocomplete="off">
    <button type="button" data-testid="dashboard-open">Open</button>
    <button type="button" data-testid="dashboard-refresh">Refresh</button>
    <select data-testid="exposures-ecosystem">
      <option value="">All ecosystems</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </div>
  <div data-testid="dashboard-error" class="error hidden" role="alert"></div>
  <div id="fleet" class="hidden">
    <div class="summary">
      <div class="card"><div class="card-label">Day</div><div class="card-value" data-testid="summary-day"></div></div>
      <div class="card"><div class="card-label">Open Exposures</div><div class="card-value" data-testid="summary-open-exposures"></div></div>
      <div class="card"><div class="card-label">Overdue</div><div class="card-value" data-testid="summary-overdue"></div></div>
      <div class="card"><div class="card-label">Exploited Open</div><div class="card-value" data-testid="summary-exploited-open"></div></div>
      <div class="card"><div class="card-label">Risk</div><div class="card-value" data-testid="summary-risk"></div></div>
    </div>
    <div data-testid="exposures"></div>
  </div>
<script>
(function() {
  const tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  const openBtn = document.querySelector('[data-testid="dashboard-open"]');
  const refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  const ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  const errorBox = document.querySelector('[data-testid="dashboard-error"]');
  const fleetBox = document.getElementById('fleet');
  const exposuresBox = document.querySelector('[data-testid="exposures"]');
  const summaryFields = {
    day: document.querySelector('[data-testid="summary-day"]'),
    open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
    overdue: document.querySelector('[data-testid="summary-overdue"]'),
    exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
    risk: document.querySelector('[data-testid="summary-risk"]'),
  };
  let activeToken = '';
  let opened = false;

  function showError(msg) {
    fleetBox.classList.add('hidden');
    exposuresBox.innerHTML = '';
    errorBox.textContent = msg;
    errorBox.classList.remove('hidden');
    opened = false;
  }

  function hideError() {
    errorBox.textContent = '';
    errorBox.classList.add('hidden');
  }

  async function loadFleet(token) {
    if (!token) {
      showError('Operations token is required.');
      return;
    }
    const headers = { 'Authorization': 'Bearer ' + token };
    const eco = ecoSelect.value;
    const expUrl = eco ? '/exposures?limit=50&ecosystem=' + encodeURIComponent(eco) : '/exposures?limit=50';
    try {
      const [sumRes, expRes] = await Promise.all([
        fetch('/summary', { headers }),
        fetch(expUrl, { headers }),
      ]);
      if (!sumRes.ok || !expRes.ok) {
        const badRes = !sumRes.ok ? sumRes : expRes;
        let msg = 'Unauthorized: ops token required.';
        try {
          const errData = await badRes.json();
          if (errData && errData.error && errData.error.message) {
            msg = errData.error.message;
          }
        } catch (_) {}
        showError(msg);
        return;
      }
      const sumData = await sumRes.json();
      const expData = await expRes.json();
      hideError();
      summaryFields.day.textContent = String(sumData.day);
      summaryFields.open_exposures.textContent = String(sumData.open_exposures);
      summaryFields.overdue.textContent = String(sumData.overdue);
      summaryFields.exploited_open.textContent = String(sumData.exploited_open);
      summaryFields.risk.textContent = String(sumData.risk);

      exposuresBox.innerHTML = '';
      for (const exp of (expData.exposures || []).slice(0, 50)) {
        const id = exp.deployment_id + '/' + exp.advisory_id;
        const row = document.createElement('div');
        row.className = 'row';
        row.setAttribute('data-testid', 'exposure-' + id);

        const idCell = document.createElement('span');
        idCell.textContent = id;

        const pkgCell = document.createElement('span');
        pkgCell.setAttribute('data-testid', 'exposure-' + id + '-package');
        pkgCell.textContent = exp.ecosystem + ' ' + exp.package;

        const verCell = document.createElement('span');
        verCell.setAttribute('data-testid', 'exposure-' + id + '-version');
        verCell.textContent = exp.version;

        const dueCell = document.createElement('span');
        dueCell.setAttribute('data-testid', 'exposure-' + id + '-due');
        dueCell.textContent = String(exp.fix_by);

        const stateCell = document.createElement('span');
        stateCell.setAttribute('data-testid', 'exposure-' + id + '-state');
        stateCell.textContent = exp.exploited ? 'exploited' : (exp.overdue ? 'overdue' : 'open');

        row.appendChild(idCell);
        row.appendChild(pkgCell);
        row.appendChild(verCell);
        row.appendChild(dueCell);
        row.appendChild(stateCell);
        exposuresBox.appendChild(row);
      }
      fleetBox.classList.remove('hidden');
      activeToken = token;
      opened = true;
    } catch (_) {
      showError('Failed to load fleet data.');
    }
  }

  openBtn.addEventListener('click', function() {
    loadFleet(tokenInput.value);
  });
  refreshBtn.addEventListener('click', function() {
    loadFleet(activeToken || tokenInput.value);
  });
  ecoSelect.addEventListener('change', function() {
    if (opened) {
      loadFleet(activeToken);
    }
  });
})();
</script>
</body>
</html>
"""


def _default_db_path() -> str:
    return os.environ.get("EXPOSURE_DB_PATH", "/app/data/exposure.db")


def create_app(db_path: Optional[str] = None) -> FastAPI:
    """Create a configured Stage-4 Exposure FastAPI application."""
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
        title="Exposure Stage-4 Service",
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

    # ---- Health, Dashboard & Static Assets ----

    @app.get("/health")
    async def get_health() -> JSONResponse:
        get_state()
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.get("/dashboard")
    async def get_dashboard() -> Response:
        dashboard_file = STATIC_DIR / "dashboard.html"
        if dashboard_file.is_file():
            return FileResponse(
                dashboard_file,
                media_type="text/html; charset=utf-8",
                headers={"Cache-Control": "no-store"},
            )
        return HTMLResponse(
            content=_FALLBACK_DASHBOARD_HTML,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/static/{asset_path:path}")
    async def get_static_asset(asset_path: str) -> Response:
        if not asset_path or "\x00" in asset_path:
            raise ApiError(404, "not_found", "static asset not found")
        base = STATIC_DIR.resolve()
        candidate = (base / asset_path).resolve()
        if not candidate.is_relative_to(base) or not candidate.is_file():
            raise ApiError(404, "not_found", "static asset not found")
        return FileResponse(candidate, headers={"Cache-Control": "no-store"})

    # ---- Test harness endpoints ----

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

    # ---- Releases & Yanks (§6, Stage-2/3) ----

    @app.post("/releases")
    async def post_releases(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_releases(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/yanks")
    async def post_yanks(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_yanks(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Advisories, Amendments, Withdrawals & Exploited (§7, Stage 4) ----

    @app.post("/advisories")
    async def post_advisories(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_advisories(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/advisories/{advisory_id}/amendments")
    async def post_advisory_amendment(advisory_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_advisory_amendment(
            request.headers, advisory_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/advisories/{advisory_id}/withdrawal")
    async def post_advisory_withdrawal(advisory_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_advisory_withdrawal(
            request.headers, advisory_id, raw_body
        )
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

    # ---- Deployments, Scans, Freezes & Acceptances (§8, Stage-2/3/4) ----

    @app.post("/deployments/{deployment_id}/scans")
    async def post_deployment_scan(deployment_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_scan(
            request.headers, deployment_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.get("/deployments/{deployment_id}")
    async def get_deployment(deployment_id: str, request: Request) -> JSONResponse:
        payload = get_state().handle_get_deployment(
            request.headers, deployment_id, request.query_params
        )
        return JSONResponse(status_code=200, content=payload)

    @app.post("/deployments/{deployment_id}/changes")
    async def post_deployment_change(deployment_id: str, request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_deployment_change(
            request.headers, deployment_id, raw_body
        )
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/freezes")
    async def post_freezes(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_freezes(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    @app.post("/acceptances")
    async def post_acceptances(request: Request) -> Response:
        raw_body = await request.body()
        status_code, resp_json = get_state().handle_post_acceptance(request.headers, raw_body)
        return Response(content=resp_json, status_code=status_code, media_type="application/json")

    # ---- Exposures (§9, Stage-2/3/4) ----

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

    # ---- Summary (§11, Stage-3/4) ----

    @app.get("/summary")
    async def get_summary(request: Request) -> JSONResponse:
        payload = get_state().handle_get_summary(request.headers, request.query_params)
        return JSONResponse(status_code=200, content=payload)

    return app


app = create_app()
