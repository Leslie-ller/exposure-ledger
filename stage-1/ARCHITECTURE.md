# Stage 1 Architecture & Interface Contract (`stage-1/`)

## 1. Scope & Strict Stage-1 Boundary

Deliver the Stage-1 **Exposure** HTTP service inside `stage-1/` only.

- **Included**: All Stage-1 endpoints (`/health`, `/_test/reset`, `/_test/export`, `/_test/import`, `/tokens`, `/releases`, `/advisories`, `/advisories/{advisory_id}/exploited`, `/advisories/{advisory_id}`, `/deployments/{deployment_id}/scans`, `/deployments/{deployment_id}`, `/deployments/{deployment_id}/changes`, `/exposures`, `/plans`, `/summary`), persistence across hard container restarts, idempotency replay, and deterministic Stage-1 patch planning.
- **No-Overshoot Boundary**: Implement **only** Stage-1 requirements. Do **not** add unrequested endpoints, web UIs, authentication schemes, package aliases, version schemes, or planning constraints from later stages.

---

## 2. Technology Stack & Runtime Model

- **Runtime**: Python 3.12 (`python:3.12-slim`) with `fastapi` and `uvicorn` (single worker process, `PORT` env var, `0.0.0.0:$PORT`).
- **Offline Container Guarantee**: All Python wheels are installed during `docker build` from `stage-1/requirements.txt`. Zero outbound network access is used at runtime.
- **Concurrency & Persistence Model**:
  - **Authoritative SQLite WAL store** on persistent container disk (default `/app/data/exposure.db`, configurable via `EXPOSURE_DB_PATH`; never in `/tmp`).
  - **In-memory indexed state** loaded from SQLite on startup for sub-millisecond reads (`GET /exposures`, `GET /summary`, `GET /deployments/{id}`, `GET /advisories/{id}`, `GET /_test/export`).
  - **Single serialized mutation lock** (`asyncio.Lock` / `threading.RLock`) protecting all state-changing operations so 50 concurrent in-flight requests are race-free.
  - **Crash-Safe Atomic Commits**: Every accepted mutation (`200`/`201`) and every post-validation refusal (`404`/`409`) that carries a valid `Idempotency-Key` commits its domain changes (if any), `highest_accepted_day` update (only on `200`/`201`), and idempotency response record in a **single SQLite transaction** before updating in-memory state and returning the HTTP response.
- **Latency Target**:
  - Worst-case single-request latency **< 400 ms** (<40% of the 1.0 s per-request timeout) across 180-day / 300-deployment / 3,000-release / 600-advisory workloads and 50 concurrent in-flight requests.
  - `POST /_test/reset` and `POST /_test/import` **< 4.0 s** (<40% of the 10.0 s timeout).

---

## 3. Modular Layout & Disjoint File Ownership

Monolithic single-file implementations are prohibited. All source files live inside `stage-1/`.

### Owned exclusively by `@1604567659/systems` (Wave 2)
- `stage-1/Dockerfile` — Builds offline-ready container, creates `/app/data`, binds `0.0.0.0:${PORT:-8080}`.
- `stage-1/RUN.md` — Non-interactive `docker build` and `docker run` instructions honoring `-e PORT=<port>`.
- `stage-1/requirements.txt` — Pinned dependencies (`fastapi`, `uvicorn`, `httpx`, `pytest`).
- `stage-1/app/__init__.py`
- `stage-1/app/models.py` — Domain types, exact regex validators (`package`, `id`, `version`), numeric version parsing/comparison, range matching, `fix_by` band math, and `weight` calculation.
- `stage-1/app/validation.py` — Strict JSON schema & exact-field validation (rejecting unknown keys and booleans masquerading as ints), `Idempotency-Key` header validation (1–200 chars), canonical JSON error responses `{"error": {"code": "...", "message": "..."}}`.
- `stage-1/app/storage.py` — SQLite WAL persistence, startup recovery, atomic commit helper, and `export_state()` / `import_state()` with format tag and integrity check (`422 validation_failed` on foreign/tampered documents).
- `stage-1/app/planner_contract.py` — Typed `PlanningContext` contract and `baseline_plan(ctx)` implementing the §14 starting policy (used during Wave 2 verification before Wave 3).
- `stage-1/app/state.py` — In-memory indexed store, lock management, strict §4 check ordering, caller/token rotation (`caller_id` scoping for idempotency), exposure open/close maintenance, and engine dispatch:
  ```python
  try:
      from app.engine import build_plan
  except ImportError:
      from app.planner_contract import baseline_plan as build_plan
  ```
- `stage-1/app/server.py` — FastAPI route handlers and uniform error handlers (converting FastAPI/Starlette 404/405/422 errors into spec JSON format).
- `stage-1/tests/test_api.py` — Unit and API integration tests for validation, auth/token rotation, idempotency, crash recovery, import/export, and core endpoints.

### Owned exclusively by `@1604567659/specialist` (Wave 3)
- `stage-1/app/engine.py` — Primary decision engine module exporting `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`.
- `stage-1/app/planner/` (optional helper submodules if needed for clean decomposition).
- `stage-1/tests/test_engine.py` — Unit tests for Rule 3/4 invariants, edge cases, determinism, and latency bounds.

### Read-Only Seat (`@1604567659/verifier`, Wave 4)
- Never creates, edits, or commits files in the repository. Writes all verification scripts and harness outputs to `/tmp/verify-stage1-*`.

---

## 4. Exact Module Interface Contract (`planner_contract.py` <-> `engine.py`)

`@1604567659/systems` defines the immutable dataclasses in `stage-1/app/planner_contract.py` and passes a `PlanningContext` snapshot into `build_plan(ctx)` during `POST /plans`. `@1604567659/specialist` implements `build_plan(ctx)` in `stage-1/app/engine.py` using only this contract and helpers from `app/models.py`.

```python
from dataclasses import dataclass
from typing import Optional

VersionTuple = tuple[int, int, int]

@dataclass(frozen=True, slots=True)
class VersionRange:
    introduced: Optional[VersionTuple]
    fixed: Optional[VersionTuple]

@dataclass(frozen=True, slots=True)
class PlanAdvisory:
    advisory_id: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int
    likelihood: int              # 0..1000 per mille
    published_day: int
    exploited_day: Optional[int]

@dataclass(frozen=True, slots=True)
class PlanDeployment:
    deployment_id: str
    team_id: str
    criticality: int             # current criticality on ctx.day (1..5)
    windows: frozenset[int]      # weekdays 0..6
    packages: dict[str, str]     # package -> currently running version string

@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str                 # running version string
    opened_day: int
    fix_by: int

@dataclass(frozen=True, slots=True)
class PlanningContext:
    day: int
    slots: int
    deployments: dict[str, PlanDeployment]
    advisories: dict[str, PlanAdvisory]
    open_exposures: tuple[PlanExposure, ...]
    releases: dict[str, tuple[str, ...]]  # package -> released version strings sorted ascending by VersionTuple
    version_tuples: dict[str, VersionTuple]  # cached version str -> (major, minor, patch)

@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    package: str
    version: str
```

### Engine Postconditions (Enforced by Contract & Verified by `state.py` Tests)
1. Return at most `ctx.slots` `PlannedUpgrade` items.
2. Every upgrade targets a `deployment` with `(ctx.day % 7) in deployment.windows`.
3. `package` is currently in `deployment.packages`, and `version` is in `ctx.releases[package]` with `version_tuple(version) > version_tuple(deployment.packages[package])`.
4. `(deployment_id, package)` pairs are unique within the returned plan.
5. Rule 4 completeness: If `len(upgrades) < ctx.slots`, no remaining `(deployment_id, package)` pair in a valid window today has any released version `v > running` that lies outside at least one currently open exposure's advisory ranges for `(deployment_id, package)`.
6. Output is deterministic for identical `PlanningContext` inputs and must not mutate `ctx`.

---

## 5. Key Specification Invariants & Request Check Order

1. **Strict Request Check Order (§4)** (first failure wins):
   1. Bearer token authentication -> `401 unauthenticated` (exempt: `GET /health`, `/_test/*`).
   2. Caller role authorization -> `403 forbidden` (team reading another team's deployment is `404`, not `403`).
   3. Path ID existence (and team ownership on `GET /deployments/{id}`) -> `404 not_found`.
   4. `Idempotency-Key` header (for the 7 mutating POST endpoints; length 1..200) and strict body/query schema -> `422 validation_failed`.
   5. Idempotency replay (§12), scoped by permanent `caller_id` (`"feed"`, `"scanner"`, `"ops"`, `"team:<team_id>"`) across token rotations:
      - Same `(caller_id, key, method, path, canonical_body)` -> replay stored status & JSON body without mutating state or `highest_accepted_day`.
      - Same `(caller_id, key)` with different method/path/body -> `409 idempotency_key_reuse`.
   6. `stale_time` (§3): `day < highest_accepted_day` -> `409 stale_time`.
   7. Domain state preconditions -> `404 not_found` (`team_id` in `POST /tokens`), `409` (`token_taken`, `already_released`, `already_exists`, `already_exploited`, `unknown_release`, `already_planned`), or commit `200`/`201` (advancing `highest_accepted_day = max(highest_accepted_day, day)`).

2. **Exposure Lifecycle (§1, §8, §9)**:
   - Opens on `day` when Rule 2 begins holding (via `POST /scans` or `POST /advisories`) with `fix_by = opened_day + band(severity)` (`>=90: +7`, `70..89: +30`, `40..69: +90`, `<40: +180`).
   - While remaining open across subsequent scans (even if running version changes within ranges) or deployment criticality/window changes, `opened_day` and `fix_by` **never change**.
   - Closes when a scan removes the package or moves it outside all ranges of the advisory; re-opening later creates a fresh exposure with a new `opened_day` and `fix_by`.
   - `GET /exposures` sorts by `(deployment_id, advisory_id)` string order, supports `deployment_id`, `limit` (`1..500`, default `100`), and `after` (`<id1>/<id2>`), returning `404` for unknown/other-team `deployment_id` and `422` for invalid `limit` or `after`.

---

## 6. Single-Writer Git Lock & Wave Schedule

1. **Wave 1 (`@1604567659/architect`)**: Commit `stage-1/ARCHITECTURE.md` (`architect <architect@example.invalid>`). Hand off verbatim spec + commit SHA to room; grant Wave-2 write lock to `@1604567659/systems`.
2. **Wave 2 (`@1604567659/systems`)**: Implement infrastructure, persistence, API, baseline contract, `Dockerfile`, `RUN.md`, and API/persistence tests. Verify locally with Docker & `pytest`. Commit with `systems <systems@example.invalid>`. Transfer write lock + full SHA to `@1604567659/specialist`.
3. **Wave 3 (`@1604567659/specialist`)**: Implement compliant baseline in `stage-1/app/engine.py` (commit 1), benchmark against `challenges/exposure/test/world_1.py` in `/tmp`, perform at least one verified optimization pass improving quarter loss while preserving <400ms latency (commit 2), commit `specialist <specialist@example.invalid>`. Transfer write lock + full SHA to `@1604567659/verifier`.
4. **Wave 4 (`@1604567659/verifier`)**: Execute all five verification pillars against `HEAD` (isolated harness check, adversarial spec audit, multi-seed/180-day `world_1.py` benchmark & latency gate, maintainability check) and issue `VERDICT: APPROVE` or `VERDICT: REJECT`.
