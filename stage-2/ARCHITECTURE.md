# Stage 2 Architecture & Interface Contract (`stage-2/`)

## 1. Scope & Strict Stage-2 Boundary

Deliver the Stage-2 **Exposure** HTTP service and browser dashboard inside `stage-2/` only. Keep `stage-1/` completely untouched.

- **Included**:
  - All Stage-1 endpoints and contracts, extended to four package ecosystems (`plain`, `wren`, `heron`, `crane`) with ecosystem-specific version parsing, validation (ASCII, `<= 64` chars), and equivalence/ordering.
  - `(ecosystem, package)` scoping everywhere a package is stored, queried, matched, or returned, including `ecosystem` sorting before `package` in `deployment.packages` and optional `?ecosystem=` filter on `GET /exposures`.
  - Slot-sharing planning semantics (`plain` upgrades take 1 slot each; upgrades of the same `(ecosystem, package)` in `wren`/`heron`/`crane` to the same version share 1 slot).
  - `POST /yanks` (`feed`, `Idempotency-Key`, returns `200` with released version spelling; blocks plans from upgrading to yanked releases while scans may still report them).
  - `POST /freezes` (`team` for own deployments or `ops`, `Idempotency-Key`, `from >= day`, `until >= from`, returns `201`; blocks plans on frozen days `[from, until]`).
  - `POST /_test/import` accepting both Stage-2 exports (`exposure-stage2-state-v1`) and Stage-1 exports (`exposure-stage1-state-v1`, placing all packages in `plain` and replaying pre-export idempotent responses verbatim).
  - `GET /dashboard` (unauthenticated, self-contained, zero external host requests) exposing all required `data-testid` elements and behaviors.
- **No-Overshoot Boundary**: Implement **only** Stage-1 + Stage-2 requirements. Do **not** add unrequested endpoints, future-stage fields, or external network dependencies.

---

## 2. Technology Stack, Offline Runtime & Latency Budget

- **Runtime**: Python 3.12 (`python:3.12-slim`), `fastapi`, `uvicorn` (single worker process, `PORT` env var, `0.0.0.0:$PORT`).
- **Offline Container Guarantee**: All dependencies are installed during `docker build` from `stage-2/requirements.txt`. Zero outbound network access at runtime (including `GET /dashboard` HTML/CSS/JS assets).
- **Concurrency & Persistence Model**:
  - **Authoritative SQLite WAL store + append-only event journal** on persistent container disk (`/app/data/exposure.db`, configurable via `EXPOSURE_DB_PATH`).
  - **In-memory indexed state** + **serialized `threading.RLock`** protecting all state-changing operations up to 50 concurrent in-flight requests.
  - **Crash-Safe Atomic Commits**: Every accepted `200`/`201` mutation and post-validation `404`/`409` refusal with a valid `Idempotency-Key` commits domain deltas, `highest_accepted_day` (on `200`/`201` only), and the idempotency record in one SQLite transaction before updating memory.
  - **Interned Version Keys**: `(ecosystem, version_str) -> VersionKey` is cached once on ingestion/startup so hot planning and matching use fast tuple comparisons without regex parsing.
- **Latency Target**:
  - Worst-case single-request latency **< 400 ms** (<40% of the 1.0 s timeout) across 180-day / 300-deployment / 3,000-release / 600-advisory workloads and 50 concurrent in-flight requests.
  - `POST /_test/reset` and `POST /_test/import` **< 4.0 s** (<40% of the 10.0 s timeout).

---

## 3. Modular Layout & Disjoint File Ownership

Monolithic single-file implementations are prohibited. `@1604567659/systems` first copies `stage-1/` into `stage-2/` (excluding any future/stale artifacts) and extends it according to the strict file ownership below.

### Owned exclusively by `@1604567659/systems` (Wave 2)
- `stage-2/Dockerfile` — Copies `app` (including `app/static/`), `tests`, `requirements.txt`, creates `/app/data`, binds `0.0.0.0:${PORT:-8080}`.
- `stage-2/RUN.md` — Non-interactive `docker build` and `docker run` instructions honoring `-e PORT=<port>`.
- `stage-2/requirements.txt` — Pinned offline-buildable dependencies.
- `stage-2/app/__init__.py`
- `stage-2/app/models.py` — `ECOSYSTEMS = ("plain", "wren", "heron", "crane")`, `PackageKey = tuple[str, str]`, `VersionKey`, ecosystem-specific version parsing & ordering (`plain`, `wren`, `heron`, `crane`), `same_version`, `VersionRange` (storing both `VersionKey` bounds and original raw bound strings for exact serialization), `FreezeRecord`, updated `DeploymentRecord`, `AdvisoryRecord`, `ExposureRecord`, `PlanRecord`, and `compute_slot_cost`.
- `stage-2/app/validation.py` — Strict schema validation for optional `ecosystem` (default `"plain"`, else `422`), ecosystem-specific versions (`<= 64` chars, ASCII), scan `(ecosystem, package)` uniqueness, `POST /yanks`, `POST /freezes` (`from >= day`, `until >= from`), and `GET /exposures` query parameter `ecosystem` (`422` if invalid/duplicate).
- `stage-2/app/storage.py` — Stage-2 SQLite WAL persistence & journal ops (`yank`, `freeze`, ecosystem-scoped releases/advisories/scans/plans), Stage-2 export (`format: "exposure-stage2-state-v1"`), and `parse_and_validate_import` accepting both `exposure-stage2-state-v1` and `exposure-stage1-state-v1` (mapping Stage-1 packages to `"plain"`, preserving pre-export `idempotency` records verbatim).
- `stage-2/app/planner_contract.py` — Stage-2 `PlanningContext`, `PlannedUpgrade`, and `baseline_plan(ctx)` implementing Stage-2 "A starting policy".
- `stage-2/app/state.py` — Thread-safe in-memory state & indexes keyed by `(ecosystem, package)`, version-equivalence lookup on releases/scans/yanks, `POST /yanks`, `POST /freezes`, `GET /exposures` `?ecosystem=` filter, and planner dispatch (`try: from app.engine import build_plan` fallback `baseline_plan`).
- `stage-2/app/server.py` — FastAPI routes including `POST /yanks`, `POST /freezes`, `GET /dashboard` (serving `app/static/dashboard.html` with a minimal Wave-2 fallback if missing before Wave 3), and `GET /static/{asset_path:path}` (safely serving `app/static/*` with traversal protection and zero external hosts).
- `stage-2/tests/test_api.py` — Comprehensive API, version-grammar, yank, freeze, slot-accounting, Stage-1/2 import/export, concurrency, and persistence tests.

### Owned exclusively by `@1604567659/specialist` (Wave 3)
- `stage-2/app/engine.py` — Decision engine exporting `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`.
- `stage-2/app/planner/` (optional helper submodules for clean decomposition).
- `stage-2/app/static/` — Self-contained web UI assets (`dashboard.html`, plus optional local `dashboard.css` / `dashboard.js` loaded only from `/static/...`).
- `stage-2/tests/test_engine.py` — Unit tests for Stage-2 Rule 3/4 invariants, shared slots, yanks, freezes, determinism, and latency bounds.
- `stage-2/tests/test_dashboard.py` (optional) — Automated unit/browser tests for `/dashboard`.

### Read-Only Seat (`@1604567659/verifier`, Wave 4)
- Never creates, edits, or commits files in the repository. Writes verification scripts and outputs to `/tmp/v2-s2-*`.

---

## 4. Exact Module Interface Contracts

### 4.1 Planner Contract (`app/planner_contract.py` <-> `app/engine.py`)

```python
from dataclasses import dataclass
from typing import Any, Optional

PackageKey = tuple[str, str]    # (ecosystem, package)
VersionKey = tuple[Any, ...]    # comparable canonical key within an ecosystem

@dataclass(frozen=True, slots=True)
class VersionRange:
    introduced: Optional[VersionKey]
    fixed: Optional[VersionKey]
    introduced_raw: Optional[str] = None
    fixed_raw: Optional[str] = None

@dataclass(frozen=True, slots=True)
class PlanAdvisory:
    advisory_id: str
    ecosystem: str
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
    packages: dict[PackageKey, str]  # (ecosystem, package) -> running version string

@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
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
    releases: dict[PackageKey, tuple[str, ...]]            # (eco, pkg) -> released strings sorted ascending by VersionKey
    version_keys: dict[tuple[str, str], VersionKey]        # (eco, version_str) -> VersionKey
    yanked_releases: dict[PackageKey, frozenset[str]]      # (eco, pkg) -> yanked released version strings
    frozen_deployments: frozenset[str]                     # deployment_ids frozen on ctx.day
    deployment_freezes: dict[str, tuple[tuple[int, int], ...]]  # deployment_id -> ((from, until), ...)

@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: str                 # exact released version string from ctx.releases[(ecosystem, package)]
```

**Engine Postconditions**:
1. Total slot cost `sum(1 for u in upgrades if u.ecosystem == "plain") + len({(u.ecosystem, u.package, ctx.version_keys[(u.ecosystem, u.version)]) for u in upgrades if u.ecosystem != "plain"}) <= ctx.slots`.
2. Every upgrade targets a `deployment` with `(ctx.day % 7) in deployment.windows` and `deployment_id not in ctx.frozen_deployments`.
3. `(u.ecosystem, u.package)` is in `deployment.packages`, `u.version` is in `ctx.releases[(u.ecosystem, u.package)]` and NOT in `ctx.yanked_releases.get((u.ecosystem, u.package), frozenset())`, and `ctx.version_keys[(u.ecosystem, u.version)] > ctx.version_keys[(u.ecosystem, running)]`.
4. `(deployment_id, ecosystem, package)` triples are unique in the returned plan.
5. **Rule 4 completeness**: If `slot_cost < ctx.slots`, no remaining `(deployment_id, ecosystem, package)` on an eligible non-frozen deployment has any non-yanked released version `v > running` that lies outside every range of at least one open exposure on that `(deployment_id, ecosystem, package)`. Also, if an already-chosen non-`plain` slot `(ecosystem, package, ver_key)` can patch additional eligible deployments' open exposures for 0 extra slots, no eligible free closure is left unused by `baseline_plan` or `build_plan`.
6. Deterministic for identical `PlanningContext`; never mutates `ctx`.

### 4.2 Dashboard Contract (`app/server.py` <-> `app/static/dashboard.html`)

- `GET /dashboard` (no auth) serves `stage-2/app/static/dashboard.html`; `GET /static/{asset_path:path}` serves files in `stage-2/app/static/`. Zero requests to any external host.
- Client-side UI authenticates via `Authorization: Bearer <token>` against `GET /summary` and `GET /exposures?limit=50[&ecosystem=...]`.
- Must implement all `data-testid` attributes required by the spec:
  - `dashboard-token`, `dashboard-open`, `dashboard-refresh`, `dashboard-error`
  - `summary-day`, `summary-open-exposures`, `summary-overdue`, `summary-exploited-open`, `summary-risk` (plain decimal integers)
  - `exposures-ecosystem` (`<select>` with `""`, `"plain"`, `"wren"`, `"heron"`, `"crane"`)
  - `exposures` container whose direct children are solely `exposure-{deployment_id}/{advisory_id}` rows (first 50 from `GET /exposures`) with `...-package` (`"{ecosystem} {package}"`), `...-version`, `...-due` (plain decimal integer), `...-state` (`exploited` | `overdue` | `open`).
- Before `dashboard-open` succeeds, and whenever a token error occurs (including non-ops tokens like `team`/`feed`/`scanner` returning 403 or invalid/empty tokens returning 401), NO `summary-*` or `exposure-*` element is visible, and `dashboard-error` displays an error message.

---

## 5. Key Specification Invariants

1. **Version Equivalence vs. Stored Spelling**:
   - **Number**: `0|[1-9][0-9]{0,8}` (non-negative int, max 9 digits, no leading zero). Versions must be ASCII, `<= 64` chars, matching their ecosystem grammar.
   - **Equivalence**: Two versions are the same iff `version_key(eco, a) == version_key(eco, b)`.
     - `POST /releases`: `409 already_released` if any existing release of `(eco, pkg)` has the same `VersionKey`.
     - `POST /deployments/{id}/scans`: accepts any spelling equivalent to a released version; stores the scan's spelling on `deployment.packages` and opened/updated `exposures`.
     - `POST /advisories`: stores range bounds exactly as published (`introduced_raw`, `fixed_raw`) while comparing using `VersionKey`.
     - `POST /yanks`: resolves `version` by `VersionKey` against released versions of `(eco, pkg)`; returns `409 unknown_release` if absent, `409 already_yanked` if already yanked, else `200` with `version` as originally released.
     - `POST /plans`: stores and returns each upgrade's `version` as originally released.
2. **Canonical Idempotency & Stage-1 Import**:
   - Compute `body_canonical` from the parsed JSON request object **before** applying optional `"ecosystem": "plain"` defaults.
   - `POST /_test/import` accepts both `exposure-stage2-state-v1` and `exposure-stage1-state-v1`. Stage-1 imports assign `"plain"` to all packages and preserve `idempotency` records verbatim so pre-export retries return exact original responses.
3. **Request Check Order (§4)**:
   - Token (`401`) -> Caller role (`403`) -> Path IDs (`404`) -> `Idempotency-Key` + strict body/query validation (`422`) -> Idempotency replay / `409 idempotency_key_reuse` -> `409 stale_time` (`day < highest_accepted_day`) -> Domain state (`404` on `/freezes` unknown or other-team `deployment_id`, `409` on release/yank/advisory/plan conflicts).

---

## 6. Single-Writer Git Lock & Wave Schedule

1. **Wave 1 (`@1604567659/architect`)**: Commit `stage-2/ARCHITECTURE.md` (`architect <architect@example.invalid>`). Post compact header + full verbatim Stage-2 spec (<15,200 chars) and grant Wave-2 write lock to `@1604567659/systems`.
2. **Wave 2 (`@1604567659/systems`)**: Copy `stage-1/` to `stage-2/`, implement all Stage-2 systems/API/persistence/contract modules and `stage-2/tests/test_api.py`, verify Docker build & `pytest`, commit (`systems <systems@example.invalid>`), and transfer write lock + full commit SHA to `@1604567659/specialist`.
3. **Wave 3 (`@1604567659/specialist`)**: Implement Stage-2 decision engine (`stage-2/app/engine.py`) and dashboard UI (`stage-2/app/static/`), benchmark & optimize against `challenges/exposure/test/world_2.py` in `/tmp` (improving quarter loss while preserving <400ms latency), verify UI and engine tests, commit (`specialist <specialist@example.invalid>`), and transfer write lock + full commit SHA to `@1604567659/verifier`.
4. **Wave 4 (`@1604567659/verifier`)**: Run isolated harness (`--stage 2 --mode isolated`), adversarial spec checks, multi-seed `world_2.py` benchmark & latency gate, real browser dashboard verification, and maintainability audit against `HEAD`, issuing `VERDICT: APPROVE` or `VERDICT: REJECT`.
