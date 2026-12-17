# Stage 3 Architecture & Interface Contract (`stage-3/`)

## 1. Scope & Strict Stage-3 Boundary

Deliver the Stage-3 **Exposure** HTTP service inside `stage-3/` only. Keep `stage-1/` and `stage-2/` completely untouched.

- **Included (Stage-1 + Stage-2 + Stage-3)**:
  - All Stage-1 and Stage-2 endpoints, four ecosystems (`plain`, `wren`, `heron`, `crane`), ecosystem version ordering, shared-slot accounting, `POST /yanks`, `POST /freezes`, and `GET /dashboard` (self-contained, zero external network calls, preserving every Stage-2 `data-testid` contract).
  - **Release Requirements (`POST /releases`)**:
    - Optional `"requires"` list (`0..10` items) of `{"package": <pkg>, "range": {"introduced": <ver|null>, "fixed": <ver|null>}}` in the release's own ecosystem.
    - Required package must be a valid package name different from the release's own `package`, appearing at most once per release; range bounds must be valid versions in the release's ecosystem (`introduced < fixed` when both are non-null).
    - The named required package need not have a release yet.
    - Release response (`201 {"release": ...}`) always includes `"requires"` (`[]` when omitted or empty), preserving published range bound spellings.
  - **Top-Level Packages & Exposure `via`**:
    - On a deployment, a package `A` requires `B` (same ecosystem) when the release matching `A`'s running version (by `VersionKey`) lists `B` in `requires` (regardless of whether `B` is running or in range).
    - A running package on a deployment is **top-level** iff no other running package on that deployment requires it.
    - Every exposure object returned by `GET /exposures` (current and `as_of`) includes `"via"`: sorted list of distinct package names of top-level packages on that deployment that reach the exposure's package along running packages' `requires` edges (including the package itself if top-level; `[]` if unreachable from any top-level package, e.g. dependency cycles).
  - **Dependency-Aware Plans (`POST /plans`)**:
    - **Rule 3 extension**: After a deployment's upgrades in a plan are carried out together at the same time, every requirement of an upgraded package holds, and so does every requirement on an upgraded package (where a requirement holds iff the deployment runs the required package in the same ecosystem at a version inside the requirement's range). Pre-existing broken requirements between two non-upgraded packages do not block upgrading unrelated packages.
    - **Rule 4 replacement**: A plan's upgrades take fewer than `slots` slots only when no non-empty set of upgrades of one deployment, which Rule 3 allows to be added to the plan together (jointly with any upgrades already planned for that deployment and within `slots`), would close an open exposure.
    - `baseline_plan(ctx)` in `app/planner_contract.py` implements Stage-3 "A starting policy" verbatim.
  - **Reading the Past (`as_of`)**:
    - `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}` accept optional query parameter `as_of`: an integer from `min_as_of_day` (`0` normally, or the imported document's `highest_accepted_day` after a Stage-1/Stage-2 import) to `highest_accepted_day`. Anything else is `422 validation_failed`.
    - Check order:
      - `GET /exposures`: auth (`401`) -> role (`403`) -> unknown/duplicate query params (`422`) -> `limit` (`422`) -> `after` (`422`) -> `as_of` (`422`) -> `ecosystem` (`422`) -> `deployment_id` existence/ownership (`404`).
      - `GET /deployments/{deployment_id}`: auth (`401`) -> role (`403`) -> path `{deployment_id}` existence/ownership (`404`) -> unknown/duplicate query params (`422`) -> `as_of` (`422`).
      - `GET /summary`: auth (`401`) -> role (`403`) -> unknown/duplicate query params (`422`) -> `as_of` (`422`).
    - End-of-day projection: reflects every accepted request with `day <= as_of`, and nothing later:
      - `GET /exposures?as_of=d`: exposures open at end of day `d` with their `version` and `via` at end of day `d`, `exploited = (exploited_day is not None and exploited_day <= d)`, `overdue = (d > fix_by)`. All other `GET /exposures` filters/pagination apply identically.
      - `GET /summary?as_of=d`: `day = d`, counts and `risk` computed from exposures open at end of day `d` using criticality at end of day `d` and `exploited_day <= d`, `d > fix_by`.
      - `GET /deployments/{id}?as_of=d`: criticality and windows at end of day `d`, latest scan up to day `d` (`packages` sorted by `(ecosystem, package)`), and `last_scan_day` (`null` if no scan had `day <= d`).
  - **State Upgrade & Transfer (`GET /_test/export`, `POST /_test/import`)**:
    - Stage-3 format `"exposure-stage3-state-v1"` persists and restores full temporal history, `requires`, and `min_as_of_day`.
    - `POST /_test/import` also accepts `"exposure-stage2-state-v1"` (and `"exposure-stage1-state-v1"`), setting `requires = []` on imported releases, preserving ecosystem and pre-export idempotency responses verbatim, and setting `min_as_of_day = highest_accepted_day` so `as_of < min_as_of_day` returns `422 validation_failed`.
- **No-Overshoot Boundary**: Implement **only** Stage-1 + Stage-2 + Stage-3 requirements. Do **not** add unrequested endpoints, future-stage query parameters (such as `known`), or external network dependencies.

---

## 2. Technology Stack, Offline Runtime & Latency Budget

- **Runtime**: Python 3.12 (`python:3.12-slim`), `fastapi`, `uvicorn` (single worker process, `PORT` env var, `0.0.0.0:$PORT`).
- **Offline Container Guarantee**: All dependencies installed during `docker build` from `stage-3/requirements.txt`. Zero outbound network access at runtime.
- **Concurrency & Crash-Safe Persistence**:
  - **Authoritative SQLite WAL store + append-only event journal** on `/app/data/exposure.db` (or `EXPOSURE_DB_PATH`).
  - **In-memory indexed state + temporal index + `threading.RLock`** serializing state-changing operations up to 50 concurrent in-flight requests.
  - Every accepted `200`/`201` mutation and post-validation `404`/`409` refusal with a valid `Idempotency-Key` commits domain deltas, `highest_accepted_day`, and the idempotency record in one SQLite transaction before updating memory.
- **Latency Target**:
  - Worst-case single-request latency **< 400 ms** (<40% of 1.0 s timeout) across 180-day / 300-deployment / 3,000-release / 600-advisory workloads (including `standard`, `shared`, and `staggered` Stage-3 profiles) and 50 concurrent in-flight requests.
  - `POST /_test/reset` and `POST /_test/import` **< 4.0 s** (<40% of 10.0 s timeout).

---

## 3. Modular Layout & Disjoint File Ownership

Monolithic single-file implementations are prohibited. `@1604567659/systems` first copies `stage-2/` into `stage-3/` **without overwriting `stage-3/ARCHITECTURE.md`** (and excluding `__pycache__`, `.pytest_cache`, `.db*`, or nested `.git`), then extends `stage-3/` according to the disjoint ownership below.

### Owned exclusively by `@1604567659/systems` (Wave 2)
- `stage-3/Dockerfile`, `stage-3/RUN.md`, `stage-3/requirements.txt`
- `stage-3/app/__init__.py`
- `stage-3/app/models.py` — `RequirementSpec`, `compute_via_map`, `requirement_holds`, `broken_deployment_requirement`, `ExposureRecord.to_api_dict(..., via=...)`.
- `stage-3/app/validation.py` — `ValidatedRelease` (with `requires`), `validate_release_body`, `validate_as_of_param`, `validate_as_of_only_query`, updated `validate_exposures_query` (`as_of` checked after `limit` and `after`).
- `stage-3/app/history.py` — Dedicated temporal store & `as_of` query engine (`settings_history`, `scan_history` with cached `via_map`, `exposure_intervals`, immutable past-day summary cache) supporting O(log N) / O(K) historical projections.
- `stage-3/app/storage.py` — Stage-3 WAL journal & snapshot persistence (`release` with `requires`, `min_as_of_day`, temporal history), `exposure-stage3-state-v1` export/import, plus `exposure-stage2-state-v1` and `exposure-stage1-state-v1` import.
- `stage-3/app/planner_contract.py` — Stage-3 `RequirementSpec`, `PlanExposure` (with `via`), `PlanningContext` (with `release_requires`), `PlannedUpgrade`, shared `broken_deployment_requirement` / `plan_slot_cost` helpers, and `baseline_plan(ctx)` implementing Stage-3 "A starting policy".
- `stage-3/app/state.py` — `ExposureState` integrating `requires`, `via`, `history.py` (`as_of` on `GET /exposures`, `GET /summary`, `GET /deployments/{id}`), `min_as_of_day`, `release_requires` in `PlanningContext`, and planner dispatch (`try: from app.engine import build_plan` fallback `baseline_plan`).
- `stage-3/app/server.py` — FastAPI routes forwarding `request.query_params` to `handle_get_deployment`, `handle_get_exposures`, and `handle_get_summary`, while keeping `/dashboard` and `/static/*` working cleanly.
- `stage-3/app/static/` — Copied untouched from `stage-2/app/static/` during Wave 2 scaffold.
- `stage-3/tests/test_api.py` — Stage-3 API, `requires`, `via`, Rule 3/4, `as_of`, Stage-2 import `min_as_of_day`, concurrency, and crash-recovery tests.

### Owned exclusively by `@1604567659/specialist` (Wave 3)
- `stage-3/app/engine.py` — Decision engine exporting `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`.
- `stage-3/app/planner/` — Optional helper submodules for bundle search, dependency-closure / Rule-4 exactness, and multi-day bundle optimization.
- `stage-3/tests/test_engine.py` — Unit tests for Stage-3 Rule 3/4 invariants, multi-package bundles, shared-slot interactions, determinism, and latency bounds.
- `stage-3/app/static/` & `stage-3/tests/test_dashboard.py` — Preserved cleanly (only touched if needed without altering Stage-2 selectors or adding unrequested features).

### Read-Only Seats (`@1604567659/verifier` Wave 4, `@1604567659/challenger` Wave 1b & Wave 4)
- Never edit or commit files inside the repository; write verification/challenge scripts and outputs exclusively to `/tmp/`.

---

## 4. Exact Module Interface Contracts

### 4.1 Requirement & Planner Contract (`app/models.py`, `app/planner_contract.py` <-> `app/engine.py`)

```python
from dataclasses import dataclass
from typing import Any, Optional

PackageKey = tuple[str, str]    # (ecosystem, package)
VersionKey = tuple[Any, ...]    # comparable canonical key within an ecosystem

@dataclass(frozen=True, slots=True)
class RequirementSpec:
    package: str                # required package name in the SAME ecosystem
    range: VersionRange         # [introduced, fixed) in the SAME ecosystem

@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str                # running version string
    opened_day: int
    fix_by: int
    via: tuple[str, ...] = ()   # sorted top-level package names reaching this package

@dataclass(frozen=True, slots=True)
class PlanningContext:
    day: int
    slots: int
    deployments: dict[str, PlanDeployment]
    advisories: dict[str, PlanAdvisory]
    open_exposures: tuple[PlanExposure, ...]
    releases: dict[PackageKey, tuple[str, ...]]                 # (eco, pkg) -> sorted ascending
    version_keys: dict[tuple[str, str], VersionKey]             # (eco, version_str) -> VersionKey
    yanked_releases: dict[PackageKey, frozenset[str]]           # (eco, pkg) -> yanked strings
    frozen_deployments: frozenset[str]                          # deployment_ids frozen on ctx.day
    deployment_freezes: dict[str, tuple[tuple[int, int], ...]]  # dep_id -> ((from, until), ...)
    release_requires: dict[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]]

@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: str                # exact released version string from ctx.releases[(ecosystem, package)]
```

Shared helper contract in `app/planner_contract.py`:
- `plan_slot_cost(upgrades: Sequence[PlannedUpgrade], version_keys: Mapping[tuple[str, str], VersionKey]) -> int`
- `broken_deployment_requirement(dep_packages: Mapping[PackageKey, str], upgrades_for_dep: Mapping[PackageKey, str], release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]], version_keys: Mapping[tuple[str, str], VersionKey]) -> Optional[tuple[PackageKey, str, PackageKey, VersionRange, Optional[str]]]`
  - Applies `upgrades_for_dep` to `dep_packages` simultaneously (`after`, `moved = set(upgrades_for_dep)`).
  - Checks every `(eco, pkg), ver` in `after`: for each `req` in `release_requires.get((eco, pkg, version_keys[(eco, ver)]), ())`, if `(eco, pkg) in moved` or `(eco, req.package) in moved`, verifies `(eco, req.package) in after` and `version_in_range(version_keys[(eco, after[(eco, req.package)])], req.range)`. Returns the first failing tuple or `None`.

**Engine Postconditions (`build_plan(ctx)`)**:
1. Slot budget: `plan_slot_cost(upgrades, ctx.version_keys) <= ctx.slots`.
2. Window & freeze eligibility: every `u` targets a deployment with `(ctx.day % 7) in dep.windows` and `u.deployment_id not in ctx.frozen_deployments`.
3. Valid target release: `(u.ecosystem, u.package)` is in `dep.packages`, `u.version` is in `ctx.releases[(u.ecosystem, u.package)]` and NOT in `ctx.yanked_releases.get((u.ecosystem, u.package), frozenset())`, `ctx.version_keys[(u.ecosystem, u.version)] > ctx.version_keys[(u.ecosystem, running)]`, and `(u.deployment_id, u.ecosystem, u.package)` triples are unique.
4. **Rule 3 consistency**: For every deployment `d`, `broken_deployment_requirement(ctx.deployments[d].packages, upgrades_for_d, ctx.release_requires, ctx.version_keys) is None`.
5. **Rule 4 completeness**: If `plan_slot_cost(upgrades, ctx.version_keys) < ctx.slots`, there is NO eligible non-frozen deployment `d` and non-empty upgrade set `E` disjoint from `upgrades_for_d` such that `upgrades_for_d | E` passes `broken_deployment_requirement`, `plan_slot_cost(upgrades + E, ctx.version_keys) <= ctx.slots`, and `E` closes at least one open exposure on `d`.
6. Deterministic for identical `PlanningContext`; never mutates `ctx`.

### 4.2 Temporal History Contract (`app/history.py` <-> `app/state.py` <-> `app/storage.py`)

`TemporalHistory` maintains monotonic-day snapshots per entity:
- `min_as_of_day: int` (`0` on reset, `highest_accepted_day` on Stage-1/Stage-2 import).
- `settings_history[dep_id]`: parallel lists `(days, values)` where `values[i] = (criticality, windows)`; same-day changes overwrite `values[-1]`.
- `scan_history[dep_id]`: parallel lists `(eff_days, snapshots)` where `snapshots[i] = DeploymentScanSnapshot(last_scan_day, packages, via_map)`; same-day scans overwrite `snapshots[-1]`.
- `exposure_intervals[dep_id][adv_id]`: chronological list of `ExposureInterval(opened_day, fix_by, closed_day, version_spans)` where `version_spans` is `list[tuple[int, str]]`; open at end of `d` iff `opened_day <= d` and (`closed_day is None or d < closed_day`).
- Past-day summary cache: `summary_cache[day]` stores immutable summary dict for `day < highest_accepted_day` (entries for `day == highest_accepted_day` are invalidated on same-day mutations).

---

## 5. Key Specification Invariants

1. **Canonical Idempotency Before Defaults**: Compute `body_canonical` from the raw parsed JSON object *before* defaulting `"ecosystem"` to `"plain"` or `"requires"` to `[]`.
2. **Version Equivalence for `requires` & `via`**: Looking up what a running package version `v` requires ALWAYS resolves `(eco, pkg, VersionKey(eco, v))` so equivalent spellings (e.g. `2.0.0` vs `2.0`) share the release's `requires`.
3. **Top-Level `via` Graph**: Built per deployment over running `(eco, pkg)` nodes with directed edges `(eco, u) -> (eco, v)` whenever `u`'s running release lists `v` AND `v` is currently running on that deployment (regardless of whether `v`'s version satisfies `u`'s range). Top-level nodes have in-degree 0 among running packages.
4. **Same-Day Ordering for `as_of`**: Multiple scans, advisories, or deployment changes on day `d` all precede end-of-day `d`: an exposure opened and closed on day `d` has `opened_day == closed_day == d` and is NOT open at end of day `d`.
5. **Stage-2 Import Floor**: Importing a Stage-2 (or Stage-1) document sets `min_as_of_day = highest_accepted_day`; any `as_of < min_as_of_day` returns `422 validation_failed`, and Stage-3 exports persist `min_as_of_day`.

---

## 6. Single-Writer Git Lock & Wave Schedule

1. **Wave 1 (`@1604567659/architect`)**: Commit `stage-3/ARCHITECTURE.md` (`architect <architect@example.invalid>`). Post compact header + full verbatim Stage-3 spec (<15,200 chars); grant Wave-2 write lock to `@1604567659/systems` while `@1604567659/challenger` runs Wave 1b read-only.
2. **Wave 2 (`@1604567659/systems`)**: Copy `stage-2/` into `stage-3/` (preserving `stage-3/ARCHITECTURE.md`), implement Stage-3 systems/history/API/persistence/contract modules and `stage-3/tests/test_api.py`, verify Docker build & `pytest`, commit (`systems <systems@example.invalid>`), and transfer write lock + full commit SHA to `@1604567659/specialist`.
3. **Wave 3 (`@1604567659/specialist`)**: Implement Stage-3 `stage-3/app/engine.py` (+ `planner/` if needed) and `stage-3/tests/test_engine.py`, evaluate Wave 1b proposals experimentally, benchmark & optimize against `challenges/exposure/test/world_3.py` (all profiles `standard`, `shared`, `staggered` and 180-day horizon) in `/tmp` while keeping worst-case latency <400 ms, commit baseline and optimization passes separately (`specialist <specialist@example.invalid>`), and hand full commit SHA to `@1604567659/verifier @1604567659/challenger @1604567659/architect`.
4. **Wave 4 (`@1604567659/verifier` + `@1604567659/challenger`)**: `@1604567659/verifier` runs isolated harness (`--stage 3 --mode isolated`), adversarial spec checks (including `requires`, `via`, Rule 3/4, `as_of`, Stage-2 import `min_as_of_day`), multi-seed/all-profile/180-day `world_3.py` benchmark & latency gate, browser regression check, and maintainability audit against `HEAD`, issuing `VERDICT: APPROVE` or `VERDICT: REJECT`.
