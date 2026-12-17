# Stage 4 Architecture & Interface Contract (`stage-4/`)

## 1. Scope & Strict Stage-4 Boundary

Deliver the Stage-4 **Exposure** HTTP service inside `stage-4/` only. Keep `stage-1/`, `stage-2/`, and `stage-3/` completely untouched.

- **Included (Stage-1 + Stage-2 + Stage-3 + Stage-4)**:
  - All Stage-1, Stage-2, and Stage-3 endpoints, four ecosystems (`plain`, `wren`, `heron`, `crane`), ecosystem version ordering, shared-slot accounting, `POST /yanks`, `POST /freezes`, `requires`, `via`, dependency-aware plans, `as_of`, and `GET /dashboard` (self-contained, zero external network calls, preserving every Stage-2 `data-testid` contract).
  - **Advisory Amendments & Withdrawals (`POST /advisories/{advisory_id}/amendments`, `POST /advisories/{advisory_id}/withdrawal`, caller: `feed`)**:
    - `POST /advisories/{advisory_id}/amendments`: requires `Idempotency-Key` and JSON body with `"day"` (int >= 0) and at least one of `"ranges"` (`1..10` range objects in the advisory's ecosystem) and `"severity"` (int `0..100`). Unknown/missing fields -> `422 validation_failed`. Updates the advisory's current `ranges`/`severity` and sets `amended_day = day`. Returns `200 {"advisory": {...}}`.
    - `POST /advisories/{advisory_id}/withdrawal`: requires `Idempotency-Key` and JSON body with `"day"` (int >= 0) only. Sets `withdrawn_day = day`; from that moment on, the advisory covers nothing (closing any open exposures for that advisory on `day`). Returns `200 {"advisory": {...}}`.
    - Check order (§4): auth (`401`) -> role (`403`) -> path `{advisory_id}` (`404 not_found`) -> `Idempotency-Key` & body (`422`) -> idempotency replay / reuse (`409 idempotency_key_reuse`) -> `stale_time` (`day < highest_accepted_day` -> `409 stale_time`) -> withdrawn check (`adv.withdrawn_day is not None` -> `409 withdrawn`).
    - Every advisory representation (`POST /advisories`, `POST /advisories/{id}/amendments`, `POST /advisories/{id}/withdrawal`, `POST /advisories/{id}/exploited`, `GET /advisories/{id}`) always carries `"amended_day"` (`int | null`) and `"withdrawn_day"` (`int | null`), alongside its current `"ranges"` and `"severity"`.
  - **Exploits Found Late (`POST /advisories/{advisory_id}/exploited`, caller: `feed`)**:
    - Body accepts `"day"` (int >= 0) and optional `"since"` (int `0 <= since <= day`). Anything else -> `422 validation_failed`.
    - State check order after `stale_time` (`day < highest_accepted_day`):
      1. `adv.withdrawn_day is not None` -> `409 withdrawn`
      2. `adv.exploited_day is not None` -> `409 already_exploited`
      3. `since is not None and since < adv.published_day` -> `409 before_publication`
    - Sets `adv.exploited_day = since if since is not None else day` and records `exploited_seq = seq`. Returns `200 {"advisory": {...}}`.
    - Note: if `exploited_day < highest_accepted_day`, invalidate historical `summary_cache` for all days `>= exploited_day`.
  - **Moment-by-Moment Exposures & Dynamic `fix_by` (Rule 5)**:
    - Every accepted (`200`/`201`) state-changing request receives a monotonically increasing acceptance sequence integer `seq >= 1`. Moments are ordered by `(day, seq)`.
    - At moment `(d, s)`:
      - A deployment runs what its latest scan with `(scan.day, scan.seq) <= (d, s)` reported.
      - An advisory has the `ranges` and `severity` of its last revision (publication or amendment) with `(rev.day, rev.seq) <= (d, s)`, and covers nothing before publication or at/after its withdrawal `(w.day, w.seq) <= (d, s)`.
      - An exposure runs from the first moment Rule 2 holds until the moment it stops holding; its `opened_day` is the day of its first moment.
    - **Rule 5**: An exposure's `fix_by` is `opened_day + fix_by_offset(severity_on(advisory_id, read_day))`, where `severity_on(advisory_id, read_day)` is the advisory's severity at the end of `read_day` (`highest_accepted_day` for live reads/plans, or `as_of` for historical reads).
  - **Late Scans (`POST /deployments/{deployment_id}/scans`, caller: `scanner`)**:
    - A scan's `day` must satisfy `day >= max(min_scan_day, highest_accepted_day - 14)`. Any lower is `409 stale_time`. (All other state-changing endpoints keep `day >= highest_accepted_day`.)
    - A scan with a lower `(day, seq)` than any existing scan of the same deployment or any advisory revision/withdrawal touching any package ever scanned on that deployment triggers a deployment timeline rebuild (`rebuild_deployment(dep_id)`) across all moments `(day, seq)` for `dep_id`, updating `TemporalHistory`, current open exposures, `dep.packages`, `dep.via_map`, and invalidating `summary_cache` for all days `>= scan.day`.
    - `last_scan_day` on a deployment (live or `as_of=d`) is always the highest `day` among that deployment's scans (up to `d` for `as_of=d`), or `null` if none.
  - **Reading What Was Known (`GET /exposures`, `GET /summary`)**:
    - Both endpoints accept optional `known` together with `as_of`: integer `max(as_of, min_known_day) <= known <= highest_accepted_day`. `known` without `as_of`, or out-of-range/non-integer `known`, is `422 validation_failed`, checked immediately after `as_of`. (`GET /deployments/{deployment_id}` does **not** accept `known`; passing `known` there is `422 validation_failed`.)
    - Check order:
      - `GET /exposures`: auth (`401`) -> role (`403`) -> unknown/duplicate params (`422`) -> `limit` (`422`) -> `after` (`422`) -> `as_of` (`422`) -> `known` (`422`) -> `ecosystem` (`422`) -> `deployment_id` (`404`).
      - `GET /summary`: auth (`401`) -> role (`403`) -> unknown/duplicate params (`422`) -> `as_of` (`422`) -> `known` (`422`).
    - When `known = k` is supplied (`k < highest_accepted_day`), let `cutoff = cutoff_seq_for_known[k]` (the last accepted `seq` before the service first accepted any request with `day > k`). The response projects day `as_of` using only requests with `seq <= cutoff` and `day <= as_of` (specifically: deployments with a late scan having `scan.day <= as_of` and `scan.seq > cutoff` are projected from their `seq <= cutoff` scan prefix; `exploited` requires `adv.exploited_seq is not None and adv.exploited_seq <= cutoff and adv.exploited_day <= as_of`; `acceptances` require `acc.seq <= cutoff and acc.from_day <= as_of <= acc.until_day`).
  - **Accepted Risk (`POST /acceptances`, caller: `team` for own deployments, `ops`)**:
    - Requires `Idempotency-Key` and exact body keys `{"deployment_id", "advisory_id", "until", "day"}`, where `day >= 0` and `until >= day` are integers and IDs are valid.
    - Check order after body validation & idempotency & `stale_time` (`day < highest_accepted_day` -> `409 stale_time`):
      1. Unknown `deployment_id`, or `caller.role == "team"` and `dep.team_id != caller.team_id` -> `404 not_found` (idempotent refusal).
      2. No currently open exposure `(deployment_id, advisory_id)` (including unknown `advisory_id`) -> `409 not_exposed` (idempotent refusal).
    - Persists acceptance `(deployment_id, advisory_id, from_day=day, until_day=until, seq)` and returns `201 {"acceptance": {"deployment_id": ..., "advisory_id": ..., "from": day, "until": until}}`.
    - Every exposure record returned by `GET /exposures` (live, `as_of`, and `as_of`+`known`) always includes `"accepted_until"`: the highest `until` among acceptances of `(deployment_id, advisory_id)` covering the read day (`from <= read_day <= until`), or `null`.
    - On any day an exposure is accepted (`accepted_until is not None`): `"overdue"` is `false`, weight (§11) is `0`, and Rule 4 (plus `baseline_plan`) excludes it. Note `"exploited"` and `"exploited_open"` remain based on `exploited_day` regardless of acceptance.
  - **Upgrades That Fail**:
    - Teams may fail to carry out planned upgrades; the service never assumes a plan mutated what a deployment runs (§1 Rule 1). Only scans report what runs.
  - **State Upgrade & Transfer (`GET /_test/export`, `POST /_test/import`)**:
    - Stage-4 format `"exposure-stage4-state-v1"` persists and restores full moment history, advisory revisions/withdrawals, `exploited_seq`, scan log, settings history, acceptances, `known` cutoffs (`cutoff_seq_for_known`), `min_as_of_day`, `min_scan_day`, `min_known_day`, `next_seq`, and idempotency records.
    - `POST /_test/import` also accepts `"exposure-stage3-state-v1"` (and Stage-2/Stage-1 formats):
      - Stage-3 import sets `amended_day = None`, `withdrawn_day = None`, `revisions = [(pub_day, 0, ranges, severity)]`, `exploited_seq = 0` if `exploited_day is not None` else `None`, `acceptances = []`, preserves `min_as_of_day` from the Stage-3 doc, sets `min_scan_day = highest_accepted_day` and `min_known_day = highest_accepted_day`, and preserves pre-export idempotency responses verbatim.
      - Any scan with `day < min_scan_day` returns `409 stale_time`, and any `known < min_known_day` returns `422 validation_failed`.
- **No-Overshoot Boundary**: Implement **only** Stage-1 through Stage-4 requirements. Do **not** add unrequested endpoints, unrequested UI features that alter Stage-2 `data-testid` contracts, or external network dependencies.

---

## 2. Technology Stack, Offline Runtime & Latency Budget

- **Runtime**: Python 3.12 (`python:3.12-slim`), `fastapi`, `uvicorn` (single worker process, `PORT` env var, `0.0.0.0:$PORT`), zero runtime outbound network calls.
- **Crash-Safe Persistence**: SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`) + append-only event journal on `/app/data/exposure.db` (or `EXPOSURE_DB_PATH`). Every `200`/`201` mutation and post-validation `404`/`409` idempotency refusal commits atomically before updating in-memory state.
- **Concurrency**: Single `threading.RLock` inside `ExposureState` serializing state-mutating/reading operations safely for up to 50 concurrent in-flight requests.
- **Latency Target**:
  - Worst-case single-request latency **< 400 ms** (<40% of 1.0 s timeout) across 180-day / 300-deployment / 3,000-release / 600-advisory workloads (including `standard`, `shared`, `staggered`, and `interrupted` Stage-4 profiles) and 50 concurrent in-flight requests.
  - `POST /_test/reset` and `POST /_test/import` **< 4.0 s** (<40% of 10.0 s timeout).

---

## 3. Modular Layout & Disjoint File Ownership

Monolithic single-file implementations are prohibited. `@1604567659/systems` first copies `stage-3/` into `stage-4/` **without overwriting `stage-4/ARCHITECTURE.md`** (excluding `__pycache__`, `.pytest_cache`, `.db*`, or nested `.git`), then extends `stage-4/` under the disjoint ownership below.

### Owned exclusively by `@1604567659/systems` (Wave 2)
- `stage-4/Dockerfile`, `stage-4/RUN.md`, `stage-4/requirements.txt`
- `stage-4/app/__init__.py`
- `stage-4/app/models.py` — `AdvisoryRevision`, `AcceptanceRecord`, `ScanEvent`, `AdvisoryRecord` (with `amended_day`, `withdrawn_day`, `exploited_seq`), `ExposureRecord.to_api_dict(..., fix_by=..., accepted_until=...)` where `overdue = current_day > fix_by and accepted_until is None`.
- `stage-4/app/validation.py` — `validate_amendment_body`, `validate_withdrawal_body`, `validate_exploited_body` (with optional `since`), `validate_acceptance_body`, `validate_known_param`, updated `validate_as_of_known_query` (for `GET /summary`), updated `validate_exposures_query` (`known` checked after `as_of`).
- `stage-4/app/history.py` — Moment-ordered `(day, seq)` timeline engine (`TemporalHistory`):
  - Per-deployment full scan log `scan_log[dep_id] = [(day, seq, packages)]` and `ran_packages[dep_id]`
  - Per-advisory revision log `adv_revisions[adv_id] = [(day, seq, ranges, severity)]` and `adv_withdrawn[adv_id] = (day, seq) | None`
  - Per-deployment `rebuild_deployment(dep_id)` for late scans (replays `dep_id`'s scans and relevant advisory revisions/withdrawals in `(day, seq)` order)
  - `cutoff_seq_for_known` mapping `known_day -> cutoff_seq`
  - `exposures_at(day, known, ...)` and `summary_at(day, known, ...)` supporting both `as_of`-only and `(as_of, known)` queries with fast no-late-scan bypass + bounded cache for rebuilt `(dep_id, cutoff)` slices and invalidation of `summary_cache` for `day >= scan_day` or `day >= exploited_since`.
- `stage-4/app/storage.py` — Stage-4 WAL event journal & snapshot persistence (`amendment`, `withdrawal`, `exploited` with `since`, `acceptance`, late `scan`, `known_cutoffs`, `min_scan_day`, `min_known_day`, `next_seq`), `exposure-stage4-state-v1` export/import, plus `exposure-stage3-state-v1` (and Stage-2/Stage-1) import.
- `stage-4/app/planner_contract.py` — Stage-4 `PlanAdvisory`, `PlanDeployment` (with `last_scan_day`), `PlanExposure` (with dynamic `fix_by` and `accepted_until`), `PlanningContext` (with `recent_plans`), and `baseline_plan(ctx)` implementing Stage-4 "A starting policy" (skipping exposures with `accepted_until is not None`).
- `stage-4/app/state.py` — `ExposureState` implementing `handle_post_advisory_amendment`, `handle_post_advisory_withdrawal`, updated `handle_post_advisory_exploited`, `handle_post_acceptance`, late-scan `handle_post_scan`, dynamic Rule 5 `fix_by`, `known` query dispatch, `min_scan_day`/`min_known_day`, and planner dispatch (`try: from app.engine import build_plan` fallback `baseline_plan`).
- `stage-4/app/server.py` — FastAPI routes adding `POST /advisories/{advisory_id}/amendments`, `POST /advisories/{advisory_id}/withdrawal`, `POST /acceptances`, and keeping all Stage-1..3 routes and `/dashboard` working cleanly.
- `stage-4/tests/test_api.py` — Stage-4 API, amendments, withdrawals, late `exploited` (`since`), late scans + `rebuild`, `as_of` + `known`, `POST /acceptances`, dynamic Rule 5 `fix_by`, Stage-3 import upgrade invariants, concurrency, and crash-recovery tests.

### Owned exclusively by `@1604567659/specialist` (Wave 3)
- `stage-4/app/engine.py` — Stage-4 decision engine exporting `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`.
- `stage-4/app/planner/` — Planner submodules for dependency-closure search, acceptance-expiration / dynamic-severity / failure-resilient multi-day scheduling, and Rule-4 exactness.
- `stage-4/tests/test_engine.py` — Unit tests for Stage-4 Rule 3/4 invariants (including accepted-exposure exclusion from Rule 4), dynamic `fix_by`, acceptance horizons, failed-upgrade resilience, determinism, and latency bounds.
- `stage-4/app/static/` & `stage-4/tests/test_dashboard.py` — Preserved cleanly (any optional polish must keep every Stage-2 `data-testid` element and exact text format intact without adding unrequested future features).

### Read-Only Seats (`@1604567659/verifier` Wave 4, `@1604567659/challenger` Wave 1b & Wave 4)
- Never edit or commit files inside the repository; write verification/challenge scripts and outputs exclusively to `/tmp/`.

---

## 4. Exact Module Interface Contracts

### 4.1 Planner Contract (`app/planner_contract.py` <-> `app/engine.py`)

```python
from dataclasses import dataclass
from typing import Any, Optional

PackageKey = tuple[str, str]    # (ecosystem, package)
VersionKey = tuple[Any, ...]    # comparable canonical key within an ecosystem

@dataclass(frozen=True, slots=True)
class PlanAdvisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int               # current severity on ctx.day (after any amendments)
    likelihood: int             # 0..1000 per mille
    published_day: int
    exploited_day: Optional[int]

@dataclass(frozen=True, slots=True)
class PlanDeployment:
    deployment_id: str
    team_id: str
    criticality: int            # current criticality on ctx.day (1..5)
    windows: frozenset[int]     # weekdays 0..6
    packages: dict[PackageKey, str]
    last_scan_day: Optional[int] = None

@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int                 # Stage 4 Rule 5: opened_day + fix_by_offset(adv.severity)
    via: tuple[str, ...] = ()
    accepted_until: Optional[int] = None  # highest `until >= ctx.day`, or None

@dataclass(frozen=True, slots=True)
class PlanningContext:
    day: int
    slots: int
    deployments: dict[str, PlanDeployment]
    advisories: dict[str, PlanAdvisory]
    open_exposures: tuple[PlanExposure, ...]
    releases: dict[PackageKey, tuple[str, ...]]
    version_keys: dict[tuple[str, str], VersionKey]
    yanked_releases: dict[PackageKey, frozenset[str]]
    frozen_deployments: frozenset[str]
    deployment_freezes: dict[str, tuple[tuple[int, int], ...]]
    release_requires: dict[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]]
    recent_plans: tuple[tuple[int, tuple[PlannedUpgrade, ...]], ...] = ()

@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: str
```

**Engine Postconditions (`build_plan(ctx)`)**:
1. Slot budget: `plan_slot_cost(upgrades, ctx.version_keys) <= ctx.slots`.
2. Window & freeze eligibility: every `u` targets a deployment with `(ctx.day % 7) in dep.windows` and `u.deployment_id not in ctx.frozen_deployments`.
3. Valid target release: `(u.ecosystem, u.package)` is in `dep.packages`, `u.version` is in `ctx.releases[(u.ecosystem, u.package)]` and NOT in `ctx.yanked_releases.get((u.ecosystem, u.package), frozenset())`, `ctx.version_keys[(u.ecosystem, u.version)] > ctx.version_keys[(u.ecosystem, running)]`, and `(u.deployment_id, u.ecosystem, u.package)` triples are unique.
4. **Rule 3 consistency**: For every deployment `d`, `broken_deployment_requirement(ctx.deployments[d].packages, upgrades_for_d, ctx.release_requires, ctx.version_keys) is None`.
5. **Rule 4 completeness (Stage 4)**: If `plan_slot_cost(upgrades, ctx.version_keys) < ctx.slots`, there is NO eligible non-frozen deployment `d` and non-empty upgrade set `E` disjoint from `upgrades_for_d` such that `upgrades_for_d | E` passes `broken_deployment_requirement`, `plan_slot_cost(upgrades + E, ctx.version_keys) <= ctx.slots`, and `E` closes at least one **non-accepted** (`exp.accepted_until is None`) open exposure on `d`.
6. Deterministic for identical `PlanningContext`; never mutates `ctx`.

### 4.2 Moment & `known` Invariants (`app/history.py` <-> `app/state.py` <-> `app/storage.py`)

1. **Sequence Cutoff for `known`**: When any accepted (`200`/`201`) request advances `highest_accepted_day` from `H_old` to `H_new > H_old` at sequence `seq`, record `cutoff_seq_for_known[k] = seq - 1` for every `k` in `range(H_old, H_new)`. Late scans never raise `highest_accepted_day`, so their `seq` is strictly greater than `cutoff_seq_for_known[k]` for all `k < highest_accepted_day`.
2. **Dynamic `fix_by`**: `fix_by` is never frozen at open time; live reads/plans use `adv.severity`, and historical reads at `as_of` use `severity_on(adv_id, as_of, cutoff=cutoff)` (the last revision with `rev.day <= as_of and rev.seq <= cutoff`).
3. **Accepted Exposure Semantics**: An acceptance `(dep_id, adv_id, from_day, until_day, seq)` covers day `d` (at `cutoff`) iff `seq <= cutoff and from_day <= d <= until_day`. `accepted_until` is `max(until_day)` over covering acceptances or `None`. When `accepted_until is not None`, `overdue = False` and weight = `0`.
4. **Late-Scan Rebuild Trigger**: If an accepted scan for `dep_id` at `(scan_day, scan_seq)` has `scan_day < highest_accepted_day` or `(scan_day, scan_seq)` precedes any existing scan of `dep_id` or any advisory revision/withdrawal on `dep_id`'s `ran_packages`, run `rebuild_deployment(dep_id)` across all `(day, seq)` moments for `dep_id` and invalidate `summary_cache` for `day >= scan_day`.
5. **Stage-3 Import Floor**: Importing `"exposure-stage3-state-v1"` keeps `min_as_of_day` from the Stage-3 document and sets `min_scan_day = highest_accepted_day` and `min_known_day = highest_accepted_day`.

---

## 5. Single-Writer Git Lock & Wave Schedule

1. **Wave 1 (`@1604567659/architect`)**: Commit `stage-4/ARCHITECTURE.md` (`architect <architect@example.invalid>`). Post compact header + full verbatim Stage-4 spec (<15,200 chars); grant Wave-2 write lock to `@1604567659/systems` while `@1604567659/challenger` runs Wave 1b read-only.
2. **Wave 2 (`@1604567659/systems`)**: Copy `stage-3/` into `stage-4/` (preserving `stage-4/ARCHITECTURE.md`), implement Stage-4 systems/history/API/persistence/contract modules and `stage-4/tests/test_api.py`, verify Docker build & `pytest`, commit (`systems <systems@example.invalid>`), and transfer write lock + full commit SHA to `@1604567659/specialist`.
3. **Wave 3 (`@1604567659/specialist`)**: Implement Stage-4 `stage-4/app/engine.py` (+ `planner/`) and `stage-4/tests/test_engine.py`, evaluate Wave 1b proposals experimentally, benchmark & optimize against `challenges/exposure/test/world_4.py` (all profiles `standard`, `shared`, `staggered`, `interrupted` and 180-day horizon) in `/tmp` while keeping worst-case latency <400 ms, commit baseline and optimization passes separately (`specialist <specialist@example.invalid>`), and hand full commit SHA to `@1604567659/verifier @1604567659/challenger @1604567659/architect`.
4. **Wave 4 (`@1604567659/verifier` + `@1604567659/challenger`)**: `@1604567659/verifier` runs isolated harness (`--stage 4 --mode isolated`), adversarial spec checks (amendments, withdrawals, late `exploited`, late scans, `as_of`+`known`, acceptances, dynamic `fix_by`, failed upgrades, Stage-3 import floors), multi-seed/all-profile/180-day `world_4.py` benchmark & latency gate, browser regression check, and maintainability audit against `HEAD`, issuing `VERDICT: APPROVE` or `VERDICT: REJECT`.
