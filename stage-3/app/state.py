"""In-memory indexed Stage-3 domain state, temporal history, concurrency control, idempotency, and planner dispatch."""

from __future__ import annotations

import bisect
import gc
import json
import threading
from typing import Any, Mapping, Optional

from app.history import TemporalHistory
from app.models import (
    AdvisoryRecord,
    CallerIdentity,
    DeploymentRecord,
    ExposureRecord,
    FreezeRecord,
    IdempotencyRecord,
    PackageKey,
    PlanRecord,
    ReleaseRecord,
    RequirementSpec,
    VersionKey,
    compute_fix_by,
    compute_via_map,
    compute_weight,
    parse_version,
)
from app.planner_contract import (
    PlanAdvisory,
    PlanDeployment,
    PlanExposure,
    PlanningContext,
)
from app.storage import (
    LoadedSnapshot,
    Storage,
    build_export_document,
    build_export_json,
    parse_and_validate_import,
)
from app.validation import (
    ApiError,
    canonical_json,
    parse_bearer_token,
    parse_json_object,
    validate_advisory_body,
    validate_as_of_only_query,
    validate_deployment_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_freeze_body,
    validate_idempotency_key,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_yank_body,
)

try:
    from app.engine import build_plan
except ImportError:
    from app.planner_contract import baseline_plan as build_plan


class ExposureState:
    """Thread-safe, crash-safe Stage-3 service state backed by SQLite WAL."""

    def __init__(self, db_path: str) -> None:
        self._lock = threading.RLock()
        self._storage = Storage(db_path)
        # Keep refcounting immediate while reducing Gen-2 cyclic GC pauses during hot POST /plans.
        gc.set_threshold(50000, 20, 20)

        # Primary state
        self._highest_accepted_day: int = 0
        self._min_as_of_day: int = 0
        self._teams: set[str] = set()
        self._active_tokens: dict[str, str] = {}  # caller_id -> token
        self._token_to_caller: dict[str, CallerIdentity] = {}
        self._used_tokens: set[str] = set()
        self._deployments: dict[str, DeploymentRecord] = {}
        self._releases: dict[tuple[str, str, str], ReleaseRecord] = {}
        self._yanks: dict[tuple[str, str, str], int] = {}
        self._advisories: dict[str, AdvisoryRecord] = {}
        self._exposures: dict[tuple[str, str], ExposureRecord] = {}
        self._freezes: list[FreezeRecord] = []
        self._plans: dict[int, PlanRecord] = {}
        self._idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        self._history: TemporalHistory = TemporalHistory.empty()

        # Secondary performance indexes
        self._sorted_deployment_ids: list[str] = []
        self._team_deployment_ids: dict[str, list[str]] = {}
        self._dep_exposures: dict[str, dict[str, ExposureRecord]] = {}
        self._pkg_to_deployments: dict[PackageKey, dict[str, str]] = {}
        self._pkg_to_advisories: dict[PackageKey, list[AdvisoryRecord]] = {}
        self._release_key_to_str: dict[PackageKey, dict[VersionKey, str]] = {}
        self._releases_by_pkg_keys: dict[PackageKey, list[VersionKey]] = {}
        self._releases_by_pkg_strs: dict[PackageKey, list[str]] = {}
        self._release_requires: dict[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]] = {}
        self._yanked_keys: dict[PackageKey, set[VersionKey]] = {}
        self._yanked_strs: dict[PackageKey, set[str]] = {}
        self._freezes_by_dep: dict[str, list[FreezeRecord]] = {}
        self._version_keys: dict[tuple[str, str], VersionKey] = {}

        # Cached immutable planner views (rebuilt incrementally on mutation)
        self._plan_deployments: dict[str, PlanDeployment] = {}
        self._plan_advisories: dict[str, PlanAdvisory] = {}
        self._plan_exposures: dict[tuple[str, str], PlanExposure] = {}
        self._plan_releases: dict[PackageKey, tuple[str, ...]] = {}
        self._plan_yanked: dict[PackageKey, frozenset[str]] = {}
        self._plan_freezes: dict[str, tuple[tuple[int, int], ...]] = {}

        snapshot = self._storage.load_snapshot()
        self._install_snapshot(snapshot)

    def close(self) -> None:
        with self._lock:
            self._storage.close()

    def _caller_from_id(self, caller_id: str) -> CallerIdentity:
        if caller_id in ("feed", "scanner", "ops"):
            return CallerIdentity(caller_id=caller_id, role=caller_id, team_id=None)
        if caller_id.startswith("team:"):
            team_id = caller_id[5:]
            return CallerIdentity(caller_id=caller_id, role="team", team_id=team_id)
        raise ValueError(f"invalid caller_id: {caller_id}")

    def _install_snapshot(self, snapshot: LoadedSnapshot) -> None:
        self._highest_accepted_day = snapshot.highest_accepted_day
        self._min_as_of_day = snapshot.min_as_of_day
        self._teams = set(snapshot.teams)
        self._active_tokens = dict(snapshot.active_tokens)
        self._token_to_caller = {
            tok: self._caller_from_id(cid)
            for cid, tok in self._active_tokens.items()
        }
        self._used_tokens = set(snapshot.used_tokens)
        self._deployments = dict(snapshot.deployments)
        self._releases = dict(snapshot.releases)
        self._yanks = dict(snapshot.yanks)
        self._advisories = dict(snapshot.advisories)
        self._exposures = dict(snapshot.exposures)
        self._freezes = list(snapshot.freezes)
        self._plans = dict(snapshot.plans)
        self._idempotency = dict(snapshot.idempotency)
        self._history = snapshot.history

        # Rebuild secondary indexes (releases & version keys first so via_map can be built)
        self._version_keys = {}
        pkg_pairs: dict[PackageKey, list[tuple[VersionKey, str]]] = {}
        self._release_key_to_str = {}
        self._release_requires = {}
        for (eco, pkg, ver), rel_rec in self._releases.items():
            vk = self._intern_version(eco, ver)
            pkg_key = (eco, pkg)
            pkg_pairs.setdefault(pkg_key, []).append((vk, ver))
            self._release_key_to_str.setdefault(pkg_key, {})[vk] = ver
            if rel_rec.requires:
                self._release_requires[(eco, pkg, vk)] = rel_rec.requires

        self._releases_by_pkg_keys = {}
        self._releases_by_pkg_strs = {}
        self._plan_releases = {}
        for pkg_key, pairs in pkg_pairs.items():
            pairs.sort(key=lambda item: item[0])
            self._releases_by_pkg_keys[pkg_key] = [p[0] for p in pairs]
            strs = [p[1] for p in pairs]
            self._releases_by_pkg_strs[pkg_key] = strs
            self._plan_releases[pkg_key] = tuple(strs)

        self._sorted_deployment_ids = sorted(self._deployments)
        self._team_deployment_ids = {t: [] for t in self._teams}
        self._dep_exposures = {dep_id: {} for dep_id in self._deployments}
        self._pkg_to_deployments = {}

        for dep_id in self._sorted_deployment_ids:
            dep = self._deployments[dep_id]
            self._team_deployment_ids.setdefault(dep.team_id, []).append(dep_id)
            for pkg_key, ver in dep.packages.items():
                self._pkg_to_deployments.setdefault(pkg_key, {})[dep_id] = ver
                self._intern_version(pkg_key[0], ver)
            dep.via_map = compute_via_map(
                dep.packages, self._release_requires, self._version_keys
            )

        self._pkg_to_advisories = {}
        for adv in self._advisories.values():
            self._pkg_to_advisories.setdefault((adv.ecosystem, adv.package), []).append(adv)

        for exp in self._exposures.values():
            self._dep_exposures.setdefault(exp.deployment_id, {})[exp.advisory_id] = exp
            self._intern_version(exp.ecosystem, exp.version)

        self._yanked_keys = {}
        self._yanked_strs = {}
        for eco, pkg, ver in self._yanks:
            vk = self._intern_version(eco, ver)
            pkg_key = (eco, pkg)
            self._yanked_keys.setdefault(pkg_key, set()).add(vk)
            self._yanked_strs.setdefault(pkg_key, set()).add(ver)
        self._plan_yanked = {
            pkg_key: frozenset(strs) for pkg_key, strs in self._yanked_strs.items()
        }

        self._freezes_by_dep = {}
        for freeze in self._freezes:
            self._freezes_by_dep.setdefault(freeze.deployment_id, []).append(freeze)
        self._plan_freezes = {
            dep_id: tuple(
                sorted((f.from_day, f.until_day) for f in flist)
            )
            for dep_id, flist in self._freezes_by_dep.items()
        }

        self._plan_deployments = {
            dep_id: self._make_plan_deployment(dep)
            for dep_id, dep in self._deployments.items()
        }
        self._plan_advisories = {
            adv_id: self._make_plan_advisory(adv)
            for adv_id, adv in self._advisories.items()
        }
        self._plan_exposures = {
            key: self._make_plan_exposure(
                exp,
                self._deployments[exp.deployment_id].via_map.get(
                    (exp.ecosystem, exp.package), ()
                ),
            )
            for key, exp in self._exposures.items()
        }

    @staticmethod
    def _make_plan_deployment(dep: DeploymentRecord) -> PlanDeployment:
        return PlanDeployment(
            deployment_id=dep.deployment_id,
            team_id=dep.team_id,
            criticality=dep.criticality,
            windows=dep.windows_set,
            packages=dict(dep.packages),
        )

    @staticmethod
    def _make_plan_advisory(adv: AdvisoryRecord) -> PlanAdvisory:
        return PlanAdvisory(
            advisory_id=adv.advisory_id,
            ecosystem=adv.ecosystem,
            package=adv.package,
            ranges=adv.ranges,
            severity=adv.severity,
            likelihood=adv.likelihood,
            published_day=adv.published_day,
            exploited_day=adv.exploited_day,
        )

    @staticmethod
    def _make_plan_exposure(exp: ExposureRecord, via: tuple[str, ...]) -> PlanExposure:
        return PlanExposure(
            deployment_id=exp.deployment_id,
            advisory_id=exp.advisory_id,
            ecosystem=exp.ecosystem,
            package=exp.package,
            version=exp.version,
            opened_day=exp.opened_day,
            fix_by=exp.fix_by,
            via=via,
        )

    def _intern_version(self, ecosystem: str, ver: str) -> VersionKey:
        cache_key = (ecosystem, ver)
        vk = self._version_keys.get(cache_key)
        if vk is None:
            vk = parse_version(ecosystem, ver)
            self._version_keys[cache_key] = vk
        return vk

    def _lookup_version_key(self, ecosystem: str, ver: str) -> VersionKey:
        vk = self._version_keys.get((ecosystem, ver))
        if vk is None:
            vk = parse_version(ecosystem, ver)
        return vk

    def _build_snapshot(self) -> LoadedSnapshot:
        return LoadedSnapshot(
            highest_accepted_day=self._highest_accepted_day,
            min_as_of_day=self._min_as_of_day,
            teams=self._teams,
            active_tokens=self._active_tokens,
            used_tokens=self._used_tokens,
            deployments=self._deployments,
            releases=self._releases,
            yanks=self._yanks,
            advisories=self._advisories,
            exposures=self._exposures,
            freezes=self._freezes,
            plans=self._plans,
            idempotency=self._idempotency,
            history=self._history,
        )

    # ------------------------------------------------------------------
    # Authentication & Authorization helpers (Steps 1 & 2 of §4)
    # ------------------------------------------------------------------

    def _authenticate(self, headers: Mapping[str, str]) -> CallerIdentity:
        token = parse_bearer_token(headers)
        caller = self._token_to_caller.get(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown or expired token")
        return caller

    @staticmethod
    def _authorize(caller: CallerIdentity, allowed_roles: tuple[str, ...]) -> None:
        if caller.role not in allowed_roles:
            raise ApiError(403, "forbidden", "caller is not allowed to perform this action")

    # ------------------------------------------------------------------
    # Idempotency helpers (Step 5 of §4 & §12)
    # ------------------------------------------------------------------

    def _check_idempotency(
        self,
        caller_id: str,
        key: str,
        method: str,
        path: str,
        body_canonical: str,
    ) -> Optional[tuple[int, str]]:
        existing = self._idempotency.get((caller_id, key))
        if existing is None:
            return None
        if (
            existing.method == method
            and existing.path == path
            and existing.body_canonical == body_canonical
        ):
            return (existing.status_code, existing.response_json)
        raise ApiError(
            409,
            "idempotency_key_reuse",
            "idempotency key already used with a different request",
        )

    def _commit_refusal(
        self,
        caller_id: str,
        key: str,
        method: str,
        path: str,
        body_canonical: str,
        err: ApiError,
    ) -> tuple[int, str]:
        """Persist and return a post-validation refusal (Step 6 or 7) for idempotent replay."""
        resp_json = json.dumps(err.to_dict(), separators=(",", ":"))
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method=method,
            path=path,
            body_canonical=body_canonical,
            status_code=err.status_code,
            response_json=resp_json,
        )
        with self._storage.transaction() as conn:
            self._storage.append_event(conn, "refusal", {}, idem=rec)
        self._idempotency[(caller_id, key)] = rec
        return (err.status_code, resp_json)

    # ------------------------------------------------------------------
    # Test / State Transfer endpoints (§4, §13, Stage-2/3 Upgrades)
    # ------------------------------------------------------------------

    def handle_reset(self, raw_body: bytes) -> None:
        data = parse_json_object(raw_body)
        req = validate_reset_body(data)

        teams = {tid for tid, _ in req.teams}
        active_tokens: dict[str, str] = {
            "feed": req.feed_token,
            "scanner": req.scanner_token,
            "ops": req.ops_token,
        }
        for tid, tok in req.teams:
            active_tokens[f"team:{tid}"] = tok
        used_tokens = set(active_tokens.values())

        deployments: dict[str, DeploymentRecord] = {}
        for dep_id, team_id, crit, windows in req.deployments:
            deployments[dep_id] = DeploymentRecord(
                deployment_id=dep_id,
                team_id=team_id,
                criticality=crit,
                windows=windows,
                windows_set=frozenset(windows),
                packages={},
                last_scan_day=None,
                via_map={},
            )

        snapshot = LoadedSnapshot(
            highest_accepted_day=0,
            min_as_of_day=0,
            teams=teams,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            deployments=deployments,
            releases={},
            yanks={},
            advisories={},
            exposures={},
            freezes=[],
            plans={},
            idempotency={},
            history=TemporalHistory.for_reset(deployments),
        )

        with self._lock:
            self._storage.replace_all(snapshot)
            self._install_snapshot(snapshot)
            gc.collect()

    def handle_export(self) -> dict[str, Any]:
        with self._lock:
            return build_export_document(self._build_snapshot())

    def handle_export_json(self) -> str:
        with self._lock:
            return build_export_json(self._build_snapshot())

    def handle_import(self, raw_body: bytes) -> None:
        doc = parse_json_object(raw_body)
        snapshot = parse_and_validate_import(doc)
        with self._lock:
            self._storage.replace_all(snapshot)
            self._install_snapshot(snapshot)
            gc.collect()

    # ------------------------------------------------------------------
    # Token rotation (§5)
    # ------------------------------------------------------------------

    def handle_post_tokens(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("ops",))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_token_body(body)
            body_canon = canonical_json(body)
            path = "/tokens"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            if req.team_id is not None:
                if req.team_id not in self._teams:
                    return self._commit_refusal(
                        caller.caller_id,
                        idem_key,
                        "POST",
                        path,
                        body_canon,
                        ApiError(404, "not_found", f"unknown team_id: {req.team_id}"),
                    )
                target_caller_id = f"team:{req.team_id}"
                resp_payload: dict[str, Any] = {
                    "token": {"team_id": req.team_id, "day": req.day}
                }
            else:
                assert req.role is not None
                target_caller_id = req.role
                resp_payload = {"token": {"role": req.role, "day": req.day}}

            if req.token in self._used_tokens:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "token_taken", "token is already in use or has been used"),
                )

            new_highest = max(self._highest_accepted_day, req.day)
            resp_json = json.dumps(resp_payload, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=200,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "token",
                    {"target": target_caller_id, "token": req.token},
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            old_token = self._active_tokens.get(target_caller_id)
            if old_token is not None:
                self._token_to_caller.pop(old_token, None)
            self._active_tokens[target_caller_id] = req.token
            self._token_to_caller[req.token] = self._caller_from_id(target_caller_id)
            self._used_tokens.add(req.token)
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (200, resp_json)

    # ------------------------------------------------------------------
    # Releases & Yanks (§6, Stage-2 Yanks, Stage-3 Requirements)
    # ------------------------------------------------------------------

    def handle_post_releases(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("feed",))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_release_body(body)
            body_canon = canonical_json(body)
            path = "/releases"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            pkg_key = (req.ecosystem, req.package)
            vk = self._lookup_version_key(req.ecosystem, req.version)
            if vk in self._release_key_to_str.get(pkg_key, {}):
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "already_released", "package version already released"),
                )

            rel_rec = ReleaseRecord(
                ecosystem=req.ecosystem,
                package=req.package,
                version=req.version,
                day=req.day,
                requires=req.requires,
            )
            rel_dict = rel_rec.to_api_dict()
            new_highest = max(self._highest_accepted_day, req.day)
            resp_json = json.dumps({"release": rel_dict}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=201,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "release",
                    dict(rel_dict),
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            self._releases[(req.ecosystem, req.package, req.version)] = rel_rec
            self._version_keys[(req.ecosystem, req.version)] = vk
            self._release_key_to_str.setdefault(pkg_key, {})[vk] = req.version
            if req.requires:
                self._release_requires[(req.ecosystem, req.package, vk)] = req.requires
            keys_list = self._releases_by_pkg_keys.setdefault(pkg_key, [])
            strs_list = self._releases_by_pkg_strs.setdefault(pkg_key, [])
            idx = bisect.bisect_left(keys_list, vk)
            keys_list.insert(idx, vk)
            strs_list.insert(idx, req.version)
            self._plan_releases[pkg_key] = tuple(strs_list)
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (201, resp_json)

    def handle_post_yanks(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("feed",))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_yank_body(body)
            body_canon = canonical_json(body)
            path = "/yanks"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            pkg_key = (req.ecosystem, req.package)
            vk = self._lookup_version_key(req.ecosystem, req.version)
            released_ver = self._release_key_to_str.get(pkg_key, {}).get(vk)
            if released_ver is None:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "unknown_release", "package version has not been released"),
                )

            if vk in self._yanked_keys.get(pkg_key, set()):
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "already_yanked", "release has already been yanked"),
                )

            new_highest = max(self._highest_accepted_day, req.day)
            resp_payload = {
                "yank": {
                    "ecosystem": req.ecosystem,
                    "package": req.package,
                    "version": released_ver,
                    "day": req.day,
                }
            }
            resp_json = json.dumps(resp_payload, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=200,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "yank",
                    {
                        "ecosystem": req.ecosystem,
                        "package": req.package,
                        "version": released_ver,
                        "day": req.day,
                    },
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            self._yanks[(req.ecosystem, req.package, released_ver)] = req.day
            self._yanked_keys.setdefault(pkg_key, set()).add(vk)
            yanked_set = self._yanked_strs.setdefault(pkg_key, set())
            yanked_set.add(released_ver)
            self._plan_yanked[pkg_key] = frozenset(yanked_set)
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (200, resp_json)

    # ------------------------------------------------------------------
    # Advisories (§7)
    # ------------------------------------------------------------------

    def handle_post_advisories(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("feed",))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_advisory_body(body)
            body_canon = canonical_json(body)
            path = "/advisories"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            if req.advisory_id in self._advisories:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "already_exists", "advisory_id already exists"),
                )

            adv = AdvisoryRecord(
                advisory_id=req.advisory_id,
                ecosystem=req.ecosystem,
                package=req.package,
                ranges=req.ranges,
                severity=req.severity,
                likelihood=req.likelihood,
                published_day=req.day,
                exploited_day=None,
            )

            pkg_key = (req.ecosystem, req.package)
            new_exposures: list[ExposureRecord] = []
            fix_by = compute_fix_by(req.day, req.severity)
            running_deps = self._pkg_to_deployments.get(pkg_key)
            if running_deps:
                for dep_id, ver_str in running_deps.items():
                    if adv.matches(self._intern_version(req.ecosystem, ver_str)):
                        new_exposures.append(
                            ExposureRecord(
                                deployment_id=dep_id,
                                advisory_id=adv.advisory_id,
                                ecosystem=req.ecosystem,
                                package=req.package,
                                version=ver_str,
                                opened_day=req.day,
                                fix_by=fix_by,
                            )
                        )

            new_highest = max(self._highest_accepted_day, req.day)
            adv_api_dict = adv.to_api_dict()
            resp_payload = {"advisory": adv_api_dict}
            resp_json = json.dumps(resp_payload, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=201,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "advisory",
                    {
                        "advisory": adv_api_dict,
                        "exposures": [
                            [
                                e.deployment_id,
                                e.advisory_id,
                                e.ecosystem,
                                e.package,
                                e.version,
                                e.opened_day,
                                e.fix_by,
                            ]
                            for e in new_exposures
                        ],
                    },
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            self._advisories[adv.advisory_id] = adv
            self._pkg_to_advisories.setdefault(pkg_key, []).append(adv)
            self._plan_advisories[adv.advisory_id] = self._make_plan_advisory(adv)
            for exp in new_exposures:
                key_pair = (exp.deployment_id, exp.advisory_id)
                self._exposures[key_pair] = exp
                self._dep_exposures[exp.deployment_id][exp.advisory_id] = exp
                dep_via = self._deployments[exp.deployment_id].via_map.get(pkg_key, ())
                self._plan_exposures[key_pair] = self._make_plan_exposure(exp, dep_via)
                self._history.record_exposure_open(
                    exp.deployment_id,
                    exp.advisory_id,
                    exp.opened_day,
                    exp.fix_by,
                    exp.version,
                )
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (201, resp_json)

    def handle_post_advisory_exploited(
        self, headers: Mapping[str, str], advisory_id: str, raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("feed",))

            adv = self._advisories.get(advisory_id)
            if adv is None:
                raise ApiError(404, "not_found", f"unknown advisory_id: {advisory_id}")

            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            day = validate_exploited_body(body)
            body_canon = canonical_json(body)
            path = f"/advisories/{advisory_id}/exploited"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            if adv.exploited_day is not None:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "already_exploited", "advisory already flagged exploited"),
                )

            new_highest = max(self._highest_accepted_day, day)
            adv_dict = adv.to_api_dict()
            adv_dict["exploited_day"] = day
            resp_json = json.dumps({"advisory": adv_dict}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=200,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "exploited",
                    {"advisory_id": advisory_id, "day": day},
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            adv.exploited_day = day
            self._plan_advisories[advisory_id] = self._make_plan_advisory(adv)
            self._history.invalidate_summary_day(day)
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (200, resp_json)

    def handle_get_advisory(
        self, headers: Mapping[str, str], advisory_id: str
    ) -> dict[str, Any]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("ops",))
            adv = self._advisories.get(advisory_id)
            if adv is None:
                raise ApiError(404, "not_found", f"unknown advisory_id: {advisory_id}")
            return {"advisory": adv.to_api_dict()}

    # ------------------------------------------------------------------
    # Deployments, Scans & Freezes (§8, Stage-2 Freezes, Stage-3 as_of)
    # ------------------------------------------------------------------

    def handle_post_scan(
        self, headers: Mapping[str, str], deployment_id: str, raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("scanner",))

            dep = self._deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"unknown deployment_id: {deployment_id}")

            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_scan_body(body)
            body_canon = canonical_json(body)
            path = f"/deployments/{deployment_id}/scans"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            pkg_vks: dict[PackageKey, VersionKey] = {}
            for pkg_key, ver in req.packages.items():
                vk = self._lookup_version_key(pkg_key[0], ver)
                if vk not in self._release_key_to_str.get(pkg_key, {}):
                    return self._commit_refusal(
                        caller.caller_id,
                        idem_key,
                        "POST",
                        path,
                        body_canon,
                        ApiError(
                            409,
                            "unknown_release",
                            f"unreleased package version: {pkg_key[0]}/{pkg_key[1]}@{ver}",
                        ),
                    )
                pkg_vks[pkg_key] = vk

            # Compute exposure delta while preserving opened_day & fix_by for continuing exposures
            existing_by_adv = self._dep_exposures[deployment_id]
            to_insert: list[ExposureRecord] = []
            to_update_ver: list[tuple[str, str, str]] = []  # (new_ver, dep_id, adv_id)
            matched_adv_ids: set[str] = set()

            for pkg_key, ver_str in req.packages.items():
                advs = self._pkg_to_advisories.get(pkg_key)
                if not advs:
                    continue
                vk = pkg_vks[pkg_key]
                for adv in advs:
                    if adv.matches(vk):
                        matched_adv_ids.add(adv.advisory_id)
                        existing_exp = existing_by_adv.get(adv.advisory_id)
                        if existing_exp is not None:
                            if existing_exp.version != ver_str:
                                to_update_ver.append((ver_str, deployment_id, adv.advisory_id))
                        else:
                            to_insert.append(
                                ExposureRecord(
                                    deployment_id=deployment_id,
                                    advisory_id=adv.advisory_id,
                                    ecosystem=pkg_key[0],
                                    package=pkg_key[1],
                                    version=ver_str,
                                    opened_day=req.day,
                                    fix_by=compute_fix_by(req.day, adv.severity),
                                )
                            )

            to_close = [
                adv_id for adv_id in existing_by_adv if adv_id not in matched_adv_ids
            ]

            new_highest = max(self._highest_accepted_day, req.day)
            dep_dict = {
                "deployment_id": dep.deployment_id,
                "team_id": dep.team_id,
                "criticality": dep.criticality,
                "windows": list(dep.windows),
                "packages": [
                    {"ecosystem": eco, "package": pkg, "version": req.packages[(eco, pkg)]}
                    for eco, pkg in sorted(req.packages)
                ],
                "last_scan_day": req.day,
            }
            resp_json = json.dumps({"deployment": dep_dict}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=200,
                response_json=resp_json,
            )

            old_pkgs = dep.packages
            packages_unchanged = old_pkgs == req.packages
            removed_pkgs = (
                []
                if packages_unchanged
                else [[eco, pkg] for eco, pkg in old_pkgs if (eco, pkg) not in req.packages]
            )
            upserted_pkgs = (
                []
                if packages_unchanged
                else [
                    [eco, pkg, ver]
                    for (eco, pkg), ver in req.packages.items()
                    if old_pkgs.get((eco, pkg)) != ver
                ]
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "scan",
                    {
                        "deployment_id": deployment_id,
                        "day": req.day,
                        "removed": removed_pkgs,
                        "upserted": upserted_pkgs,
                        "close": to_close,
                        "update_ver": [[adv_id, new_ver] for new_ver, _, adv_id in to_update_ver],
                        "insert": [
                            [
                                e.deployment_id,
                                e.advisory_id,
                                e.ecosystem,
                                e.package,
                                e.version,
                                e.opened_day,
                                e.fix_by,
                            ]
                            for e in to_insert
                        ],
                    },
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            # Apply in-memory updates after durable SQLite commit
            if not packages_unchanged:
                for old_pkg_key in dep.packages:
                    pkg_map = self._pkg_to_deployments.get(old_pkg_key)
                    if pkg_map is not None:
                        pkg_map.pop(deployment_id, None)
                        if not pkg_map:
                            self._pkg_to_deployments.pop(old_pkg_key, None)

                dep.packages = dict(req.packages)
                for pkg_key, ver in dep.packages.items():
                    self._pkg_to_deployments.setdefault(pkg_key, {})[deployment_id] = ver
                    self._version_keys[(pkg_key[0], ver)] = pkg_vks[pkg_key]
                new_via_map = compute_via_map(
                    dep.packages, self._release_requires, self._version_keys
                )
                dep.via_map = new_via_map
            else:
                new_via_map = dep.via_map

            dep.last_scan_day = req.day
            self._history.record_scan(deployment_id, req.day, dep.packages, via_map=new_via_map)
            self._plan_deployments[deployment_id] = self._make_plan_deployment(dep)

            for adv_id in to_close:
                existing_by_adv.pop(adv_id, None)
                key_pair = (deployment_id, adv_id)
                self._exposures.pop(key_pair, None)
                self._plan_exposures.pop(key_pair, None)
                self._history.record_exposure_close(deployment_id, adv_id, req.day)

            for new_ver, _, adv_id in to_update_ver:
                exp = existing_by_adv[adv_id]
                exp.version = new_ver
                self._history.record_exposure_version_update(
                    deployment_id, adv_id, req.day, new_ver
                )

            for exp in to_insert:
                existing_by_adv[exp.advisory_id] = exp
                key_pair = (deployment_id, exp.advisory_id)
                self._exposures[key_pair] = exp
                self._history.record_exposure_open(
                    deployment_id, exp.advisory_id, exp.opened_day, exp.fix_by, exp.version
                )

            # Refresh PlanExposure for all open exposures on this deployment so `via` stays exact.
            if not packages_unchanged:
                for adv_id, exp in existing_by_adv.items():
                    via = new_via_map.get((exp.ecosystem, exp.package), ())
                    self._plan_exposures[(deployment_id, adv_id)] = self._make_plan_exposure(
                        exp, via
                    )
            else:
                for new_ver, _, adv_id in to_update_ver:
                    exp = existing_by_adv[adv_id]
                    via = new_via_map.get((exp.ecosystem, exp.package), ())
                    self._plan_exposures[(deployment_id, adv_id)] = self._make_plan_exposure(
                        exp, via
                    )
                for exp in to_insert:
                    via = new_via_map.get((exp.ecosystem, exp.package), ())
                    self._plan_exposures[(deployment_id, exp.advisory_id)] = (
                        self._make_plan_exposure(exp, via)
                    )

            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (200, resp_json)

    def handle_get_deployment(
        self,
        headers: Mapping[str, str],
        deployment_id: str,
        query_params: Any = None,
    ) -> dict[str, Any]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("team", "ops"))
            dep = self._deployments.get(deployment_id)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                raise ApiError(404, "not_found", f"unknown deployment_id: {deployment_id}")
            as_of = validate_as_of_only_query(
                query_params,
                min_day=self._min_as_of_day,
                max_day=self._highest_accepted_day,
            )
            if as_of is None or as_of == self._highest_accepted_day:
                return {"deployment": dep.to_api_dict()}
            return {"deployment": self._history.deployment_api_dict_at(dep, as_of)}

    def handle_post_deployment_change(
        self, headers: Mapping[str, str], deployment_id: str, raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("ops",))

            dep = self._deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"unknown deployment_id: {deployment_id}")

            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_deployment_change_body(body)
            body_canon = canonical_json(body)
            path = f"/deployments/{deployment_id}/changes"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            new_crit = req.criticality if req.criticality is not None else dep.criticality
            new_windows = req.windows if req.windows is not None else dep.windows
            new_highest = max(self._highest_accepted_day, req.day)

            dep_dict = dep.to_api_dict()
            dep_dict["criticality"] = new_crit
            dep_dict["windows"] = list(new_windows)
            resp_json = json.dumps({"deployment": dep_dict}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=200,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "change",
                    {
                        "deployment_id": deployment_id,
                        "day": req.day,
                        "criticality": new_crit,
                        "windows": list(new_windows),
                    },
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            dep.criticality = new_crit
            dep.windows = new_windows
            dep.windows_set = frozenset(new_windows)
            self._history.record_settings_change(deployment_id, req.day, new_crit, new_windows)
            self._plan_deployments[deployment_id] = self._make_plan_deployment(dep)
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (200, resp_json)

    def handle_post_freezes(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("team", "ops"))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_freeze_body(body)
            body_canon = canonical_json(body)
            path = "/freezes"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            dep = self._deployments.get(req.deployment_id)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(404, "not_found", f"unknown deployment_id: {req.deployment_id}"),
                )

            freeze = FreezeRecord(
                deployment_id=req.deployment_id,
                from_day=req.from_day,
                until_day=req.until_day,
                day=req.day,
            )
            new_highest = max(self._highest_accepted_day, req.day)
            freeze_dict = freeze.to_api_dict()
            resp_json = json.dumps({"freeze": freeze_dict}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=201,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "freeze",
                    dict(freeze_dict),
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            self._freezes.append(freeze)
            dep_freezes = self._freezes_by_dep.setdefault(freeze.deployment_id, [])
            dep_freezes.append(freeze)
            self._plan_freezes[freeze.deployment_id] = tuple(
                sorted((f.from_day, f.until_day) for f in dep_freezes)
            )
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (201, resp_json)

    # ------------------------------------------------------------------
    # Exposures (§9, Stage-2 ecosystem filter, Stage-3 via & as_of)
    # ------------------------------------------------------------------

    def handle_get_exposures(
        self, headers: Mapping[str, str], query_params: Any
    ) -> dict[str, Any]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("team", "ops"))
            query = validate_exposures_query(
                query_params,
                min_as_of_day=self._min_as_of_day,
                max_as_of_day=self._highest_accepted_day,
            )

            if query.deployment_id is not None:
                dep = self._deployments.get(query.deployment_id)
                if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                    raise ApiError(404, "not_found", f"unknown deployment_id: {query.deployment_id}")
                dep_ids = [query.deployment_id]
            elif caller.role == "team":
                assert caller.team_id is not None
                dep_ids = self._team_deployment_ids.get(caller.team_id, [])
            else:
                dep_ids = self._sorted_deployment_ids

            start_idx = 0
            after_dep: Optional[str] = None
            after_adv: Optional[str] = None
            if query.after is not None:
                after_dep, after_adv = query.after
                start_idx = bisect.bisect_left(dep_ids, after_dep)

            if query.as_of is not None and query.as_of < self._highest_accepted_day:
                return self._history.exposures_at(
                    day=query.as_of,
                    dep_ids=dep_ids,
                    start_idx=start_idx,
                    after=query.after,
                    eco_filter=query.ecosystem,
                    limit=query.limit,
                    advisories=self._advisories,
                    release_requires=self._release_requires,
                    version_keys=self._version_keys,
                )

            results: list[dict[str, Any]] = []
            has_more = False
            current_day = self._highest_accepted_day
            eco_filter = query.ecosystem

            for dep_id in dep_ids[start_idx:]:
                exp_map = self._dep_exposures.get(dep_id)
                if not exp_map:
                    continue
                dep_via_map = self._deployments[dep_id].via_map
                for adv_id in sorted(exp_map):
                    if after_dep is not None and (dep_id, adv_id) <= (after_dep, after_adv):
                        continue
                    exp = exp_map[adv_id]
                    if eco_filter is not None and exp.ecosystem != eco_filter:
                        continue
                    if len(results) == query.limit:
                        has_more = True
                        break
                    adv = self._advisories[adv_id]
                    results.append(
                        exp.to_api_dict(
                            exploited=adv.exploited_day is not None
                            and adv.exploited_day <= current_day,
                            current_day=current_day,
                            via=dep_via_map.get((exp.ecosystem, exp.package), ()),
                        )
                    )
                if has_more:
                    break

            return {"exposures": results, "has_more": has_more}

    # ------------------------------------------------------------------
    # Plans (§10, Stage-2/3 Plans)
    # ------------------------------------------------------------------

    def _build_planning_context(self, day: int, slots: int) -> PlanningContext:
        frozen_deployments = frozenset(
            dep_id
            for dep_id, intervals in self._plan_freezes.items()
            if any(lo <= day <= hi for lo, hi in intervals)
        )
        return PlanningContext(
            day=day,
            slots=slots,
            deployments=dict(self._plan_deployments),
            advisories=dict(self._plan_advisories),
            open_exposures=tuple(self._plan_exposures.values()),
            releases=dict(self._plan_releases),
            version_keys=dict(self._version_keys),
            yanked_releases=dict(self._plan_yanked),
            frozen_deployments=frozen_deployments,
            deployment_freezes=dict(self._plan_freezes),
            release_requires=dict(self._release_requires),
        )

    def handle_post_plans(
        self, headers: Mapping[str, str], raw_body: bytes
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("ops",))
            idem_key = validate_idempotency_key(headers)
            body = parse_json_object(raw_body)
            req = validate_plan_body(body)
            body_canon = canonical_json(body)
            path = "/plans"

            replay = self._check_idempotency(caller.caller_id, idem_key, "POST", path, body_canon)
            if replay is not None:
                return replay

            if req.day < self._highest_accepted_day:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "stale_time", "day is older than highest accepted day"),
                )

            if req.day in self._plans:
                return self._commit_refusal(
                    caller.caller_id,
                    idem_key,
                    "POST",
                    path,
                    body_canon,
                    ApiError(409, "already_planned", f"a plan already exists for day {req.day}"),
                )

            ctx = self._build_planning_context(req.day, req.slots)
            planned = build_plan(ctx)
            upgrades = tuple(
                {
                    "deployment_id": u.deployment_id,
                    "ecosystem": u.ecosystem,
                    "package": u.package,
                    "version": u.version,
                }
                for u in planned
            )
            plan_rec = PlanRecord(day=req.day, slots=req.slots, upgrades=upgrades)
            new_highest = max(self._highest_accepted_day, req.day)
            resp_json = json.dumps({"plan": plan_rec.to_api_dict()}, separators=(",", ":"))
            idem_rec = IdempotencyRecord(
                caller_id=caller.caller_id,
                key=idem_key,
                method="POST",
                path=path,
                body_canonical=body_canon,
                status_code=201,
                response_json=resp_json,
            )

            with self._storage.transaction() as conn:
                self._storage.append_event(
                    conn,
                    "plan",
                    {
                        "day": plan_rec.day,
                        "slots": plan_rec.slots,
                        "upgrades": list(plan_rec.upgrades),
                    },
                    idem=idem_rec,
                    highest=new_highest if new_highest != self._highest_accepted_day else None,
                )

            self._plans[plan_rec.day] = plan_rec
            self._highest_accepted_day = new_highest
            self._idempotency[(caller.caller_id, idem_key)] = idem_rec
            return (201, resp_json)

    # ------------------------------------------------------------------
    # Summary (§11, Stage-3 as_of)
    # ------------------------------------------------------------------

    def handle_get_summary(
        self, headers: Mapping[str, str], query_params: Any = None
    ) -> dict[str, Any]:
        with self._lock:
            caller = self._authenticate(headers)
            self._authorize(caller, ("ops",))
            as_of = validate_as_of_only_query(
                query_params,
                min_day=self._min_as_of_day,
                max_day=self._highest_accepted_day,
            )

            if as_of is not None and as_of < self._highest_accepted_day:
                return self._history.summary_at(
                    day=as_of,
                    highest_accepted_day=self._highest_accepted_day,
                    advisories=self._advisories,
                )

            day = self._highest_accepted_day
            open_exposures = len(self._exposures)
            overdue = 0
            exploited_open = 0
            risk = 0

            for exp in self._exposures.values():
                dep = self._deployments[exp.deployment_id]
                adv = self._advisories[exp.advisory_id]
                if day > exp.fix_by:
                    overdue += 1
                if adv.exploited_day is not None and adv.exploited_day <= day:
                    exploited_open += 1
                risk += compute_weight(
                    criticality=dep.criticality,
                    severity=adv.severity,
                    exploited_day=adv.exploited_day,
                    fix_by=exp.fix_by,
                    day=day,
                )

            return {
                "day": day,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }
