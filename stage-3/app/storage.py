"""SQLite WAL persistence, crash-safe atomic commits, and Stage-1/Stage-2/Stage-3 export/import."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Optional

from app.history import DeploymentScanSnapshot, ExposureInterval, TemporalHistory
from app.models import (
    AdvisoryRecord,
    DeploymentRecord,
    ExposureRecord,
    FreezeRecord,
    IdempotencyRecord,
    PackageKey,
    PlanRecord,
    ReleaseRecord,
    RequirementSpec,
    VersionKey,
    VersionRange,
    parse_version,
)
from app.validation import (
    canonical_json,
    parse_requires_list,
    parse_version_range,
    require_exact_keys,
    require_non_empty_token,
    require_strict_int,
    require_valid_ecosystem,
    require_valid_id,
    require_valid_package,
    require_valid_version,
    require_windows,
    validation_error,
)

EXPORT_FORMAT = "exposure-stage3-state-v1"
STAGE2_EXPORT_FORMAT = "exposure-stage2-state-v1"
STAGE1_EXPORT_FORMAT = "exposure-stage1-state-v1"
EXPORT_VERSION = 1
_DIGEST_PREFIX = "exposure-stage3-state-v1:"
_STAGE2_DIGEST_PREFIX = "exposure-stage2-state-v1:"
_STAGE1_DIGEST_PREFIX = "exposure-stage1-state-v1:"


@dataclass(slots=True)
class LoadedSnapshot:
    highest_accepted_day: int
    min_as_of_day: int
    teams: set[str]
    active_tokens: dict[str, str]  # caller_id -> token
    used_tokens: set[str]
    deployments: dict[str, DeploymentRecord]
    releases: dict[tuple[str, str, str], ReleaseRecord]
    yanks: dict[tuple[str, str, str], int]  # (ecosystem, package, released_version) -> day
    advisories: dict[str, AdvisoryRecord]
    exposures: dict[tuple[str, str], ExposureRecord]  # (deployment_id, advisory_id) -> Exposure
    freezes: list[FreezeRecord]
    plans: dict[int, PlanRecord]
    idempotency: dict[tuple[str, str], IdempotencyRecord]  # (caller_id, key) -> record
    history: TemporalHistory


def compute_export_checksum(state_payload: dict[str, Any], *, prefix: str = _DIGEST_PREFIX) -> str:
    raw = (prefix + canonical_json(state_payload)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_export_state_payload(snapshot: LoadedSnapshot) -> dict[str, Any]:
    return {
        "highest_accepted_day": snapshot.highest_accepted_day,
        "min_as_of_day": snapshot.min_as_of_day,
        "teams": sorted(snapshot.teams),
        "active_tokens": {k: snapshot.active_tokens[k] for k in sorted(snapshot.active_tokens)},
        "used_tokens": sorted(snapshot.used_tokens),
        "deployments": [
            snapshot.deployments[dep_id].to_api_dict()
            for dep_id in sorted(snapshot.deployments)
        ],
        "releases": [
            snapshot.releases[key].to_api_dict()
            for key in sorted(snapshot.releases)
        ],
        "yanks": [
            {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": snapshot.yanks[(eco, pkg, ver)],
            }
            for eco, pkg, ver in sorted(snapshot.yanks)
        ],
        "advisories": [
            snapshot.advisories[adv_id].to_api_dict()
            for adv_id in sorted(snapshot.advisories)
        ],
        "exposures": [
            {
                "deployment_id": exp.deployment_id,
                "advisory_id": exp.advisory_id,
                "ecosystem": exp.ecosystem,
                "package": exp.package,
                "version": exp.version,
                "opened_day": exp.opened_day,
                "fix_by": exp.fix_by,
            }
            for key in sorted(snapshot.exposures)
            for exp in (snapshot.exposures[key],)
        ],
        "freezes": [
            f.to_api_dict()
            for f in sorted(
                snapshot.freezes,
                key=lambda item: (item.deployment_id, item.from_day, item.until_day, item.day),
            )
        ],
        "plans": [
            snapshot.plans[day].to_api_dict()
            for day in sorted(snapshot.plans)
        ],
        "idempotency": [
            {
                "caller_id": rec.caller_id,
                "key": rec.key,
                "method": rec.method,
                "path": rec.path,
                "body_canonical": rec.body_canonical,
                "status_code": rec.status_code,
                "response_json": rec.response_json,
            }
            for key in sorted(snapshot.idempotency)
            for rec in (snapshot.idempotency[key],)
        ],
        "history": snapshot.history.to_export_dict(),
    }


def build_export_document(snapshot: LoadedSnapshot) -> dict[str, Any]:
    """Serialize full Stage-3 service state into a deterministic, checksummed export document."""
    state_payload = _build_export_state_payload(snapshot)
    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "checksum": compute_export_checksum(state_payload),
        "state": state_payload,
    }


def build_export_json(snapshot: LoadedSnapshot) -> str:
    """Serialize full Stage-3 service state directly to JSON with a single encoding pass."""
    state_payload = _build_export_state_payload(snapshot)
    state_json = canonical_json(state_payload)
    checksum = hashlib.sha256((_DIGEST_PREFIX + state_json).encode("utf-8")).hexdigest()
    return (
        f'{{"format":{json.dumps(EXPORT_FORMAT)},'
        f'"version":{EXPORT_VERSION},'
        f'"checksum":{json.dumps(checksum)},'
        f'"state":{state_json}}}'
    )


def _validate_common_auth_state(
    state: dict[str, Any],
) -> tuple[int, set[str], dict[str, str], set[str]]:
    highest_day = require_strict_int(
        state["highest_accepted_day"], "highest_accepted_day", min_val=0
    )

    raw_teams = state["teams"]
    if not isinstance(raw_teams, list):
        raise validation_error("teams must be a list")
    teams: set[str] = set()
    for t in raw_teams:
        tid = require_valid_id(t, "team_id")
        if tid in teams:
            raise validation_error(f"duplicate team_id in import: {tid}")
        teams.add(tid)

    raw_used = state["used_tokens"]
    if not isinstance(raw_used, list):
        raise validation_error("used_tokens must be a list")
    used_tokens: set[str] = set()
    for tok in raw_used:
        valid_tok = require_non_empty_token(tok, "used_token")
        if valid_tok in used_tokens:
            raise validation_error("duplicate token in used_tokens")
        used_tokens.add(valid_tok)

    raw_active = state["active_tokens"]
    if not isinstance(raw_active, dict):
        raise validation_error("active_tokens must be an object")
    active_tokens: dict[str, str] = {}
    seen_active_toks: set[str] = set()
    allowed_callers = {"feed", "scanner", "ops"} | {f"team:{t}" for t in teams}
    for caller_id, tok in raw_active.items():
        if not isinstance(caller_id, str) or caller_id not in allowed_callers:
            raise validation_error(f"invalid caller_id in active_tokens: {caller_id!r}")
        valid_tok = require_non_empty_token(tok, f"active_tokens[{caller_id}]")
        if valid_tok in seen_active_toks:
            raise validation_error("duplicate active token in import")
        if valid_tok not in used_tokens:
            raise validation_error("active token missing from used_tokens")
        seen_active_toks.add(valid_tok)
        active_tokens[caller_id] = valid_tok
    if active_tokens and set(active_tokens.keys()) != allowed_callers:
        raise validation_error("active_tokens must cover all callers")

    return highest_day, teams, active_tokens, used_tokens


def _validate_idempotency_list(raw_idem: Any) -> dict[tuple[str, str], IdempotencyRecord]:
    if not isinstance(raw_idem, list):
        raise validation_error("idempotency must be a list")
    idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
    for idx, item in enumerate(raw_idem):
        if not isinstance(item, dict):
            raise validation_error(f"idempotency[{idx}] must be an object")
        require_exact_keys(
            item,
            {
                "caller_id",
                "key",
                "method",
                "path",
                "body_canonical",
                "status_code",
                "response_json",
            },
            context=f"idempotency[{idx}]",
        )
        caller_id = item["caller_id"]
        key = item["key"]
        method = item["method"]
        path = item["path"]
        body_canonical = item["body_canonical"]
        response_json = item["response_json"]
        if not all(
            isinstance(v, str)
            for v in (caller_id, key, method, path, body_canonical, response_json)
        ):
            raise validation_error("invalid idempotency field types in import")
        status_code = require_strict_int(item["status_code"], "status_code", min_val=100, max_val=599)
        if not (1 <= len(key) <= 200) or (caller_id, key) in idempotency:
            raise validation_error("invalid or duplicate idempotency key in import")
        idempotency[(caller_id, key)] = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method=method,
            path=path,
            body_canonical=body_canonical,
            status_code=status_code,
            response_json=response_json,
        )
    return idempotency


def _parse_stage1_state(state: dict[str, Any]) -> LoadedSnapshot:
    require_exact_keys(
        state,
        {
            "highest_accepted_day",
            "teams",
            "active_tokens",
            "used_tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        },
        context="import.state",
    )

    highest_day, teams, active_tokens, used_tokens = _validate_common_auth_state(state)

    raw_releases = state["releases"]
    if not isinstance(raw_releases, list):
        raise validation_error("releases must be a list")
    releases: dict[tuple[str, str, str], ReleaseRecord] = {}
    release_keys: dict[PackageKey, set[VersionKey]] = {}
    for idx, item in enumerate(raw_releases):
        if not isinstance(item, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(item, {"package", "version", "day"}, context=f"releases[{idx}]")
        pkg = require_valid_package(item["package"], f"releases[{idx}].package")
        ver = require_valid_version("plain", item["version"], f"releases[{idx}].version")
        day = require_strict_int(item["day"], f"releases[{idx}].day", min_val=0)
        vk = parse_version("plain", ver)
        pkg_key = ("plain", pkg)
        key_set = release_keys.setdefault(pkg_key, set())
        if vk in key_set:
            raise validation_error(f"duplicate release in import: plain/{pkg}@{ver}")
        key_set.add(vk)
        releases[("plain", pkg, ver)] = ReleaseRecord(
            ecosystem="plain", package=pkg, version=ver, day=day, requires=()
        )

    raw_deps = state["deployments"]
    if not isinstance(raw_deps, list):
        raise validation_error("deployments must be a list")
    deployments: dict[str, DeploymentRecord] = {}
    for idx, item in enumerate(raw_deps):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            context=f"deployments[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        team_id = require_valid_id(item["team_id"], f"deployments[{idx}].team_id")
        if dep_id in deployments or team_id not in teams:
            raise validation_error(f"invalid deployment in import: {dep_id}")
        crit = require_strict_int(
            item["criticality"], f"deployments[{idx}].criticality", min_val=1, max_val=5
        )
        windows = require_windows(item["windows"], f"deployments[{idx}].windows")
        last_scan_day = item["last_scan_day"]
        if last_scan_day is not None:
            last_scan_day = require_strict_int(
                last_scan_day, f"deployments[{idx}].last_scan_day", min_val=0
            )
        raw_pkgs = item["packages"]
        if not isinstance(raw_pkgs, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        pkgs: dict[PackageKey, str] = {}
        for p_idx, p_item in enumerate(raw_pkgs):
            if not isinstance(p_item, dict):
                raise validation_error(f"deployments[{idx}].packages[{p_idx}] must be an object")
            require_exact_keys(
                p_item,
                {"package", "version"},
                context=f"deployments[{idx}].packages[{p_idx}]",
            )
            pkg = require_valid_package(p_item["package"], "package")
            ver = require_valid_version("plain", p_item["version"], "version")
            pkg_key = ("plain", pkg)
            vk = parse_version("plain", ver)
            if pkg_key in pkgs or vk not in release_keys.get(pkg_key, set()):
                raise validation_error(f"invalid package in deployment {dep_id}: plain/{pkg}@{ver}")
            pkgs[pkg_key] = ver
        deployments[dep_id] = DeploymentRecord(
            deployment_id=dep_id,
            team_id=team_id,
            criticality=crit,
            windows=windows,
            windows_set=frozenset(windows),
            packages=pkgs,
            last_scan_day=last_scan_day,
        )

    raw_advs = state["advisories"]
    if not isinstance(raw_advs, list):
        raise validation_error("advisories must be a list")
    advisories: dict[str, AdvisoryRecord] = {}
    for idx, item in enumerate(raw_advs):
        if not isinstance(item, dict):
            raise validation_error(f"advisories[{idx}] must be an object")
        require_exact_keys(
            item,
            {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            context=f"advisories[{idx}]",
        )
        adv_id = require_valid_id(item["advisory_id"], f"advisories[{idx}].advisory_id")
        if adv_id in advisories:
            raise validation_error(f"duplicate advisory in import: {adv_id}")
        pkg = require_valid_package(item["package"], f"advisories[{idx}].package")
        sev = require_strict_int(item["severity"], f"advisories[{idx}].severity", min_val=0, max_val=100)
        lik = require_strict_int(item["likelihood"], f"advisories[{idx}].likelihood", min_val=0, max_val=1000)
        pub_day = require_strict_int(item["published_day"], f"advisories[{idx}].published_day", min_val=0)
        exp_day = item["exploited_day"]
        if exp_day is not None:
            exp_day = require_strict_int(exp_day, f"advisories[{idx}].exploited_day", min_val=0)
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise validation_error(f"invalid ranges in advisory {adv_id}")
        ranges = tuple(
            parse_version_range("plain", r_item, f"advisories[{idx}].ranges[{r_idx}]")
            for r_idx, r_item in enumerate(raw_ranges)
        )
        advisories[adv_id] = AdvisoryRecord(
            advisory_id=adv_id,
            ecosystem="plain",
            package=pkg,
            ranges=ranges,
            severity=sev,
            likelihood=lik,
            published_day=pub_day,
            exploited_day=exp_day,
        )

    raw_exps = state["exposures"]
    if not isinstance(raw_exps, list):
        raise validation_error("exposures must be a list")
    exposures: dict[tuple[str, str], ExposureRecord] = {}
    for idx, item in enumerate(raw_exps):
        if not isinstance(item, dict):
            raise validation_error(f"exposures[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
            context=f"exposures[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], "deployment_id")
        adv_id = require_valid_id(item["advisory_id"], "advisory_id")
        if dep_id not in deployments or adv_id not in advisories or (dep_id, adv_id) in exposures:
            raise validation_error("invalid exposure reference in import")
        pkg = require_valid_package(item["package"], "package")
        ver = require_valid_version("plain", item["version"], "version")
        opened_day = require_strict_int(item["opened_day"], "opened_day", min_val=0)
        fix_by = require_strict_int(item["fix_by"], "fix_by", min_val=0)
        exposures[(dep_id, adv_id)] = ExposureRecord(
            deployment_id=dep_id,
            advisory_id=adv_id,
            ecosystem="plain",
            package=pkg,
            version=ver,
            opened_day=opened_day,
            fix_by=fix_by,
        )

    raw_plans = state["plans"]
    if not isinstance(raw_plans, list):
        raise validation_error("plans must be a list")
    plans: dict[int, PlanRecord] = {}
    for idx, item in enumerate(raw_plans):
        if not isinstance(item, dict):
            raise validation_error(f"plans[{idx}] must be an object")
        require_exact_keys(item, {"day", "slots", "upgrades"}, context=f"plans[{idx}]")
        day = require_strict_int(item["day"], "day", min_val=0)
        slots = require_strict_int(item["slots"], "slots", min_val=0, max_val=1000)
        if day in plans:
            raise validation_error(f"duplicate plan day in import: {day}")
        raw_upgrades = item["upgrades"]
        if not isinstance(raw_upgrades, list):
            raise validation_error("upgrades must be a list")
        upgrades: list[dict[str, str]] = []
        for u_idx, u_item in enumerate(raw_upgrades):
            if not isinstance(u_item, dict):
                raise validation_error("upgrade must be an object")
            require_exact_keys(
                u_item,
                {"deployment_id", "package", "version"},
                context=f"plans[{idx}].upgrades[{u_idx}]",
            )
            u_dep = require_valid_id(u_item["deployment_id"], "deployment_id")
            u_pkg = require_valid_package(u_item["package"], "package")
            u_ver = require_valid_version("plain", u_item["version"], "version")
            upgrades.append(
                {
                    "deployment_id": u_dep,
                    "ecosystem": "plain",
                    "package": u_pkg,
                    "version": u_ver,
                }
            )
        plans[day] = PlanRecord(day=day, slots=slots, upgrades=tuple(upgrades))

    idempotency = _validate_idempotency_list(state["idempotency"])
    history = TemporalHistory.for_legacy_import(highest_day, deployments, exposures)

    return LoadedSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=highest_day,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        yanks={},
        advisories=advisories,
        exposures=exposures,
        freezes=[],
        plans=plans,
        idempotency=idempotency,
        history=history,
    )


def _parse_stage2_or_stage3_common(
    state: dict[str, Any],
    *,
    is_stage3: bool,
) -> LoadedSnapshot:
    required_keys = {
        "highest_accepted_day",
        "teams",
        "active_tokens",
        "used_tokens",
        "deployments",
        "releases",
        "yanks",
        "advisories",
        "exposures",
        "freezes",
        "plans",
        "idempotency",
    }
    if is_stage3:
        required_keys |= {"min_as_of_day", "history"}
    require_exact_keys(state, required_keys, context="import.state")

    highest_day, teams, active_tokens, used_tokens = _validate_common_auth_state(state)
    if is_stage3:
        min_as_of_day = require_strict_int(
            state["min_as_of_day"], "min_as_of_day", min_val=0, max_val=highest_day
        )
    else:
        min_as_of_day = highest_day

    # Releases
    raw_releases = state["releases"]
    if not isinstance(raw_releases, list):
        raise validation_error("releases must be a list")
    releases: dict[tuple[str, str, str], ReleaseRecord] = {}
    release_key_to_str: dict[PackageKey, dict[VersionKey, str]] = {}
    for idx, item in enumerate(raw_releases):
        if not isinstance(item, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        req_keys = {"ecosystem", "package", "version", "day"}
        if is_stage3:
            req_keys.add("requires")
        require_exact_keys(item, req_keys, context=f"releases[{idx}]")
        eco = require_valid_ecosystem(item["ecosystem"], f"releases[{idx}].ecosystem")
        pkg = require_valid_package(item["package"], f"releases[{idx}].package")
        ver = require_valid_version(eco, item["version"], f"releases[{idx}].version")
        day = require_strict_int(item["day"], f"releases[{idx}].day", min_val=0)
        requires: tuple[RequirementSpec, ...] = ()
        if is_stage3:
            requires = parse_requires_list(eco, pkg, item["requires"], f"releases[{idx}].requires")
        vk = parse_version(eco, ver)
        pkg_key = (eco, pkg)
        vk_map = release_key_to_str.setdefault(pkg_key, {})
        if vk in vk_map:
            raise validation_error(f"duplicate release in import: {eco}/{pkg}@{ver}")
        vk_map[vk] = ver
        releases[(eco, pkg, ver)] = ReleaseRecord(
            ecosystem=eco, package=pkg, version=ver, day=day, requires=requires
        )

    # Yanks
    raw_yanks = state["yanks"]
    if not isinstance(raw_yanks, list):
        raise validation_error("yanks must be a list")
    yanks: dict[tuple[str, str, str], int] = {}
    yanked_keys: dict[PackageKey, set[VersionKey]] = {}
    for idx, item in enumerate(raw_yanks):
        if not isinstance(item, dict):
            raise validation_error(f"yanks[{idx}] must be an object")
        require_exact_keys(
            item, {"ecosystem", "package", "version", "day"}, context=f"yanks[{idx}]"
        )
        eco = require_valid_ecosystem(item["ecosystem"], f"yanks[{idx}].ecosystem")
        pkg = require_valid_package(item["package"], f"yanks[{idx}].package")
        ver = require_valid_version(eco, item["version"], f"yanks[{idx}].version")
        day = require_strict_int(item["day"], f"yanks[{idx}].day", min_val=0)
        vk = parse_version(eco, ver)
        pkg_key = (eco, pkg)
        rel_str = release_key_to_str.get(pkg_key, {}).get(vk)
        if rel_str is None:
            raise validation_error(f"yank references unreleased version: {eco}/{pkg}@{ver}")
        yk_set = yanked_keys.setdefault(pkg_key, set())
        if vk in yk_set:
            raise validation_error(f"duplicate yank in import: {eco}/{pkg}@{ver}")
        yk_set.add(vk)
        yanks[(eco, pkg, rel_str)] = day

    # Deployments
    raw_deps = state["deployments"]
    if not isinstance(raw_deps, list):
        raise validation_error("deployments must be a list")
    deployments: dict[str, DeploymentRecord] = {}
    for idx, item in enumerate(raw_deps):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            context=f"deployments[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        team_id = require_valid_id(item["team_id"], f"deployments[{idx}].team_id")
        if dep_id in deployments or team_id not in teams:
            raise validation_error(f"invalid deployment in import: {dep_id}")
        crit = require_strict_int(
            item["criticality"], f"deployments[{idx}].criticality", min_val=1, max_val=5
        )
        windows = require_windows(item["windows"], f"deployments[{idx}].windows")
        last_scan_day = item["last_scan_day"]
        if last_scan_day is not None:
            last_scan_day = require_strict_int(
                last_scan_day, f"deployments[{idx}].last_scan_day", min_val=0
            )
        raw_pkgs = item["packages"]
        if not isinstance(raw_pkgs, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        pkgs: dict[PackageKey, str] = {}
        for p_idx, p_item in enumerate(raw_pkgs):
            if not isinstance(p_item, dict):
                raise validation_error(f"deployments[{idx}].packages[{p_idx}] must be an object")
            require_exact_keys(
                p_item,
                {"ecosystem", "package", "version"},
                context=f"deployments[{idx}].packages[{p_idx}]",
            )
            eco = require_valid_ecosystem(p_item["ecosystem"], "ecosystem")
            pkg = require_valid_package(p_item["package"], "package")
            ver = require_valid_version(eco, p_item["version"], "version")
            pkg_key = (eco, pkg)
            vk = parse_version(eco, ver)
            if pkg_key in pkgs or vk not in release_key_to_str.get(pkg_key, {}):
                raise validation_error(f"invalid package in deployment {dep_id}: {eco}/{pkg}@{ver}")
            pkgs[pkg_key] = ver
        deployments[dep_id] = DeploymentRecord(
            deployment_id=dep_id,
            team_id=team_id,
            criticality=crit,
            windows=windows,
            windows_set=frozenset(windows),
            packages=pkgs,
            last_scan_day=last_scan_day,
        )

    # Advisories
    raw_advs = state["advisories"]
    if not isinstance(raw_advs, list):
        raise validation_error("advisories must be a list")
    advisories: dict[str, AdvisoryRecord] = {}
    for idx, item in enumerate(raw_advs):
        if not isinstance(item, dict):
            raise validation_error(f"advisories[{idx}] must be an object")
        require_exact_keys(
            item,
            {
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            context=f"advisories[{idx}]",
        )
        adv_id = require_valid_id(item["advisory_id"], f"advisories[{idx}].advisory_id")
        if adv_id in advisories:
            raise validation_error(f"duplicate advisory in import: {adv_id}")
        eco = require_valid_ecosystem(item["ecosystem"], f"advisories[{idx}].ecosystem")
        pkg = require_valid_package(item["package"], f"advisories[{idx}].package")
        sev = require_strict_int(item["severity"], f"advisories[{idx}].severity", min_val=0, max_val=100)
        lik = require_strict_int(item["likelihood"], f"advisories[{idx}].likelihood", min_val=0, max_val=1000)
        pub_day = require_strict_int(item["published_day"], f"advisories[{idx}].published_day", min_val=0)
        exp_day = item["exploited_day"]
        if exp_day is not None:
            exp_day = require_strict_int(exp_day, f"advisories[{idx}].exploited_day", min_val=0)
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise validation_error(f"invalid ranges in advisory {adv_id}")
        ranges = tuple(
            parse_version_range(eco, r_item, f"advisories[{idx}].ranges[{r_idx}]")
            for r_idx, r_item in enumerate(raw_ranges)
        )
        advisories[adv_id] = AdvisoryRecord(
            advisory_id=adv_id,
            ecosystem=eco,
            package=pkg,
            ranges=ranges,
            severity=sev,
            likelihood=lik,
            published_day=pub_day,
            exploited_day=exp_day,
        )

    # Exposures
    raw_exps = state["exposures"]
    if not isinstance(raw_exps, list):
        raise validation_error("exposures must be a list")
    exposures: dict[tuple[str, str], ExposureRecord] = {}
    for idx, item in enumerate(raw_exps):
        if not isinstance(item, dict):
            raise validation_error(f"exposures[{idx}] must be an object")
        require_exact_keys(
            item,
            {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "version",
                "opened_day",
                "fix_by",
            },
            context=f"exposures[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], "deployment_id")
        adv_id = require_valid_id(item["advisory_id"], "advisory_id")
        if dep_id not in deployments or adv_id not in advisories or (dep_id, adv_id) in exposures:
            raise validation_error("invalid exposure reference in import")
        eco = require_valid_ecosystem(item["ecosystem"], "ecosystem")
        pkg = require_valid_package(item["package"], "package")
        ver = require_valid_version(eco, item["version"], "version")
        opened_day = require_strict_int(item["opened_day"], "opened_day", min_val=0)
        fix_by = require_strict_int(item["fix_by"], "fix_by", min_val=0)
        exposures[(dep_id, adv_id)] = ExposureRecord(
            deployment_id=dep_id,
            advisory_id=adv_id,
            ecosystem=eco,
            package=pkg,
            version=ver,
            opened_day=opened_day,
            fix_by=fix_by,
        )

    # Freezes
    raw_freezes = state["freezes"]
    if not isinstance(raw_freezes, list):
        raise validation_error("freezes must be a list")
    freezes: list[FreezeRecord] = []
    for idx, item in enumerate(raw_freezes):
        if not isinstance(item, dict):
            raise validation_error(f"freezes[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "from", "until", "day"},
            context=f"freezes[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], f"freezes[{idx}].deployment_id")
        if dep_id not in deployments:
            raise validation_error(f"freeze references unknown deployment_id: {dep_id}")
        day = require_strict_int(item["day"], f"freezes[{idx}].day", min_val=0)
        from_day = require_strict_int(item["from"], f"freezes[{idx}].from", min_val=day)
        until_day = require_strict_int(item["until"], f"freezes[{idx}].until", min_val=from_day)
        freezes.append(
            FreezeRecord(
                deployment_id=dep_id,
                from_day=from_day,
                until_day=until_day,
                day=day,
            )
        )

    # Plans
    raw_plans = state["plans"]
    if not isinstance(raw_plans, list):
        raise validation_error("plans must be a list")
    plans: dict[int, PlanRecord] = {}
    for idx, item in enumerate(raw_plans):
        if not isinstance(item, dict):
            raise validation_error(f"plans[{idx}] must be an object")
        require_exact_keys(item, {"day", "slots", "upgrades"}, context=f"plans[{idx}]")
        day = require_strict_int(item["day"], "day", min_val=0)
        slots = require_strict_int(item["slots"], "slots", min_val=0, max_val=1000)
        if day in plans:
            raise validation_error(f"duplicate plan day in import: {day}")
        raw_upgrades = item["upgrades"]
        if not isinstance(raw_upgrades, list):
            raise validation_error("upgrades must be a list")
        upgrades: list[dict[str, str]] = []
        for u_idx, u_item in enumerate(raw_upgrades):
            if not isinstance(u_item, dict):
                raise validation_error("upgrade must be an object")
            require_exact_keys(
                u_item,
                {"deployment_id", "ecosystem", "package", "version"},
                context=f"plans[{idx}].upgrades[{u_idx}]",
            )
            u_dep = require_valid_id(u_item["deployment_id"], "deployment_id")
            u_eco = require_valid_ecosystem(u_item["ecosystem"], "ecosystem")
            u_pkg = require_valid_package(u_item["package"], "package")
            u_ver = require_valid_version(u_eco, u_item["version"], "version")
            upgrades.append(
                {
                    "deployment_id": u_dep,
                    "ecosystem": u_eco,
                    "package": u_pkg,
                    "version": u_ver,
                }
            )
        plans[day] = PlanRecord(day=day, slots=slots, upgrades=tuple(upgrades))

    idempotency = _validate_idempotency_list(state["idempotency"])

    if is_stage3:
        history = _parse_validated_history(
            state["history"],
            min_as_of_day=min_as_of_day,
            deployments=deployments,
            advisories=advisories,
            release_key_to_str=release_key_to_str,
        )
    else:
        history = TemporalHistory.for_legacy_import(highest_day, deployments, exposures)

    return LoadedSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=min_as_of_day,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        yanks=yanks,
        advisories=advisories,
        exposures=exposures,
        freezes=freezes,
        plans=plans,
        idempotency=idempotency,
        history=history,
    )


def _parse_validated_history(
    raw_history: Any,
    *,
    min_as_of_day: int,
    deployments: dict[str, DeploymentRecord],
    advisories: dict[str, AdvisoryRecord],
    release_key_to_str: dict[PackageKey, dict[VersionKey, str]],
) -> TemporalHistory:
    if not isinstance(raw_history, dict):
        raise validation_error("history must be an object")
    require_exact_keys(
        raw_history,
        {"settings", "scans", "exposure_intervals"},
        context="import.state.history",
    )

    raw_settings = raw_history["settings"]
    if not isinstance(raw_settings, dict):
        raise validation_error("history.settings must be an object")
    if set(raw_settings.keys()) != set(deployments.keys()):
        raise validation_error("history.settings keys must match deployments")
    settings_history: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = {}
    for dep_id, entries in raw_settings.items():
        if not isinstance(entries, list) or len(entries) == 0:
            raise validation_error(f"history.settings[{dep_id}] must be a non-empty list")
        days: list[int] = []
        vals: list[tuple[int, tuple[int, ...]]] = []
        prev_day = -1
        for e_idx, entry in enumerate(entries):
            if not isinstance(entry, list) or len(entry) != 3:
                raise validation_error(f"invalid history.settings[{dep_id}][{e_idx}]")
            d = require_strict_int(entry[0], "settings.day", min_val=0)
            if d <= prev_day:
                raise validation_error(f"non-increasing day in history.settings[{dep_id}]")
            crit = require_strict_int(entry[1], "settings.criticality", min_val=1, max_val=5)
            wins = require_windows(entry[2], "settings.windows")
            days.append(d)
            vals.append((crit, wins))
            prev_day = d
        if days[0] > min_as_of_day:
            raise validation_error(f"history.settings[{dep_id}] starts after min_as_of_day")
        settings_history[dep_id] = (days, vals)

    raw_scans = raw_history["scans"]
    if not isinstance(raw_scans, dict):
        raise validation_error("history.scans must be an object")
    if set(raw_scans.keys()) != set(deployments.keys()):
        raise validation_error("history.scans keys must match deployments")
    scan_history: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = {}
    for dep_id, entries in raw_scans.items():
        if not isinstance(entries, list):
            raise validation_error(f"history.scans[{dep_id}] must be a list")
        eff_days: list[int] = []
        snaps: list[DeploymentScanSnapshot] = []
        prev_eff = -1
        prev_pkgs: Optional[dict[PackageKey, str]] = None
        for e_idx, entry in enumerate(entries):
            if not isinstance(entry, list) or len(entry) != 3:
                raise validation_error(f"invalid history.scans[{dep_id}][{e_idx}]")
            eff_d = require_strict_int(entry[0], "scan.eff_day", min_val=0)
            last_d = require_strict_int(entry[1], "scan.last_scan_day", min_val=0)
            if eff_d <= prev_eff:
                raise validation_error(f"non-increasing day in history.scans[{dep_id}]")
            raw_pkgs = entry[2]
            if raw_pkgs is None:
                if prev_pkgs is None:
                    raise validation_error(
                        f"first scan snapshot in history.scans[{dep_id}] cannot omit packages"
                    )
                pkgs = prev_pkgs
            else:
                if not isinstance(raw_pkgs, list):
                    raise validation_error(f"invalid packages in history.scans[{dep_id}][{e_idx}]")
                pkgs = {}
                for p_entry in raw_pkgs:
                    if not isinstance(p_entry, list) or len(p_entry) != 3:
                        raise validation_error(f"invalid package tuple in history.scans[{dep_id}]")
                    eco = require_valid_ecosystem(p_entry[0], "ecosystem")
                    pkg = require_valid_package(p_entry[1], "package")
                    ver = require_valid_version(eco, p_entry[2], "version")
                    pkg_key = (eco, pkg)
                    vk = parse_version(eco, ver)
                    if pkg_key in pkgs or vk not in release_key_to_str.get(pkg_key, {}):
                        raise validation_error(
                            f"invalid package in history.scans[{dep_id}]: {eco}/{pkg}@{ver}"
                        )
                    pkgs[pkg_key] = ver
                prev_pkgs = pkgs
            eff_days.append(eff_d)
            snaps.append(
                DeploymentScanSnapshot(last_scan_day=last_d, packages=pkgs, via_map=None)
            )
            prev_eff = eff_d
        scan_history[dep_id] = (eff_days, snaps)

    raw_ivs = raw_history["exposure_intervals"]
    if not isinstance(raw_ivs, list):
        raise validation_error("history.exposure_intervals must be a list")
    exposure_intervals: dict[str, dict[str, list[ExposureInterval]]] = {
        dep_id: {} for dep_id in deployments
    }
    for idx, item in enumerate(raw_ivs):
        if not isinstance(item, list) or len(item) != 3:
            raise validation_error(f"invalid history.exposure_intervals[{idx}]")
        dep_id = require_valid_id(item[0], "exposure_intervals.deployment_id")
        adv_id = require_valid_id(item[1], "exposure_intervals.advisory_id")
        if dep_id not in deployments or adv_id not in advisories:
            raise validation_error(f"unknown reference in history.exposure_intervals[{idx}]")
        if adv_id in exposure_intervals[dep_id]:
            raise validation_error(f"duplicate pair in history.exposure_intervals: {dep_id}/{adv_id}")
        adv = advisories[adv_id]
        raw_list = item[2]
        if not isinstance(raw_list, list) or len(raw_list) == 0:
            raise validation_error(f"empty interval list in history.exposure_intervals[{idx}]")
        parsed_ivs: list[ExposureInterval] = []
        prev_closed: Optional[int] = -1
        for iv_entry in raw_list:
            if not isinstance(iv_entry, list) or len(iv_entry) != 4:
                raise validation_error(f"invalid interval entry in history.exposure_intervals[{idx}]")
            opened = require_strict_int(iv_entry[0], "opened_day", min_val=0)
            fix_by = require_strict_int(iv_entry[1], "fix_by", min_val=0)
            closed = iv_entry[2]
            if closed is not None:
                closed = require_strict_int(closed, "closed_day", min_val=opened)
            if prev_closed is None or opened < prev_closed:
                raise validation_error(
                    f"overlapping or out-of-order intervals in history.exposure_intervals[{idx}]"
                )
            raw_spans = iv_entry[3]
            if not isinstance(raw_spans, list) or len(raw_spans) == 0:
                raise validation_error(f"empty version_spans in history.exposure_intervals[{idx}]")
            spans: list[tuple[int, str]] = []
            prev_span_d = -1
            for sp in raw_spans:
                if not isinstance(sp, list) or len(sp) != 2:
                    raise validation_error(f"invalid version span in history.exposure_intervals[{idx}]")
                sd = require_strict_int(sp[0], "span_day", min_val=0)
                sv = require_valid_version(adv.ecosystem, sp[1], "span_version")
                if sd <= prev_span_d:
                    raise validation_error(
                        f"non-increasing span day in history.exposure_intervals[{idx}]"
                    )
                spans.append((sd, sv))
                prev_span_d = sd
            parsed_ivs.append(
                ExposureInterval(
                    opened_day=opened,
                    fix_by=fix_by,
                    closed_day=closed,
                    version_spans=spans,
                )
            )
            prev_closed = closed
        exposure_intervals[dep_id][adv_id] = parsed_ivs

    return TemporalHistory(
        min_as_of_day=min_as_of_day,
        settings_history=settings_history,
        scan_history=scan_history,
        exposure_intervals=exposure_intervals,
    )


def parse_and_validate_import(doc: dict[str, Any]) -> LoadedSnapshot:
    """Validate a Stage-3, Stage-2, or Stage-1 export document and return LoadedSnapshot."""
    require_exact_keys(doc, {"format", "version", "checksum", "state"}, context="import")
    fmt = doc["format"]
    if fmt not in (EXPORT_FORMAT, STAGE2_EXPORT_FORMAT, STAGE1_EXPORT_FORMAT):
        raise validation_error("unrecognized export format")
    if (
        not isinstance(doc["version"], int)
        or isinstance(doc["version"], bool)
        or doc["version"] != EXPORT_VERSION
    ):
        raise validation_error("unsupported export version")
    checksum = doc["checksum"]
    state = doc["state"]
    if not isinstance(checksum, str) or not isinstance(state, dict):
        raise validation_error("invalid import envelope")

    if fmt == EXPORT_FORMAT:
        prefix = _DIGEST_PREFIX
    elif fmt == STAGE2_EXPORT_FORMAT:
        prefix = _STAGE2_DIGEST_PREFIX
    else:
        prefix = _STAGE1_DIGEST_PREFIX

    expected = compute_export_checksum(state, prefix=prefix)
    if not hmac.compare_digest(checksum, expected):
        raise validation_error("import checksum mismatch")

    if fmt == STAGE1_EXPORT_FORMAT:
        return _parse_stage1_state(state)
    if fmt == STAGE2_EXPORT_FORMAT:
        return _parse_stage2_or_stage3_common(state, is_stage3=False)
    return _parse_stage2_or_stage3_common(state, is_stage3=True)


def _empty_snapshot() -> LoadedSnapshot:
    return LoadedSnapshot(
        highest_accepted_day=0,
        min_as_of_day=0,
        teams=set(),
        active_tokens={},
        used_tokens=set(),
        deployments={},
        releases={},
        yanks={},
        advisories={},
        exposures={},
        freezes=[],
        plans={},
        idempotency={},
        history=TemporalHistory.empty(),
    )


def _decode_requires(eco: str, raw_reqs: Any) -> tuple[RequirementSpec, ...]:
    if not raw_reqs:
        return ()
    out: list[RequirementSpec] = []
    for r in raw_reqs:
        rng_d = r["range"]
        intro_raw = rng_d["introduced"]
        fixed_raw = rng_d["fixed"]
        out.append(
            RequirementSpec(
                package=r["package"],
                range=VersionRange(
                    introduced=parse_version(eco, intro_raw) if intro_raw is not None else None,
                    fixed=parse_version(eco, fixed_raw) if fixed_raw is not None else None,
                    introduced_raw=intro_raw,
                    fixed_raw=fixed_raw,
                ),
            )
        )
    return tuple(out)


def _snapshot_from_state_dict(state: dict[str, Any]) -> LoadedSnapshot:
    """Reconstruct a LoadedSnapshot from a persisted internal Stage-3 state dictionary."""
    deployments: dict[str, DeploymentRecord] = {}
    for item in state["deployments"]:
        windows = tuple(sorted(item["windows"]))
        deployments[item["deployment_id"]] = DeploymentRecord(
            deployment_id=item["deployment_id"],
            team_id=item["team_id"],
            criticality=item["criticality"],
            windows=windows,
            windows_set=frozenset(windows),
            packages={(p["ecosystem"], p["package"]): p["version"] for p in item["packages"]},
            last_scan_day=item["last_scan_day"],
        )

    releases: dict[tuple[str, str, str], ReleaseRecord] = {}
    for item in state["releases"]:
        eco = item["ecosystem"]
        reqs = _decode_requires(eco, item.get("requires", ()))
        releases[(eco, item["package"], item["version"])] = ReleaseRecord(
            ecosystem=eco,
            package=item["package"],
            version=item["version"],
            day=item["day"],
            requires=reqs,
        )

    yanks = {
        (item["ecosystem"], item["package"], item["version"]): item["day"]
        for item in state.get("yanks", [])
    }

    advisories: dict[str, AdvisoryRecord] = {}
    for item in state["advisories"]:
        eco = item["ecosystem"]
        ranges = tuple(
            VersionRange(
                introduced=parse_version(eco, r["introduced"]) if r["introduced"] is not None else None,
                fixed=parse_version(eco, r["fixed"]) if r["fixed"] is not None else None,
                introduced_raw=r["introduced"],
                fixed_raw=r["fixed"],
            )
            for r in item["ranges"]
        )
        advisories[item["advisory_id"]] = AdvisoryRecord(
            advisory_id=item["advisory_id"],
            ecosystem=eco,
            package=item["package"],
            ranges=ranges,
            severity=item["severity"],
            likelihood=item["likelihood"],
            published_day=item["published_day"],
            exploited_day=item["exploited_day"],
        )

    exposures: dict[tuple[str, str], ExposureRecord] = {}
    for item in state["exposures"]:
        exposures[(item["deployment_id"], item["advisory_id"])] = ExposureRecord(
            deployment_id=item["deployment_id"],
            advisory_id=item["advisory_id"],
            ecosystem=item["ecosystem"],
            package=item["package"],
            version=item["version"],
            opened_day=item["opened_day"],
            fix_by=item["fix_by"],
        )

    freezes = [
        FreezeRecord(
            deployment_id=item["deployment_id"],
            from_day=item["from"],
            until_day=item["until"],
            day=item["day"],
        )
        for item in state.get("freezes", [])
    ]

    plans = {
        item["day"]: PlanRecord(
            day=item["day"],
            slots=item["slots"],
            upgrades=tuple(item["upgrades"]),
        )
        for item in state["plans"]
    }

    idempotency = {
        (item["caller_id"], item["key"]): IdempotencyRecord(
            caller_id=item["caller_id"],
            key=item["key"],
            method=item["method"],
            path=item["path"],
            body_canonical=item["body_canonical"],
            status_code=item["status_code"],
            response_json=item["response_json"],
        )
        for item in state["idempotency"]
    }

    highest_day = state["highest_accepted_day"]
    min_as_of_day = state.get("min_as_of_day", 0)
    raw_hist = state.get("history")
    if raw_hist is not None:
        settings_history: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = {}
        for dep_id, entries in raw_hist["settings"].items():
            settings_history[dep_id] = (
                [e[0] for e in entries],
                [(e[1], tuple(sorted(e[2]))) for e in entries],
            )
        scan_history: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = {}
        for dep_id, entries in raw_hist["scans"].items():
            eff_days: list[int] = []
            snaps: list[DeploymentScanSnapshot] = []
            prev_pkgs: dict[PackageKey, str] = {}
            for eff_d, last_d, raw_pkgs in entries:
                if raw_pkgs is None:
                    pkgs = prev_pkgs
                else:
                    pkgs = {(eco, pkg): ver for eco, pkg, ver in raw_pkgs}
                    prev_pkgs = pkgs
                eff_days.append(eff_d)
                snaps.append(
                    DeploymentScanSnapshot(last_scan_day=last_d, packages=pkgs, via_map=None)
                )
            scan_history[dep_id] = (eff_days, snaps)
        exp_ivs: dict[str, dict[str, list[ExposureInterval]]] = {
            dep_id: {} for dep_id in deployments
        }
        for dep_id, adv_id, raw_list in raw_hist["exposure_intervals"]:
            exp_ivs.setdefault(dep_id, {})[adv_id] = [
                ExposureInterval(
                    opened_day=e[0],
                    fix_by=e[1],
                    closed_day=e[2],
                    version_spans=[(sd, sv) for sd, sv in e[3]],
                )
                for e in raw_list
            ]
        history = TemporalHistory(
            min_as_of_day=min_as_of_day,
            settings_history=settings_history,
            scan_history=scan_history,
            exposure_intervals=exp_ivs,
        )
    else:
        history = TemporalHistory.for_legacy_import(highest_day, deployments, exposures)

    return LoadedSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=min_as_of_day,
        teams=set(state["teams"]),
        active_tokens=dict(state["active_tokens"]),
        used_tokens=set(state["used_tokens"]),
        deployments=deployments,
        releases=releases,
        yanks=yanks,
        advisories=advisories,
        exposures=exposures,
        freezes=freezes,
        plans=plans,
        idempotency=idempotency,
        history=history,
    )


def _encode_idem(rec: IdempotencyRecord) -> list[Any]:
    return [
        rec.caller_id,
        rec.key,
        rec.method,
        rec.path,
        rec.body_canonical,
        rec.status_code,
        rec.response_json,
    ]


def _apply_journal_event(snap: LoadedSnapshot, op: str, p: dict[str, Any]) -> None:
    """Replay one persisted journal mutation onto `snap` during startup recovery."""
    idem = p.get("idem")
    if idem is not None:
        rec = IdempotencyRecord(
            caller_id=idem[0],
            key=idem[1],
            method=idem[2],
            path=idem[3],
            body_canonical=idem[4],
            status_code=idem[5],
            response_json=idem[6],
        )
        snap.idempotency[(rec.caller_id, rec.key)] = rec

    highest = p.get("highest")
    if highest is not None and highest > snap.highest_accepted_day:
        snap.highest_accepted_day = highest

    if op == "refusal":
        return
    if op == "token":
        snap.active_tokens[p["target"]] = p["token"]
        snap.used_tokens.add(p["token"])
        return
    if op == "release":
        eco = p["ecosystem"]
        reqs = _decode_requires(eco, p.get("requires", ()))
        snap.releases[(eco, p["package"], p["version"])] = ReleaseRecord(
            ecosystem=eco,
            package=p["package"],
            version=p["version"],
            day=p["day"],
            requires=reqs,
        )
        return
    if op == "yank":
        snap.yanks[(p["ecosystem"], p["package"], p["version"])] = p["day"]
        return
    if op == "freeze":
        snap.freezes.append(
            FreezeRecord(
                deployment_id=p["deployment_id"],
                from_day=p["from"],
                until_day=p["until"],
                day=p["day"],
            )
        )
        return
    if op == "advisory":
        a = p["advisory"]
        eco = a["ecosystem"]
        ranges = tuple(
            VersionRange(
                introduced=parse_version(eco, r["introduced"]) if r["introduced"] is not None else None,
                fixed=parse_version(eco, r["fixed"]) if r["fixed"] is not None else None,
                introduced_raw=r["introduced"],
                fixed_raw=r["fixed"],
            )
            for r in a["ranges"]
        )
        snap.advisories[a["advisory_id"]] = AdvisoryRecord(
            advisory_id=a["advisory_id"],
            ecosystem=eco,
            package=a["package"],
            ranges=ranges,
            severity=a["severity"],
            likelihood=a["likelihood"],
            published_day=a["published_day"],
            exploited_day=a["exploited_day"],
        )
        for dep_id, adv_id, e_eco, pkg, ver, opened_day, fix_by in p["exposures"]:
            snap.exposures[(dep_id, adv_id)] = ExposureRecord(
                deployment_id=dep_id,
                advisory_id=adv_id,
                ecosystem=e_eco,
                package=pkg,
                version=ver,
                opened_day=opened_day,
                fix_by=fix_by,
            )
            snap.history.record_exposure_open(dep_id, adv_id, opened_day, fix_by, ver)
        return
    if op == "exploited":
        snap.advisories[p["advisory_id"]].exploited_day = p["day"]
        return
    if op == "scan":
        dep_id = p["deployment_id"]
        day = p["day"]
        dep = snap.deployments[dep_id]
        dep.last_scan_day = day
        for eco, pkg in p["removed"]:
            dep.packages.pop((eco, pkg), None)
        for eco, pkg, ver in p["upserted"]:
            dep.packages[(eco, pkg)] = ver
        snap.history.record_scan(dep_id, day, dep.packages, via_map=None)
        for adv_id in p["close"]:
            snap.exposures.pop((dep_id, adv_id), None)
            snap.history.record_exposure_close(dep_id, adv_id, day)
        for adv_id, new_ver in p["update_ver"]:
            snap.exposures[(dep_id, adv_id)].version = new_ver
            snap.history.record_exposure_version_update(dep_id, adv_id, day, new_ver)
        for d_id, a_id, e_eco, pkg, ver, opened_day, fix_by in p["insert"]:
            snap.exposures[(d_id, a_id)] = ExposureRecord(
                deployment_id=d_id,
                advisory_id=a_id,
                ecosystem=e_eco,
                package=pkg,
                version=ver,
                opened_day=opened_day,
                fix_by=fix_by,
            )
            snap.history.record_exposure_open(d_id, a_id, opened_day, fix_by, ver)
        return
    if op == "change":
        dep_id = p["deployment_id"]
        dep = snap.deployments[dep_id]
        dep.criticality = p["criticality"]
        windows = tuple(sorted(p["windows"]))
        dep.windows = windows
        dep.windows_set = frozenset(windows)
        snap.history.record_settings_change(dep_id, p["day"], p["criticality"], windows)
        return
    if op == "plan":
        snap.plans[p["day"]] = PlanRecord(
            day=p["day"],
            slots=p["slots"],
            upgrades=tuple(p["upgrades"]),
        )
        return
    raise ValueError(f"unknown journal op: {op!r}")


class Storage:
    """Authoritative SQLite WAL store backed by a base snapshot and append-only journal."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path)) if db_path != ":memory:" else ""
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(
            db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._configure()
        self._init_schema()
        self.checkpoint_truncate()

    def _configure(self) -> None:
        sync_mode = os.environ.get("EXPOSURE_SQLITE_SYNC", "NORMAL").upper()
        if sync_mode not in ("OFF", "NORMAL", "FULL", "EXTRA"):
            sync_mode = "NORMAL"
        self._conn.execute("PRAGMA page_size = 1024;")
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute(f"PRAGMA synchronous = {sync_mode};")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA cache_size = -32768;")
        self._conn.execute("PRAGMA wal_autocheckpoint = 0;")
        self._conn.execute("PRAGMA journal_size_limit = 0;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")

    def checkpoint_truncate(self) -> tuple[int, int, int]:
        """Flush WAL frames into the main database and truncate the WAL file."""
        row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        if row is None:
            return (0, 0, 0)
        return (int(row[0]), int(row[1]), int(row[2]))

    def _init_schema(self) -> None:
        ddl_statements = (
            """
            CREATE TABLE IF NOT EXISTS snapshot_store (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                payload_json TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS journal (
                seq INTEGER PRIMARY KEY,
                op TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """,
        )
        with self.transaction() as conn:
            for stmt in ddl_statements:
                conn.execute(stmt)

    def close(self) -> None:
        try:
            self.checkpoint_truncate()
        except sqlite3.Error:
            pass
        self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def load_snapshot(self) -> LoadedSnapshot:
        """Load persisted base snapshot and replay all committed journal events."""
        cur = self._conn.cursor()
        row = cur.execute("SELECT payload_json FROM snapshot_store WHERE id = 1").fetchone()
        snap = _snapshot_from_state_dict(json.loads(row[0])) if row is not None else _empty_snapshot()

        for op, payload_json in cur.execute(
            "SELECT op, payload_json FROM journal ORDER BY seq ASC"
        ).fetchall():
            _apply_journal_event(snap, op, json.loads(payload_json))

        return snap

    def replace_all(self, snapshot: LoadedSnapshot) -> None:
        """Atomically replace persisted base snapshot, clear journal, and truncate WAL."""
        payload_json = json.dumps(
            _build_export_state_payload(snapshot),
            separators=(",", ":"),
            ensure_ascii=False,
        )
        with self.transaction() as conn:
            conn.execute("DELETE FROM journal")
            conn.execute(
                "INSERT OR REPLACE INTO snapshot_store (id, payload_json) VALUES (1, ?)",
                (payload_json,),
            )

        self.checkpoint_truncate()
        page_count = int(self._conn.execute("PRAGMA page_count;").fetchone()[0])
        freelist_count = int(self._conn.execute("PRAGMA freelist_count;").fetchone()[0])
        live_pages = max(1, page_count - freelist_count)
        if freelist_count > 256 and freelist_count >= live_pages:
            self._conn.execute("VACUUM;")
            self.checkpoint_truncate()

    @staticmethod
    def append_event(
        conn: sqlite3.Connection,
        op: str,
        payload: dict[str, Any],
        *,
        idem: IdempotencyRecord | None = None,
        highest: int | None = None,
    ) -> None:
        """Append one atomic mutation record to the WAL journal."""
        if idem is not None:
            payload["idem"] = _encode_idem(idem)
        if highest is not None:
            payload["highest"] = highest
        conn.execute(
            "INSERT INTO journal (op, payload_json) VALUES (?, ?)",
            (op, json.dumps(payload, separators=(",", ":"), ensure_ascii=False)),
        )
