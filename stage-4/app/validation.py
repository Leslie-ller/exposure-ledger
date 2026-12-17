"""Strict Stage-4 request schema, header, query validation, and canonical API errors."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from app.models import (
    PackageKey,
    RequirementSpec,
    VersionKey,
    VersionRange,
    is_valid_ecosystem,
    is_valid_id,
    is_valid_package,
    parse_version,
)

INT_STR_RE = re.compile(r"\A-?[0-9]+\Z", re.ASCII)


class ApiError(Exception):
    """Structured HTTP error matching the Exposure error envelope (§4)."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, dict[str, str]]:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {val}")


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    """Strictly parse a UTF-8 JSON object, rejecting non-objects and NaN/Infinity."""
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_error("request body must be valid UTF-8") from exc

    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise validation_error("request body must be valid JSON") from exc

    if not isinstance(parsed, dict):
        raise validation_error("request body must be a JSON object")
    return parsed


def canonical_json(data: Any) -> str:
    """Deterministic compact JSON encoding for body equality and digesting."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def require_exact_keys(
    obj: dict[str, Any],
    required: set[str],
    optional: Optional[set[str]] = None,
    context: str = "body",
) -> None:
    allowed = required | (optional or set())
    keys = set(obj.keys())
    extra = keys - allowed
    if extra:
        raise validation_error(f"unknown field(s) in {context}: {', '.join(sorted(extra))}")
    missing = required - keys
    if missing:
        raise validation_error(f"missing required field(s) in {context}: {', '.join(sorted(missing))}")


def require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise validation_error(f"{field_name} must be an integer")
    if min_val is not None and value < min_val:
        raise validation_error(f"{field_name} must be >= {min_val}")
    if max_val is not None and value > max_val:
        raise validation_error(f"{field_name} must be <= {max_val}")
    return value


def require_non_empty_token(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) == 0 or value.strip() == "":
        raise validation_error(f"{field_name} must be a non-empty string")
    if "\r" in value or "\n" in value:
        raise validation_error(f"{field_name} contains invalid control characters")
    return value


def require_valid_id(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not is_valid_id(value):
        raise validation_error(f"{field_name} is not a valid id")
    return value


def require_valid_ecosystem(value: Any, field_name: str = "ecosystem") -> str:
    if not is_valid_ecosystem(value):
        raise validation_error(f"{field_name} must be one of plain, wren, heron, crane")
    return value


def require_optional_ecosystem(data: dict[str, Any], field_name: str = "ecosystem") -> str:
    if "ecosystem" not in data:
        return "plain"
    return require_valid_ecosystem(data["ecosystem"], field_name)


def require_valid_package(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not is_valid_package(value):
        raise validation_error(f"{field_name} is not a valid package name")
    return value


def require_valid_version(ecosystem: str, value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise validation_error(f"{field_name} must be a version string")
    try:
        parse_version(ecosystem, value)
    except ValueError as exc:
        raise validation_error(f"{field_name} is not a valid {ecosystem} version") from exc
    return value


def parse_version_range(ecosystem: str, item: Any, context: str) -> VersionRange:
    """Validate and parse a `{introduced, fixed}` range object in the given ecosystem."""
    if not isinstance(item, dict):
        raise validation_error(f"{context} must be an object")
    require_exact_keys(item, {"introduced", "fixed"}, context=context)

    raw_intro = item["introduced"]
    raw_fixed = item["fixed"]

    intro_str: Optional[str] = None
    intro_k: Optional[VersionKey] = None
    if raw_intro is not None:
        intro_str = require_valid_version(ecosystem, raw_intro, f"{context}.introduced")
        intro_k = parse_version(ecosystem, intro_str)

    fixed_str: Optional[str] = None
    fixed_k: Optional[VersionKey] = None
    if raw_fixed is not None:
        fixed_str = require_valid_version(ecosystem, raw_fixed, f"{context}.fixed")
        fixed_k = parse_version(ecosystem, fixed_str)

    if intro_k is not None and fixed_k is not None and intro_k >= fixed_k:
        raise validation_error(f"{context}.introduced must be older than fixed")

    return VersionRange(
        introduced=intro_k,
        fixed=fixed_k,
        introduced_raw=intro_str,
        fixed_raw=fixed_str,
    )


def parse_requires_list(
    ecosystem: str,
    owner_package: str,
    raw_requires: Any,
    context: str = "requires",
) -> tuple[RequirementSpec, ...]:
    """Validate and parse a release's `requires` list (0..10 items, distinct non-self packages)."""
    if not isinstance(raw_requires, list) or len(raw_requires) > 10:
        raise validation_error(f"{context} must be a list of at most 10 requirements")

    seen_pkgs: set[str] = set()
    parsed: list[RequirementSpec] = []
    for idx, item in enumerate(raw_requires):
        item_ctx = f"{context}[{idx}]"
        if not isinstance(item, dict):
            raise validation_error(f"{item_ctx} must be an object")
        require_exact_keys(item, {"package", "range"}, context=item_ctx)
        req_pkg = require_valid_package(item["package"], f"{item_ctx}.package")
        if req_pkg == owner_package:
            raise validation_error(f"{item_ctx}.package must not be the release's own package")
        if req_pkg in seen_pkgs:
            raise validation_error(f"duplicate requirement package in {context}: {req_pkg}")
        seen_pkgs.add(req_pkg)
        rng = parse_version_range(ecosystem, item["range"], f"{item_ctx}.range")
        parsed.append(RequirementSpec(package=req_pkg, range=rng))
    return tuple(parsed)


def require_windows(value: Any, field_name: str = "windows") -> tuple[int, ...]:
    if not isinstance(value, list) or len(value) == 0:
        raise validation_error(f"{field_name} must be a non-empty list of integers")
    seen: set[int] = set()
    for item in value:
        w = require_strict_int(item, f"{field_name} item", min_val=0, max_val=6)
        if w in seen:
            raise validation_error(f"{field_name} must contain distinct integers")
        seen.add(w)
    return tuple(sorted(seen))


def validate_idempotency_key(headers: Any) -> str:
    """Validate required Idempotency-Key header (1..200 chars, single header)."""
    if hasattr(headers, "getlist"):
        values = headers.getlist("idempotency-key")
    else:
        raw = headers.get("idempotency-key")
        values = [] if raw is None else [raw]

    if len(values) != 1:
        raise validation_error("Idempotency-Key header is required")
    key = values[0]
    if not isinstance(key, str) or not (1 <= len(key) <= 200):
        raise validation_error("Idempotency-Key must be 1 to 200 characters")
    return key


def parse_bearer_token(headers: Mapping[str, str]) -> str:
    """Extract Bearer token from Authorization header or raise 401 unauthenticated."""
    if hasattr(headers, "getlist"):
        values = headers.getlist("authorization")
        if len(values) != 1:
            raise ApiError(401, "unauthenticated", "missing or invalid Authorization header")
        auth = values[0]
    else:
        auth = headers.get("authorization")
        if auth is None:
            raise ApiError(401, "unauthenticated", "missing Authorization header")

    if not auth.startswith("Bearer "):
        raise ApiError(401, "unauthenticated", "Authorization header must use Bearer scheme")
    token = auth[7:]
    if not token:
        raise ApiError(401, "unauthenticated", "empty bearer token")
    return token


@dataclass(frozen=True, slots=True)
class ValidatedReset:
    teams: list[tuple[str, str]]  # (team_id, token)
    deployments: list[tuple[str, str, int, tuple[int, ...]]]  # (dep_id, team_id, crit, windows)
    feed_token: str
    scanner_token: str
    ops_token: str


def validate_reset_body(data: dict[str, Any]) -> ValidatedReset:
    require_exact_keys(
        data,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
    )
    feed_token = require_non_empty_token(data["feed_token"], "feed_token")
    scanner_token = require_non_empty_token(data["scanner_token"], "scanner_token")
    ops_token = require_non_empty_token(data["ops_token"], "ops_token")

    used_tokens: set[str] = set()
    for name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in used_tokens:
            raise validation_error(f"duplicate token in reset: {name}")
        used_tokens.add(tok)

    raw_teams = data["teams"]
    if not isinstance(raw_teams, list):
        raise validation_error("teams must be a list")

    team_ids: set[str] = set()
    teams: list[tuple[str, str]] = []
    for idx, item in enumerate(raw_teams):
        if not isinstance(item, dict):
            raise validation_error(f"teams[{idx}] must be an object")
        require_exact_keys(item, {"team_id", "token"}, context=f"teams[{idx}]")
        team_id = require_valid_id(item["team_id"], f"teams[{idx}].team_id")
        token = require_non_empty_token(item["token"], f"teams[{idx}].token")
        if team_id in team_ids:
            raise validation_error(f"duplicate team_id: {team_id}")
        if token in used_tokens:
            raise validation_error(f"duplicate token for team {team_id}")
        team_ids.add(team_id)
        used_tokens.add(token)
        teams.append((team_id, token))

    raw_deps = data["deployments"]
    if not isinstance(raw_deps, list):
        raise validation_error("deployments must be a list")

    dep_ids: set[str] = set()
    deployments: list[tuple[str, str, int, tuple[int, ...]]] = []
    for idx, item in enumerate(raw_deps):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            context=f"deployments[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        team_id = require_valid_id(item["team_id"], f"deployments[{idx}].team_id")
        if dep_id in dep_ids:
            raise validation_error(f"duplicate deployment_id: {dep_id}")
        if team_id not in team_ids:
            raise validation_error(f"deployment {dep_id} references unknown team_id {team_id}")
        criticality = require_strict_int(
            item["criticality"], f"deployments[{idx}].criticality", min_val=1, max_val=5
        )
        windows = require_windows(item["windows"], f"deployments[{idx}].windows")
        dep_ids.add(dep_id)
        deployments.append((dep_id, team_id, criticality, windows))

    return ValidatedReset(
        teams=teams,
        deployments=deployments,
        feed_token=feed_token,
        scanner_token=scanner_token,
        ops_token=ops_token,
    )


@dataclass(frozen=True, slots=True)
class ValidatedTokenRotation:
    role: Optional[str]
    team_id: Optional[str]
    token: str
    day: int


def validate_token_body(data: dict[str, Any]) -> ValidatedTokenRotation:
    require_exact_keys(data, {"token", "day"}, optional={"role", "team_id"})
    has_role = "role" in data
    has_team = "team_id" in data
    if has_role == has_team:
        raise validation_error("body must specify exactly one of role or team_id")

    token = require_non_empty_token(data["token"], "token")
    day = require_strict_int(data["day"], "day", min_val=0)

    if has_role:
        role = data["role"]
        if role not in ("feed", "scanner"):
            raise validation_error("role must be 'feed' or 'scanner'")
        return ValidatedTokenRotation(role=role, team_id=None, token=token, day=day)

    team_id = require_valid_id(data["team_id"], "team_id")
    return ValidatedTokenRotation(role=None, team_id=team_id, token=token, day=day)


@dataclass(frozen=True, slots=True)
class ValidatedRelease:
    ecosystem: str
    package: str
    version: str
    day: int
    requires: tuple[RequirementSpec, ...]


def validate_release_body(data: dict[str, Any]) -> ValidatedRelease:
    require_exact_keys(
        data,
        {"package", "version", "day"},
        optional={"ecosystem", "requires"},
    )
    ecosystem = require_optional_ecosystem(data)
    package = require_valid_package(data["package"], "package")
    version = require_valid_version(ecosystem, data["version"], "version")
    day = require_strict_int(data["day"], "day", min_val=0)
    requires: tuple[RequirementSpec, ...] = ()
    if "requires" in data:
        requires = parse_requires_list(ecosystem, package, data["requires"], "requires")
    return ValidatedRelease(
        ecosystem=ecosystem,
        package=package,
        version=version,
        day=day,
        requires=requires,
    )


@dataclass(frozen=True, slots=True)
class ValidatedYank:
    ecosystem: str
    package: str
    version: str
    day: int


def validate_yank_body(data: dict[str, Any]) -> ValidatedYank:
    require_exact_keys(data, {"package", "version", "day"}, optional={"ecosystem"})
    ecosystem = require_optional_ecosystem(data)
    return ValidatedYank(
        ecosystem=ecosystem,
        package=require_valid_package(data["package"], "package"),
        version=require_valid_version(ecosystem, data["version"], "version"),
        day=require_strict_int(data["day"], "day", min_val=0),
    )


@dataclass(frozen=True, slots=True)
class ValidatedFreeze:
    deployment_id: str
    from_day: int
    until_day: int
    day: int


def validate_freeze_body(data: dict[str, Any]) -> ValidatedFreeze:
    require_exact_keys(data, {"deployment_id", "from", "until", "day"})
    deployment_id = require_valid_id(data["deployment_id"], "deployment_id")
    day = require_strict_int(data["day"], "day", min_val=0)
    from_day = require_strict_int(data["from"], "from", min_val=day)
    until_day = require_strict_int(data["until"], "until", min_val=from_day)
    return ValidatedFreeze(
        deployment_id=deployment_id,
        from_day=from_day,
        until_day=until_day,
        day=day,
    )


@dataclass(frozen=True, slots=True)
class ValidatedAcceptance:
    deployment_id: str
    advisory_id: str
    until: int
    day: int


def validate_acceptance_body(data: dict[str, Any]) -> ValidatedAcceptance:
    require_exact_keys(data, {"deployment_id", "advisory_id", "until", "day"})
    deployment_id = require_valid_id(data["deployment_id"], "deployment_id")
    advisory_id = require_valid_id(data["advisory_id"], "advisory_id")
    day = require_strict_int(data["day"], "day", min_val=0)
    until = require_strict_int(data["until"], "until", min_val=day)
    return ValidatedAcceptance(
        deployment_id=deployment_id,
        advisory_id=advisory_id,
        until=until,
        day=day,
    )


@dataclass(frozen=True, slots=True)
class ValidatedAdvisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int
    likelihood: int
    day: int


def validate_advisory_body(data: dict[str, Any]) -> ValidatedAdvisory:
    require_exact_keys(
        data,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        optional={"ecosystem"},
    )
    advisory_id = require_valid_id(data["advisory_id"], "advisory_id")
    ecosystem = require_optional_ecosystem(data)
    package = require_valid_package(data["package"], "package")
    severity = require_strict_int(data["severity"], "severity", min_val=0, max_val=100)
    likelihood = require_strict_int(data["likelihood"], "likelihood", min_val=0, max_val=1000)
    day = require_strict_int(data["day"], "day", min_val=0)

    raw_ranges = data["ranges"]
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise validation_error("ranges must be a list of 1 to 10 range objects")

    parsed_ranges = [
        parse_version_range(ecosystem, item, f"ranges[{idx}]")
        for idx, item in enumerate(raw_ranges)
    ]

    return ValidatedAdvisory(
        advisory_id=advisory_id,
        ecosystem=ecosystem,
        package=package,
        ranges=tuple(parsed_ranges),
        severity=severity,
        likelihood=likelihood,
        day=day,
    )


@dataclass(frozen=True, slots=True)
class ValidatedAmendment:
    day: int
    ranges: Optional[tuple[VersionRange, ...]]
    severity: Optional[int]


def validate_amendment_body(data: dict[str, Any], ecosystem: str) -> ValidatedAmendment:
    require_exact_keys(data, {"day"}, optional={"ranges", "severity"})
    if "ranges" not in data and "severity" not in data:
        raise validation_error("amendment must include at least one of ranges or severity")

    day = require_strict_int(data["day"], "day", min_val=0)

    ranges: Optional[tuple[VersionRange, ...]] = None
    if "ranges" in data:
        raw_ranges = data["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise validation_error("ranges must be a list of 1 to 10 range objects")
        ranges = tuple(
            parse_version_range(ecosystem, item, f"ranges[{idx}]")
            for idx, item in enumerate(raw_ranges)
        )

    severity: Optional[int] = None
    if "severity" in data:
        severity = require_strict_int(data["severity"], "severity", min_val=0, max_val=100)

    return ValidatedAmendment(day=day, ranges=ranges, severity=severity)


def validate_withdrawal_body(data: dict[str, Any]) -> int:
    require_exact_keys(data, {"day"})
    return require_strict_int(data["day"], "day", min_val=0)


@dataclass(frozen=True, slots=True)
class ValidatedExploited:
    day: int
    since: Optional[int]


def validate_exploited_body(data: dict[str, Any]) -> ValidatedExploited:
    require_exact_keys(data, {"day"}, optional={"since"})
    day = require_strict_int(data["day"], "day", min_val=0)
    since: Optional[int] = None
    if "since" in data:
        since = require_strict_int(data["since"], "since", min_val=0, max_val=day)
    return ValidatedExploited(day=day, since=since)


@dataclass(frozen=True, slots=True)
class ValidatedScan:
    day: int
    packages: dict[PackageKey, str]


def validate_scan_body(data: dict[str, Any]) -> ValidatedScan:
    require_exact_keys(data, {"day", "packages"})
    day = require_strict_int(data["day"], "day", min_val=0)
    raw_pkgs = data["packages"]
    if not isinstance(raw_pkgs, list):
        raise validation_error("packages must be a list")

    packages: dict[PackageKey, str] = {}
    for idx, item in enumerate(raw_pkgs):
        if not isinstance(item, dict):
            raise validation_error(f"packages[{idx}] must be an object")
        require_exact_keys(
            item,
            {"package", "version"},
            optional={"ecosystem"},
            context=f"packages[{idx}]",
        )
        eco = require_optional_ecosystem(item, f"packages[{idx}].ecosystem")
        pkg = require_valid_package(item["package"], f"packages[{idx}].package")
        ver = require_valid_version(eco, item["version"], f"packages[{idx}].version")
        key = (eco, pkg)
        if key in packages:
            raise validation_error(f"duplicate package in scan: {eco}/{pkg}")
        packages[key] = ver

    return ValidatedScan(day=day, packages=packages)


@dataclass(frozen=True, slots=True)
class ValidatedDeploymentChange:
    day: int
    criticality: Optional[int]
    windows: Optional[tuple[int, ...]]


def validate_deployment_change_body(data: dict[str, Any]) -> ValidatedDeploymentChange:
    require_exact_keys(data, {"day"}, optional={"criticality", "windows"})
    if "criticality" not in data and "windows" not in data:
        raise validation_error("change must include at least one of criticality or windows")

    day = require_strict_int(data["day"], "day", min_val=0)
    criticality = (
        require_strict_int(data["criticality"], "criticality", min_val=1, max_val=5)
        if "criticality" in data
        else None
    )
    windows = require_windows(data["windows"], "windows") if "windows" in data else None
    return ValidatedDeploymentChange(day=day, criticality=criticality, windows=windows)


@dataclass(frozen=True, slots=True)
class ValidatedPlanRequest:
    day: int
    slots: int


def validate_plan_body(data: dict[str, Any]) -> ValidatedPlanRequest:
    require_exact_keys(data, {"day", "slots"})
    return ValidatedPlanRequest(
        day=require_strict_int(data["day"], "day", min_val=0),
        slots=require_strict_int(data["slots"], "slots", min_val=0, max_val=1000),
    )


def validate_as_of_param(raw_val: Optional[str], *, min_day: int, max_day: int) -> int:
    """Validate an `as_of` query string integer within `[min_day, max_day]`."""
    if raw_val is None or INT_STR_RE.fullmatch(raw_val) is None:
        raise validation_error("as_of must be an integer day")
    day = int(raw_val)
    if not (min_day <= day <= max_day):
        raise validation_error(f"as_of must be between {min_day} and {max_day}")
    return day


def validate_known_param(
    raw_val: Optional[str],
    *,
    as_of: Optional[int],
    min_known_day: int,
    max_day: int,
) -> int:
    """Validate a `known` query string integer requiring `as_of` and in `[max(as_of, min_known_day), max_day]`."""
    if as_of is None:
        raise validation_error("known requires as_of")
    if raw_val is None or INT_STR_RE.fullmatch(raw_val) is None:
        raise validation_error("known must be an integer day")
    day = int(raw_val)
    lo = max(as_of, min_known_day)
    if not (lo <= day <= max_day):
        raise validation_error(f"known must be between {lo} and {max_day}")
    return day


def validate_as_of_only_query(
    query_params: Any, *, min_day: int, max_day: int
) -> Optional[int]:
    """Validate query parameters for endpoints accepting only optional `as_of` (e.g. GET /deployments/{id})."""
    if query_params is None:
        return None
    keys = set(query_params.keys())
    unknown = keys - {"as_of"}
    if unknown:
        raise validation_error(f"unknown query parameter(s): {', '.join(sorted(unknown))}")
    for k in keys:
        if hasattr(query_params, "getlist") and len(query_params.getlist(k)) > 1:
            raise validation_error(f"duplicate query parameter: {k}")
    if "as_of" not in keys:
        return None
    return validate_as_of_param(query_params.get("as_of"), min_day=min_day, max_day=max_day)


def validate_as_of_known_query(
    query_params: Any,
    *,
    min_as_of_day: int,
    min_known_day: int,
    max_day: int,
) -> tuple[Optional[int], Optional[int]]:
    """Validate query parameters for GET /summary accepting optional `as_of` and `known`."""
    if query_params is None:
        return (None, None)
    keys = set(query_params.keys())
    unknown = keys - {"as_of", "known"}
    if unknown:
        raise validation_error(f"unknown query parameter(s): {', '.join(sorted(unknown))}")
    for k in keys:
        if hasattr(query_params, "getlist") and len(query_params.getlist(k)) > 1:
            raise validation_error(f"duplicate query parameter: {k}")

    as_of: Optional[int] = None
    if "as_of" in keys:
        as_of = validate_as_of_param(
            query_params.get("as_of"),
            min_day=min_as_of_day,
            max_day=max_day,
        )

    known: Optional[int] = None
    if "known" in keys:
        known = validate_known_param(
            query_params.get("known"),
            as_of=as_of,
            min_known_day=min_known_day,
            max_day=max_day,
        )

    return (as_of, known)


@dataclass(frozen=True, slots=True)
class ValidatedExposuresQuery:
    deployment_id: Optional[str]
    ecosystem: Optional[str]
    limit: int
    after: Optional[tuple[str, str]]
    as_of: Optional[int]
    known: Optional[int]


def validate_exposures_query(
    query_params: Any,
    *,
    min_as_of_day: int,
    min_known_day: int,
    max_as_of_day: int,
) -> ValidatedExposuresQuery:
    """Validate query parameters for GET /exposures (check order: limit -> after -> as_of -> known -> ecosystem)."""
    keys = set(query_params.keys())
    unknown = keys - {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
    if unknown:
        raise validation_error(f"unknown query parameter(s): {', '.join(sorted(unknown))}")

    for k in keys:
        if len(query_params.getlist(k)) > 1:
            raise validation_error(f"duplicate query parameter: {k}")

    limit = 100
    if "limit" in keys:
        raw_limit = query_params.get("limit")
        if raw_limit is None or INT_STR_RE.fullmatch(raw_limit) is None:
            raise validation_error("limit must be an integer between 1 and 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise validation_error("limit must be between 1 and 500")

    after: Optional[tuple[str, str]] = None
    if "after" in keys:
        raw_after = query_params.get("after")
        if raw_after is None:
            raise validation_error("after must be <deployment_id>/<advisory_id>")
        parts = raw_after.split("/")
        if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
            raise validation_error("after must be two valid ids joined by '/'")
        after = (parts[0], parts[1])

    as_of: Optional[int] = None
    if "as_of" in keys:
        as_of = validate_as_of_param(
            query_params.get("as_of"),
            min_day=min_as_of_day,
            max_day=max_as_of_day,
        )

    known: Optional[int] = None
    if "known" in keys:
        known = validate_known_param(
            query_params.get("known"),
            as_of=as_of,
            min_known_day=min_known_day,
            max_day=max_as_of_day,
        )

    ecosystem: Optional[str] = None
    if "ecosystem" in keys:
        ecosystem = require_valid_ecosystem(query_params.get("ecosystem"), "ecosystem")

    deployment_id = query_params.get("deployment_id") if "deployment_id" in keys else None
    return ValidatedExposuresQuery(
        deployment_id=deployment_id,
        ecosystem=ecosystem,
        limit=limit,
        after=after,
        as_of=as_of,
        known=known,
    )
