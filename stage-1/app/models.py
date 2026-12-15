"""Core domain types, regex validators, version math, and exposure risk calculations."""

from __future__ import annotations

import re
from collections.abc import Sequence, Set as AbstractSet
from dataclasses import dataclass, field
from typing import Optional

VersionTuple = tuple[int, int, int]

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
VERSION_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)


@dataclass(frozen=True, slots=True)
class VersionRange:
    """Half-open version interval [introduced, fixed) with optional unbounded endpoints."""

    introduced: Optional[VersionTuple]
    fixed: Optional[VersionTuple]

    def to_dict(self) -> dict[str, Optional[str]]:
        return {
            "introduced": format_version(self.introduced) if self.introduced is not None else None,
            "fixed": format_version(self.fixed) if self.fixed is not None else None,
        }


def is_valid_package(value: str) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: str) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def parse_version(value: str) -> VersionTuple:
    """Parse MAJOR.MINOR.PATCH into a 3-tuple of ints, raising ValueError if invalid."""
    if not isinstance(value, str):
        raise ValueError("version must be a string")
    match = VERSION_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid version: {value!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_version(version: VersionTuple) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def version_in_range(version: VersionTuple, rng: VersionRange) -> bool:
    """Return True iff version lies inside [introduced, fixed)."""
    if rng.introduced is not None and version < rng.introduced:
        return False
    if rng.fixed is not None and version >= rng.fixed:
        return False
    return True


def version_in_ranges(version: VersionTuple, ranges: Sequence[VersionRange]) -> bool:
    """Return True iff version lies inside at least one range."""
    for rng in ranges:
        if version_in_range(version, rng):
            return True
    return False


def fix_by_offset(severity: int) -> int:
    """Return SLA days added to opened_day based on advisory severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def compute_fix_by(opened_day: int, severity: int) -> int:
    return opened_day + fix_by_offset(severity)


def is_in_window(day: int, windows: AbstractSet[int]) -> bool:
    """Return True iff day mod 7 is in the deployment's maintenance windows (§3)."""
    return (day % 7) in windows


def compute_weight(
    criticality: int,
    severity: int,
    exploited_day: Optional[int],
    fix_by: int,
    day: int,
) -> int:
    """Compute exact integer exposure weight on day d (§11)."""
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exploited_mult * overdue_mult


@dataclass(slots=True)
class CallerIdentity:
    """Authenticated caller identity mapped from an active bearer token."""

    caller_id: str  # "feed", "scanner", "ops", or "team:<team_id>"
    role: str  # "feed", "scanner", "ops", or "team"
    team_id: Optional[str] = None


@dataclass(slots=True)
class DeploymentRecord:
    """Mutable in-memory representation of a deployment."""

    deployment_id: str
    team_id: str
    criticality: int
    windows: tuple[int, ...]
    windows_set: frozenset[int]
    packages: dict[str, str] = field(default_factory=dict)
    last_scan_day: Optional[int] = None

    def to_api_dict(self) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"package": pkg, "version": self.packages[pkg]}
                for pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class AdvisoryRecord:
    """In-memory representation of a published advisory."""

    advisory_id: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None

    def matches(self, version: VersionTuple) -> bool:
        return version_in_ranges(version, self.ranges)

    def to_api_dict(self) -> dict[str, object]:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [r.to_dict() for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass(slots=True)
class ExposureRecord:
    """In-memory representation of a currently open exposure."""

    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int

    def to_api_dict(self, *, exploited: bool, current_day: int) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "package": self.package,
            "version": self.version,
            "opened_day": self.opened_day,
            "fix_by": self.fix_by,
            "exploited": exploited,
            "overdue": current_day > self.fix_by,
        }


@dataclass(frozen=True, slots=True)
class PlanRecord:
    """Immutable record of a generated daily patch plan."""

    day: int
    slots: int
    upgrades: tuple[dict[str, str], ...]

    def to_api_dict(self) -> dict[str, object]:
        return {
            "day": self.day,
            "slots": self.slots,
            "upgrades": [dict(u) for u in self.upgrades],
        }


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """Persisted idempotent response record scoped to a permanent caller_id."""

    caller_id: str
    key: str
    method: str
    path: str
    body_canonical: str
    status_code: int
    response_json: str
