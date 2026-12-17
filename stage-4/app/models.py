"""Core domain types, ecosystem version parsing/ordering, dependency graphs, and Stage-4 exposure risk calculations."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping, Sequence, Set as AbstractSet
from dataclasses import dataclass, field
from typing import Any, Optional

ECOSYSTEMS: tuple[str, ...] = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET: frozenset[str] = frozenset(ECOSYSTEMS)

PackageKey = tuple[str, str]  # (ecosystem, package)
VersionKey = tuple[Any, ...]  # comparable canonical key within an ecosystem

MAX_VERSION_LENGTH = 64

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)

_NUMBER_PAT = r"(?:0|[1-9][0-9]{0,8})"
NUMBER_RE = re.compile(rf"\A{_NUMBER_PAT}\Z", re.ASCII)

PLAIN_VERSION_RE = re.compile(
    rf"\A({_NUMBER_PAT})\.({_NUMBER_PAT})\.({_NUMBER_PAT})\Z",
    re.ASCII,
)

WREN_VERSION_RE = re.compile(
    rf"\A({_NUMBER_PAT})\.({_NUMBER_PAT})\.({_NUMBER_PAT})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z",
    re.ASCII,
)

HERON_VERSION_RE = re.compile(
    rf"\A(?:({_NUMBER_PAT})!)?"
    rf"({_NUMBER_PAT}(?:\.{_NUMBER_PAT}){{0,4}})"
    rf"(?:(a|b|rc|\.post|\.dev)({_NUMBER_PAT}))?\Z",
    re.ASCII,
)

CRANE_VERSION_RE = re.compile(
    rf"\A(?:({_NUMBER_PAT}):)?"
    r"([0-9][0-9A-Za-z.+~]*)"
    r"(?:-([0-9A-Za-z.+~]+))?\Z",
    re.ASCII,
)

_HERON_SUFFIX_RANK: dict[Optional[str], int] = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}

_CRANE_SENTINEL: tuple[tuple[int, ...], int] = ((0,), 0)
_CRANE_ZERO_PART: tuple[tuple[tuple[int, ...], int], ...] = (((0,), 0), _CRANE_SENTINEL)
_CRANE_CHAR_RANK: dict[str, int] = {
    "~": -1,
    ".": 200,
    "+": 201,
    **{chr(c): c for c in range(ord("A"), ord("Z") + 1)},
    **{chr(c): c for c in range(ord("a"), ord("z") + 1)},
}


@dataclass(frozen=True, slots=True)
class VersionRange:
    """Half-open version interval [introduced, fixed) with raw bound spellings preserved."""

    introduced: Optional[VersionKey]
    fixed: Optional[VersionKey]
    introduced_raw: Optional[str] = None
    fixed_raw: Optional[str] = None

    def to_dict(self) -> dict[str, Optional[str]]:
        return {
            "introduced": self.introduced_raw,
            "fixed": self.fixed_raw,
        }


@dataclass(frozen=True, slots=True)
class RequirementSpec:
    """Release dependency requirement on another package in the same ecosystem."""

    package: str
    range: VersionRange

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "range": self.range.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class AdvisoryRevision:
    """Immutable revision of an advisory's affected ranges and severity at moment (day, seq)."""

    day: int
    seq: int
    ranges: tuple[VersionRange, ...]
    severity: int


@dataclass(frozen=True, slots=True)
class ScanEvent:
    """Immutable accepted scan event at moment (day, seq)."""

    day: int
    seq: int
    packages: dict[PackageKey, str]


@dataclass(frozen=True, slots=True)
class AcceptanceRecord:
    """Persisted risk acceptance interval [from_day, until_day] accepted at sequence seq."""

    deployment_id: str
    advisory_id: str
    from_day: int
    until_day: int
    seq: int = 0

    def to_api_dict(self) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "from": self.from_day,
            "until": self.until_day,
        }


def is_valid_ecosystem(value: Any) -> bool:
    return isinstance(value, str) and value in ECOSYSTEM_SET


def is_valid_package(value: Any) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def _parse_plain(value: str) -> VersionKey:
    match = PLAIN_VERSION_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid plain version: {value!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_wren(value: str) -> VersionKey:
    match = WREN_VERSION_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid wren version: {value!r}")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    pre_str = match.group(4)
    if pre_str is None:
        return (major, minor, patch, 1, ())

    pre_idents: list[tuple[int, Any]] = []
    for ident in pre_str.split("."):
        if ident.isdigit():
            if NUMBER_RE.fullmatch(ident) is None:
                raise ValueError(f"invalid numeric pre-release identifier: {ident!r}")
            # Spec: a numeric identifier is NEWER than an alphanumeric one.
            pre_idents.append((1, int(ident)))
        else:
            pre_idents.append((0, ident))
    return (major, minor, patch, 0, tuple(pre_idents))


def _parse_heron(value: str) -> VersionKey:
    match = HERON_VERSION_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid heron version: {value!r}")
    epoch = int(match.group(1)) if match.group(1) is not None else 0
    release_parts = [int(p) for p in match.group(2).split(".")]
    while len(release_parts) < 5:
        release_parts.append(0)
    suffix_kind = match.group(3)
    suffix_rank = _HERON_SUFFIX_RANK[suffix_kind]
    suffix_num = int(match.group(4)) if match.group(4) is not None else 0
    return (
        epoch,
        release_parts[0],
        release_parts[1],
        release_parts[2],
        release_parts[3],
        release_parts[4],
        suffix_rank,
        suffix_num,
    )


def _encode_crane_part(part: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    pairs: list[tuple[tuple[int, ...], int]] = []
    n = len(part)
    i = 0
    while i < n:
        nd_ranks: list[int] = []
        while i < n and not ("0" <= part[i] <= "9"):
            nd_ranks.append(_CRANE_CHAR_RANK[part[i]])
            i += 1
        nd_ranks.append(0)  # END sentinel: ~ (-1) < END (0) < letters < . < +

        d_start = i
        while i < n and "0" <= part[i] <= "9":
            i += 1
        d_len = i - d_start
        if d_len > 9:
            raise ValueError("crane digit run exceeds 9 digits")
        d_val = int(part[d_start:i]) if d_len > 0 else 0
        pairs.append((tuple(nd_ranks), d_val))

    pairs.append(_CRANE_SENTINEL)
    return tuple(pairs)


def _parse_crane(value: str) -> VersionKey:
    match = CRANE_VERSION_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid crane version: {value!r}")
    epoch = int(match.group(1)) if match.group(1) is not None else 0
    upstream = _encode_crane_part(match.group(2))
    rev_str = match.group(3)
    revision = _encode_crane_part(rev_str) if rev_str is not None else _CRANE_ZERO_PART
    return (epoch, upstream, revision)


def parse_version(ecosystem: str, value: str) -> VersionKey:
    """Parse and validate a version string in the given ecosystem into a comparable VersionKey."""
    if not isinstance(value, str) or not (1 <= len(value) <= MAX_VERSION_LENGTH):
        raise ValueError(f"invalid version length or type: {value!r}")
    if ecosystem == "plain":
        return _parse_plain(value)
    if ecosystem == "wren":
        return _parse_wren(value)
    if ecosystem == "heron":
        return _parse_heron(value)
    if ecosystem == "crane":
        return _parse_crane(value)
    raise ValueError(f"unknown ecosystem: {ecosystem!r}")


def same_version(ecosystem: str, a: str, b: str) -> bool:
    """Return True iff two version strings denote the same version in the given ecosystem."""
    return parse_version(ecosystem, a) == parse_version(ecosystem, b)


def version_in_range(version: VersionKey, rng: VersionRange) -> bool:
    """Return True iff version lies inside [introduced, fixed)."""
    if rng.introduced is not None and version < rng.introduced:
        return False
    if rng.fixed is not None and version >= rng.fixed:
        return False
    return True


def version_in_ranges(version: VersionKey, ranges: Sequence[VersionRange]) -> bool:
    """Return True iff version lies inside at least one range."""
    for rng in ranges:
        if version_in_range(version, rng):
            return True
    return False


def _resolve_vk(
    eco: str,
    ver: str,
    version_keys: Optional[Mapping[tuple[str, str], VersionKey]],
) -> VersionKey:
    if version_keys is not None:
        vk = version_keys.get((eco, ver))
        if vk is not None:
            return vk
    return parse_version(eco, ver)


def requirement_holds(
    ecosystem: str,
    req: RequirementSpec,
    packages: Mapping[PackageKey, str],
    version_keys: Optional[Mapping[tuple[str, str], VersionKey]] = None,
) -> bool:
    """Return True iff `packages` runs `(ecosystem, req.package)` inside `req.range`."""
    target_ver = packages.get((ecosystem, req.package))
    if target_ver is None:
        return False
    return version_in_range(_resolve_vk(ecosystem, target_ver, version_keys), req.range)


def broken_deployment_requirement(
    dep_packages: Mapping[PackageKey, str],
    upgrades_for_dep: Mapping[PackageKey, str],
    release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]],
    version_keys: Mapping[tuple[str, str], VersionKey],
) -> Optional[tuple[PackageKey, str, PackageKey, VersionRange, Optional[str]]]:
    """Check Stage-3/4 Rule 3 for a deployment's simultaneous upgrades.

    After applying `upgrades_for_dep` to `dep_packages`, verifies every requirement
    of an upgraded package and every requirement on an upgraded package holds.
    Returns the first failing `(src_pkg, src_ver, dst_pkg, rng, dst_ver)` or `None`.
    """
    if not upgrades_for_dep:
        return None

    after = dict(dep_packages)
    after.update(upgrades_for_dep)
    moved = set(upgrades_for_dep.keys())

    for (eco, pkg), ver in after.items():
        vk = _resolve_vk(eco, ver, version_keys)
        reqs = release_requires.get((eco, pkg, vk))
        if not reqs:
            continue
        src_moved = (eco, pkg) in moved
        for req in reqs:
            dst: PackageKey = (eco, req.package)
            if not src_moved and dst not in moved:
                continue
            dst_ver = after.get(dst)
            if dst_ver is None:
                return ((eco, pkg), ver, dst, req.range, None)
            dst_vk = _resolve_vk(eco, dst_ver, version_keys)
            if not version_in_range(dst_vk, req.range):
                return ((eco, pkg), ver, dst, req.range, dst_ver)

    return None


def compute_via_map(
    packages: Mapping[PackageKey, str],
    release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]],
    version_keys: Optional[Mapping[tuple[str, str], VersionKey]] = None,
) -> dict[PackageKey, tuple[str, ...]]:
    """Compute sorted top-level `via` package names for every running package on a deployment.

    Directed edges `(eco, u) -> (eco, v)` exist whenever `u`'s running release lists `v`
    in `requires` and `(eco, v)` is also running on the deployment (regardless of whether
    `v`'s version satisfies `u`'s range). Top-level nodes have in-degree 0 among running
    packages; a top-level package reaches itself.
    """
    if not packages:
        return {}

    adj: dict[PackageKey, list[PackageKey]] = {}
    in_deg: dict[PackageKey, int] = {pkg_key: 0 for pkg_key in packages}

    for pkg_key, ver in packages.items():
        eco, pkg = pkg_key
        vk = _resolve_vk(eco, ver, version_keys)
        reqs = release_requires.get((eco, pkg, vk))
        if not reqs:
            continue
        edges: list[PackageKey] = []
        for req in reqs:
            target = (eco, req.package)
            if target in packages:
                edges.append(target)
                in_deg[target] += 1
        if edges:
            adj[pkg_key] = edges

    reach: dict[PackageKey, list[str]] = {pkg_key: [] for pkg_key in packages}
    top_nodes = sorted(pkg_key for pkg_key, deg in in_deg.items() if deg == 0)

    for top_node in top_nodes:
        top_pkg = top_node[1]
        visited: set[PackageKey] = {top_node}
        queue: deque[PackageKey] = deque([top_node])
        while queue:
            curr = queue.popleft()
            reach[curr].append(top_pkg)
            for nxt in adj.get(curr, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)

    return {pkg_key: tuple(via_list) for pkg_key, via_list in reach.items()}


def compute_slot_cost(
    upgrades: Sequence[Any],
    version_keys: Optional[Mapping[tuple[str, str], VersionKey]] = None,
) -> int:
    """Compute Stage-2/3/4 slot cost for a sequence of PlannedUpgrade or upgrade dicts.

    Plain upgrades take 1 slot each; upgrades of the same (ecosystem, package)
    in wren/heron/crane to the same version share 1 slot.
    """
    plain_count = 0
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    for u in upgrades:
        if isinstance(u, Mapping):
            eco = u["ecosystem"]
            pkg = u["package"]
            ver = u["version"]
        else:
            eco = u.ecosystem
            pkg = u.package
            ver = u.version

        if eco == "plain":
            plain_count += 1
        else:
            vk = _resolve_vk(eco, ver, version_keys)
            shared_slots.add((eco, pkg, vk))
    return plain_count + len(shared_slots)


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
    *,
    accepted_until: Optional[int] = None,
) -> int:
    """Compute exact integer exposure weight on day d (§11, Stage-4 accepted risk)."""
    if accepted_until is not None and accepted_until >= day:
        return 0
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exploited_mult * overdue_mult


@dataclass(slots=True)
class CallerIdentity:
    """Authenticated caller identity mapped from an active bearer token."""

    caller_id: str  # "feed", "scanner", "ops", or "team:<team_id>"
    role: str  # "feed", "scanner", "ops", or "team"
    team_id: Optional[str] = None


@dataclass(frozen=True, slots=True)
class ReleaseRecord:
    """Immutable record of a published package release and its dependency requirements."""

    ecosystem: str
    package: str
    version: str
    day: int
    requires: tuple[RequirementSpec, ...] = ()

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "day": self.day,
            "requires": [r.to_dict() for r in self.requires],
        }


@dataclass(frozen=True, slots=True)
class FreezeRecord:
    """Persisted deployment freeze interval [from_day, until_day] created on day."""

    deployment_id: str
    from_day: int
    until_day: int
    day: int

    def to_api_dict(self) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "from": self.from_day,
            "until": self.until_day,
            "day": self.day,
        }


@dataclass(slots=True)
class DeploymentRecord:
    """Mutable in-memory representation of a deployment."""

    deployment_id: str
    team_id: str
    criticality: int
    windows: tuple[int, ...]
    windows_set: frozenset[int]
    packages: dict[PackageKey, str] = field(default_factory=dict)
    last_scan_day: Optional[int] = None
    via_map: dict[PackageKey, tuple[str, ...]] = field(default_factory=dict)

    def to_api_dict(self) -> dict[str, object]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": self.packages[(eco, pkg)]}
                for eco, pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class AdvisoryRecord:
    """In-memory representation of a published advisory with Stage-4 revision/withdrawal fields."""

    advisory_id: str
    ecosystem: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None
    amended_day: Optional[int] = None
    withdrawn_day: Optional[int] = None
    exploited_seq: Optional[int] = None

    def matches(self, version: VersionKey) -> bool:
        if self.withdrawn_day is not None:
            return False
        return version_in_ranges(version, self.ranges)

    def to_api_dict(self) -> dict[str, object]:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [r.to_dict() for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


@dataclass(slots=True)
class ExposureRecord:
    """In-memory representation of a currently open exposure."""

    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int

    def to_api_dict(
        self,
        *,
        exploited: bool,
        current_day: int,
        via: Sequence[str] = (),
        fix_by: Optional[int] = None,
        accepted_until: Optional[int] = None,
    ) -> dict[str, object]:
        eff_fix_by = self.fix_by if fix_by is None else fix_by
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "via": list(via),
            "opened_day": self.opened_day,
            "fix_by": eff_fix_by,
            "exploited": exploited,
            "overdue": current_day > eff_fix_by and accepted_until is None,
            "accepted_until": accepted_until,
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
