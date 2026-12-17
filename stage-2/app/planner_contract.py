"""Typed Stage-2 interface contract between state.py and the patch planning engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.models import (
    PackageKey,
    VersionKey,
    VersionRange,
    compute_weight,
    is_in_window,
    version_in_ranges,
)


@dataclass(frozen=True, slots=True)
class PlanAdvisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: tuple[VersionRange, ...]
    severity: int
    likelihood: int  # 0..1000 per mille
    published_day: int
    exploited_day: Optional[int]


@dataclass(frozen=True, slots=True)
class PlanDeployment:
    deployment_id: str
    team_id: str
    criticality: int  # current criticality on ctx.day (1..5)
    windows: frozenset[int]  # weekdays 0..6
    packages: dict[PackageKey, str]  # (ecosystem, package) -> running version string


@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str  # running version string
    opened_day: int
    fix_by: int


@dataclass(frozen=True, slots=True)
class PlanningContext:
    day: int
    slots: int
    deployments: dict[str, PlanDeployment]
    advisories: dict[str, PlanAdvisory]
    open_exposures: tuple[PlanExposure, ...]
    releases: dict[PackageKey, tuple[str, ...]]  # (eco, pkg) -> released strings sorted ascending
    version_keys: dict[tuple[str, str], VersionKey]  # (eco, version_str) -> VersionKey
    yanked_releases: dict[PackageKey, frozenset[str]]  # (eco, pkg) -> yanked released strings
    frozen_deployments: frozenset[str]  # deployment_ids frozen on ctx.day
    deployment_freezes: dict[str, tuple[tuple[int, int], ...]]  # deployment_id -> ((from, until), ...)


@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: str  # exact released version string from ctx.releases[(ecosystem, package)]


def baseline_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Reference Stage-2 starting policy ('A starting policy' + §14).

    Ranks closable open exposures on in-window, non-frozen deployments by
    weight descending (ties by deployment_id, then advisory_id), and walks to
    the end of the list picking, for each unchosen (deployment_id, ecosystem,
    package), the oldest non-yanked newer release that closes the exposure and
    keeps total slot cost <= ctx.slots.
    """
    if ctx.slots <= 0 or not ctx.open_exposures:
        return []

    candidates: list[tuple[int, str, str, str, str, VersionKey]] = []
    # (neg_weight, deployment_id, advisory_id, ecosystem, package, running_key)

    for exp in ctx.open_exposures:
        if exp.deployment_id in ctx.frozen_deployments:
            continue
        dep = ctx.deployments[exp.deployment_id]
        if not is_in_window(ctx.day, dep.windows):
            continue

        pkg_key = (exp.ecosystem, exp.package)
        running_ver = dep.packages.get(pkg_key)
        if running_ver is None:
            continue
        running_key = ctx.version_keys[(exp.ecosystem, running_ver)]

        releases = ctx.releases.get(pkg_key)
        if not releases:
            continue

        yanked = ctx.yanked_releases.get(pkg_key)
        adv = ctx.advisories[exp.advisory_id]
        has_closing = False
        for rel_ver in releases:
            if yanked is not None and rel_ver in yanked:
                continue
            rel_key = ctx.version_keys[(exp.ecosystem, rel_ver)]
            if rel_key <= running_key:
                continue
            if not version_in_ranges(rel_key, adv.ranges):
                has_closing = True
                break

        if not has_closing:
            continue

        weight = compute_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=ctx.day,
        )
        candidates.append(
            (-weight, exp.deployment_id, exp.advisory_id, exp.ecosystem, exp.package, running_key)
        )

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[PlannedUpgrade] = []
    chosen_dep_pkg: set[tuple[str, str, str]] = set()
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    slots_used = 0

    for _, dep_id, adv_id, eco, pkg, running_key in candidates:
        dep_pkg_key = (dep_id, eco, pkg)
        if dep_pkg_key in chosen_dep_pkg:
            continue
        if eco == "plain" and slots_used >= ctx.slots:
            continue

        pkg_key = (eco, pkg)
        releases = ctx.releases[pkg_key]
        yanked = ctx.yanked_releases.get(pkg_key)
        adv = ctx.advisories[adv_id]

        chosen_ver: Optional[str] = None
        chosen_key: Optional[VersionKey] = None
        for rel_ver in releases:
            if yanked is not None and rel_ver in yanked:
                continue
            rel_key = ctx.version_keys[(eco, rel_ver)]
            if rel_key <= running_key:
                continue
            if version_in_ranges(rel_key, adv.ranges):
                continue
            if eco == "plain":
                if slots_used + 1 <= ctx.slots:
                    chosen_ver = rel_ver
                    chosen_key = rel_key
                    break
            else:
                if (eco, pkg, rel_key) in shared_slots or slots_used + 1 <= ctx.slots:
                    chosen_ver = rel_ver
                    chosen_key = rel_key
                    break

        if chosen_ver is None:
            continue

        chosen_dep_pkg.add(dep_pkg_key)
        if eco == "plain":
            slots_used += 1
        else:
            assert chosen_key is not None
            slot_key = (eco, pkg, chosen_key)
            if slot_key not in shared_slots:
                shared_slots.add(slot_key)
                slots_used += 1
        upgrades.append(
            PlannedUpgrade(
                deployment_id=dep_id,
                ecosystem=eco,
                package=pkg,
                version=chosen_ver,
            )
        )

    return upgrades
