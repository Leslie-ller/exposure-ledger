"""Typed interface contract between state.py and the patch planning engine (§4 & §14)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.models import (
    VersionRange,
    VersionTuple,
    compute_weight,
    is_in_window,
    version_in_ranges,
)


@dataclass(frozen=True, slots=True)
class PlanAdvisory:
    advisory_id: str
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
    packages: dict[str, str]  # package -> currently running version string


@dataclass(frozen=True, slots=True)
class PlanExposure:
    deployment_id: str
    advisory_id: str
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
    releases: dict[str, tuple[str, ...]]  # package -> released version strings sorted ascending
    version_tuples: dict[str, VersionTuple]  # cached version str -> (major, minor, patch)


@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    package: str
    version: str


def baseline_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Reference starting policy from §14.

    Lists each open exposure on a deployment in window on ctx.day that some
    released version newer than running would close, ranks by weight descending
    (ties by deployment_id, then advisory_id), and picks up to ctx.slots unique
    (deployment_id, package) upgrades to the oldest newer closing release.
    """
    if ctx.slots <= 0 or not ctx.open_exposures:
        return []

    candidates: list[tuple[int, str, str, str, str]] = []
    # (neg_weight, deployment_id, advisory_id, package, target_version)

    for exp in ctx.open_exposures:
        dep = ctx.deployments[exp.deployment_id]
        if not is_in_window(ctx.day, dep.windows):
            continue

        running_ver = dep.packages.get(exp.package)
        if running_ver is None:
            continue
        running_tuple = ctx.version_tuples[running_ver]

        releases = ctx.releases.get(exp.package)
        if not releases:
            continue

        adv = ctx.advisories[exp.advisory_id]
        target_ver: Optional[str] = None
        for rel_ver in releases:
            rel_tuple = ctx.version_tuples[rel_ver]
            if rel_tuple <= running_tuple:
                continue
            if not version_in_ranges(rel_tuple, adv.ranges):
                target_ver = rel_ver
                break

        if target_ver is None:
            continue

        weight = compute_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=ctx.day,
        )
        candidates.append((-weight, exp.deployment_id, exp.advisory_id, exp.package, target_ver))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[PlannedUpgrade] = []
    chosen: set[tuple[str, str]] = set()
    for _, dep_id, _, pkg, target_ver in candidates:
        if len(upgrades) >= ctx.slots:
            break
        key = (dep_id, pkg)
        if key in chosen:
            continue
        chosen.add(key)
        upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=target_ver))

    return upgrades
