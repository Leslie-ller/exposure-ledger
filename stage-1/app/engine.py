"""Stage-1 patch planning decision engine (§10 & §14).

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]` adhering to
Stage-1 Rules 3 and 4, determinism, and non-mutation of `ctx`.
"""

from __future__ import annotations

from typing import Optional

from app.models import compute_weight, is_in_window, version_in_ranges
from app.planner_contract import (
    PlanAdvisory,
    PlannedUpgrade,
    PlanningContext,
)


def _oldest_closing_version(
    running_ver: str,
    releases: tuple[str, ...],
    adv: PlanAdvisory,
    version_tuples: dict[str, tuple[int, int, int]],
) -> Optional[str]:
    """Return the oldest released version strictly newer than running_ver outside adv.ranges."""
    running_tuple = version_tuples[running_ver]
    for rel_ver in releases:
        rel_tuple = version_tuples[rel_ver]
        if rel_tuple <= running_tuple:
            continue
        if not version_in_ranges(rel_tuple, adv.ranges):
            return rel_ver
    return None


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build a deterministic Stage-1 patch plan (baseline §14 policy).

    Lists each open exposure on a deployment in maintenance window on `ctx.day`
    that some released version newer than running would close, ranks by weight
    descending (tie-breaking by `deployment_id`, then `advisory_id`), and picks
    up to `ctx.slots` unique `(deployment_id, package)` upgrades to the oldest
    newer closing version.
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

        releases = ctx.releases.get(exp.package)
        if not releases:
            continue

        adv = ctx.advisories[exp.advisory_id]
        target_ver = _oldest_closing_version(running_ver, releases, adv, ctx.version_tuples)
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
        pair = (dep_id, pkg)
        if pair in chosen:
            continue
        chosen.add(pair)
        upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=target_ver))

    return upgrades
