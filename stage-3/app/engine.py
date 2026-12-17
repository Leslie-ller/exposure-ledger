"""Stage-3 baseline dependency-aware patch planning decision engine.

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, implementing a
strictly rule-compliant, deterministic Stage-3 baseline powered by the exact MRV +
domain-propagation bundle solver in `app.planner.bundles`.
"""

from __future__ import annotations

from typing import Optional

from app.models import (
    PackageKey,
    VersionKey,
    compute_weight,
    is_in_window,
    version_in_ranges,
)
from app.planner.bundles import (
    ReleaseCatalog,
    find_exact_closing_bundle,
    is_single_upgrade_valid,
    resolve_vk,
)
from app.planner_contract import (
    PlanAdvisory,
    PlannedUpgrade,
    PlanningContext,
)


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build a strictly Rule-3/Rule-4 compliant deterministic Stage-3 patch plan."""
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []

    day = ctx.day
    deployments = ctx.deployments
    advisories = ctx.advisories
    frozen_today = ctx.frozen_deployments

    catalog = ReleaseCatalog(ctx)

    # Collect closable open exposures on in-window, non-frozen deployments
    # Tuple: (-weight, dep_id, adv_id, eco, pkg, running_vk)
    candidates: list[tuple[int, str, str, str, str, VersionKey]] = []
    for exp in ctx.open_exposures:
        dep_id = exp.deployment_id
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if not is_in_window(day, dep.windows):
            continue
        pk = (exp.ecosystem, exp.package)
        running_ver = dep.packages.get(pk)
        if running_ver is None:
            continue
        run_vk = resolve_vk(ctx, exp.ecosystem, running_ver)
        avail = catalog.get_available(pk)
        if not avail or avail[-1].vk <= run_vk:
            continue
        adv = advisories[exp.advisory_id]
        has_closing = False
        for ent in avail:
            if ent.vk > run_vk and not version_in_ranges(ent.vk, adv.ranges):
                has_closing = True
                break
        if not has_closing:
            continue
        w = compute_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=day,
        )
        candidates.append((-w, dep_id, exp.advisory_id, exp.ecosystem, exp.package, run_vk))

    if not candidates:
        return []

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))

    upgrades: list[PlannedUpgrade] = []
    dep_upgrades: dict[str, dict[PackageKey, str]] = {}
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    slots_used = 0

    def _add_upgrade(dep_id: str, eco: str, pkg: str, ver: str) -> None:
        nonlocal slots_used
        vk = resolve_vk(ctx, eco, ver)
        dep_upgrades.setdefault(dep_id, {})[(eco, pkg)] = ver
        if eco == "plain":
            slots_used += 1
        else:
            sk = (eco, pkg, vk)
            if sk not in shared_slots:
                shared_slots.add(sk)
                slots_used += 1
        upgrades.append(PlannedUpgrade(dep_id, eco, pkg, ver))

    # Group candidate exposures per (dep_id, eco, pkg) to know all open advisories on a package
    dep_pkg_advs: dict[tuple[str, str, str], list[PlanAdvisory]] = {}
    for _, dep_id, adv_id, eco, pkg, _ in candidates:
        dep_pkg_advs.setdefault((dep_id, eco, pkg), []).append(advisories[adv_id])

    while True:
        added_single = False
        for _, dep_id, adv_id, eco, pkg, run_vk in candidates:
            pk = (eco, pkg)
            cur_dep_up = dep_upgrades.get(dep_id)
            if cur_dep_up is not None and pk in cur_dep_up:
                continue
            rem = slots - slots_used
            if eco == "plain" and rem <= 0:
                continue

            dep = deployments[dep_id]
            adv = advisories[adv_id]
            avail = catalog.get_available(pk)
            existing = cur_dep_up if cur_dep_up is not None else {}

            # Try newest clean valid single upgrade first (preferring 0-cost shared slot)
            chosen_ver: Optional[str] = None
            if eco != "plain" and shared_slots:
                for ent in reversed(avail):
                    if ent.vk <= run_vk:
                        break
                    if (eco, pkg, ent.vk) not in shared_slots:
                        continue
                    if not ent.is_clean and version_in_ranges(ent.vk, adv.ranges):
                        continue
                    if is_single_upgrade_valid(ctx, dep, existing, pk, ent.vk, ent.requires):
                        chosen_ver = ent.version
                        break

            if chosen_ver is None and rem > 0:
                # Try newest clean non-yanked single upgrade, then newest closing single upgrade
                fallback_ver: Optional[str] = None
                for ent in reversed(avail):
                    if ent.vk <= run_vk:
                        break
                    if version_in_ranges(ent.vk, adv.ranges):
                        continue
                    if is_single_upgrade_valid(ctx, dep, existing, pk, ent.vk, ent.requires):
                        if ent.is_clean:
                            chosen_ver = ent.version
                            break
                        if fallback_ver is None:
                            fallback_ver = ent.version
                if chosen_ver is None:
                    chosen_ver = fallback_ver

            if chosen_ver is not None:
                _add_upgrade(dep_id, eco, pkg, chosen_ver)
                added_single = True

        if added_single:
            continue

        # Exact Rule-3/Rule-4 bundle search (also checks 0-cost shared-slot bundles when rem == 0!)
        added_bundle = False
        rem = slots - slots_used
        seen_dep_pkg: set[tuple[str, str, str]] = set()
        for _, dep_id, adv_id, eco, pkg, _ in candidates:
            triple = (dep_id, eco, pkg)
            if triple in seen_dep_pkg:
                continue
            seen_dep_pkg.add(triple)
            pk = (eco, pkg)
            cur_dep_up = dep_upgrades.get(dep_id)
            if cur_dep_up is not None and pk in cur_dep_up:
                continue
            if eco == "plain" and rem < 2:
                continue
            dep = deployments[dep_id]
            bundle = find_exact_closing_bundle(
                ctx=ctx,
                catalog=catalog,
                dep=dep,
                existing_dep_upgrades=cur_dep_up if cur_dep_up is not None else {},
                target_pkg=pk,
                closing_advisories=dep_pkg_advs[triple],
                shared_slots=shared_slots,
                rem_slots=rem,
                require_close_all=False,
                minimize_slots=True,
                prefer_clean_newest=True,
            )
            if bundle is not None:
                for b_eco, b_pkg in sorted(bundle):
                    _add_upgrade(dep_id, b_eco, b_pkg, bundle[(b_eco, b_pkg)])
                added_bundle = True
                break

        if not added_bundle:
            break

    upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
    return upgrades
