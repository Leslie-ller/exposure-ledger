"""Typed Stage-3 interface contract between state.py and the patch planning engine."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Optional

from app.models import (
    PackageKey,
    RequirementSpec,
    VersionKey,
    VersionRange,
    broken_deployment_requirement,
    compute_slot_cost,
    compute_weight,
    is_in_window,
    parse_version,
    version_in_range,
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
    via: tuple[str, ...] = ()  # sorted top-level package names reaching this package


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
    release_requires: dict[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]]


@dataclass(frozen=True, slots=True)
class PlannedUpgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: str  # exact released version string from ctx.releases[(ecosystem, package)]


def plan_slot_cost(
    upgrades: Sequence[PlannedUpgrade],
    version_keys: Mapping[tuple[str, str], VersionKey],
) -> int:
    """Compute Stage-2/Stage-3 slot cost for a sequence of PlannedUpgrade objects."""
    return compute_slot_cost(upgrades, version_keys)


def _vk(
    ctx: PlanningContext,
    eco: str,
    ver: str,
) -> VersionKey:
    vk = ctx.version_keys.get((eco, ver))
    if vk is None:
        return parse_version(eco, ver)
    return vk


def _upgrade_slot_delta(
    eco: str,
    pkg: str,
    vk: VersionKey,
    shared_slots: set[tuple[str, str, VersionKey]],
) -> int:
    if eco != "plain" and (eco, pkg, vk) in shared_slots:
        return 0
    return 1


def _find_min_bundle_for_exposure(
    ctx: PlanningContext,
    dep: PlanDeployment,
    existing_dep_upgrades: dict[PackageKey, str],
    target_pkg: PackageKey,
    adv: PlanAdvisory,
    shared_slots: set[tuple[str, str, VersionKey]],
    rem_slots: int,
) -> Optional[dict[PackageKey, str]]:
    """Find a Rule-3-valid upgrade bundle on `dep` closing `adv` on `target_pkg` with fewest upgrades.

    Returns a mapping `{pkg_key: target_version}` disjoint from `existing_dep_upgrades`,
    or `None` if no valid bundle fits within `rem_slots`.
    """
    eco = target_pkg[0]
    if target_pkg in existing_dep_upgrades:
        return None

    # Only packages in the same ecosystem on `dep` can interact via requirements.
    eco_pkgs: dict[PackageKey, str] = {
        pk: ver for pk, ver in dep.packages.items() if pk[0] == eco
    }
    if target_pkg not in eco_pkgs:
        return None

    # Base versions after applying already-planned upgrades on `dep`.
    base_after: dict[PackageKey, str] = dict(eco_pkgs)
    existing_eco_moved: set[PackageKey] = set()
    for pk, ver in existing_dep_upgrades.items():
        if pk[0] == eco:
            base_after[pk] = ver
            existing_eco_moved.add(pk)

    base_vks: dict[PackageKey, VersionKey] = {
        pk: _vk(ctx, eco, ver) for pk, ver in base_after.items()
    }

    # Precompute candidate newer non-yanked releases for each unmoved package in `eco`.
    # Also collect all VersionRanges that can ever target each package to deduplicate
    # equivalent candidate versions without losing exactness.
    raw_candidates: dict[PackageKey, list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]]] = {}
    incoming_ranges_by_pkg: dict[PackageKey, set[VersionRange]] = {pk: set() for pk in eco_pkgs}

    for pk, ver in base_after.items():
        reqs = ctx.release_requires.get((eco, pk[1], base_vks[pk]), ())
        for req in reqs:
            dst = (eco, req.package)
            if dst in incoming_ranges_by_pkg:
                incoming_ranges_by_pkg[dst].add(req.range)

    for pk in eco_pkgs:
        if pk in existing_eco_moved:
            continue
        running_vk = base_vks[pk]
        rels = ctx.releases.get(pk, ())
        yanked = ctx.yanked_releases.get(pk)
        cands: list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]] = []
        is_target = pk == target_pkg
        for rel_ver in rels:
            if yanked is not None and rel_ver in yanked:
                continue
            rel_vk = _vk(ctx, eco, rel_ver)
            if rel_vk <= running_vk:
                continue
            if is_target and version_in_ranges(rel_vk, adv.ranges):
                continue
            reqs = ctx.release_requires.get((eco, pk[1], rel_vk), ())
            # A version requiring a package not installed on `dep` can NEVER satisfy Rule 3.
            missing_dep = False
            for req in reqs:
                if (eco, req.package) not in eco_pkgs:
                    missing_dep = True
                    break
            if missing_dep:
                continue
            cost = _upgrade_slot_delta(eco, pk[1], rel_vk, shared_slots)
            cands.append((rel_ver, rel_vk, cost, reqs))
            for req in reqs:
                dst = (eco, req.package)
                if dst in incoming_ranges_by_pkg:
                    incoming_ranges_by_pkg[dst].add(req.range)
        raw_candidates[pk] = cands

    if not raw_candidates.get(target_pkg):
        return None

    # Deduplicate candidate versions with identical (slot_cost, outgoing_reqs, incoming_range_mask),
    # keeping the oldest version for determinism.
    candidates: dict[PackageKey, list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]]] = {}
    for pk, cands in raw_candidates.items():
        if len(cands) <= 1:
            candidates[pk] = cands
            continue
        inc_ranges = tuple(incoming_ranges_by_pkg[pk])
        seen_sigs: set[tuple[Any, ...]] = set()
        deduped: list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]] = []
        for entry in cands:
            _, rel_vk, cost, reqs = entry
            mask = tuple(version_in_range(rel_vk, rng) for rng in inc_ranges)
            sig = (cost, reqs, mask)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                deduped.append(entry)
        candidates[pk] = deduped

    # Precompute base outgoing requirements for unmoved packages (used when an unmoved package
    # has a requirement on a moved package).
    base_reqs: dict[PackageKey, tuple[RequirementSpec, ...]] = {
        pk: ctx.release_requires.get((eco, pk[1], base_vks[pk]), ())
        for pk in eco_pkgs
    }
    # Reverse map: dst -> list of (src, req_range) from base_reqs
    base_incoming: dict[PackageKey, list[tuple[PackageKey, VersionRange]]] = {
        pk: [] for pk in eco_pkgs
    }
    for src, reqs in base_reqs.items():
        for req in reqs:
            dst = (eco, req.package)
            if dst in base_incoming:
                base_incoming[dst].append((src, req.range))

    # Max feasible bundle size bounded by unmoved packages and slot budget + free shared packages.
    unmoved_count = len(eco_pkgs) - len(existing_eco_moved)
    free_pkgs = sum(
        1
        for pk, cands in candidates.items()
        if any(c[2] == 0 for c in cands)
    )
    max_possible = min(unmoved_count, rem_slots + free_pkgs)
    if max_possible < 1:
        return None

    def _compat_with_moved(
        pk: PackageKey,
        cand_vk: VersionKey,
        cand_reqs: tuple[RequirementSpec, ...],
        cur_vks: dict[PackageKey, VersionKey],
        cur_reqs: dict[PackageKey, tuple[RequirementSpec, ...]],
        moved: set[PackageKey],
    ) -> bool:
        # 1. Every outgoing requirement of `cand` targeting an already-moved pkg must hold.
        for req in cand_reqs:
            dst = (eco, req.package)
            if dst in moved and not version_in_range(cur_vks[dst], req.range):
                return False
        # 2. Every already-moved pkg's requirement targeting `pk` must hold for `cand_vk`.
        for m in moved:
            for req in cur_reqs[m]:
                if (eco, req.package) == pk:
                    if not version_in_range(cand_vk, req.range):
                        return False
        return True

    def _collect_broken_unmoved(
        cur_vks: dict[PackageKey, VersionKey],
        cur_reqs: dict[PackageKey, tuple[RequirementSpec, ...]],
        moved: set[PackageKey],
    ) -> Optional[set[PackageKey]]:
        """Return set of unmoved packages that MUST be upgraded to fix broken requirements,
        or None if a broken requirement exists between two already-moved packages (dead branch).
        """
        needed: set[PackageKey] = set()
        for m in moved:
            # Outgoing requirements of moved package `m`
            for req in cur_reqs[m]:
                dst = (eco, req.package)
                if not version_in_range(cur_vks[dst], req.range):
                    if dst in moved:
                        return None
                    needed.add(dst)
            # Incoming requirements on moved package `m` from UNMOVED packages
            m_vk = cur_vks[m]
            for src, rng in base_incoming[m]:
                if src in moved:
                    continue
                if not version_in_range(m_vk, rng):
                    needed.add(src)
        return needed

    def _search(
        assigned: dict[PackageKey, str],
        cur_vks: dict[PackageKey, VersionKey],
        cur_reqs: dict[PackageKey, tuple[RequirementSpec, ...]],
        moved: set[PackageKey],
        slots_left: int,
        size_left: int,
    ) -> Optional[dict[PackageKey, str]]:
        needed = _collect_broken_unmoved(cur_vks, cur_reqs, moved)
        if needed is None:
            return None
        if not needed:
            return dict(assigned)
        if len(needed) > size_left:
            return None

        # MRV: filter valid candidates for every needed unmoved package; fail fast if any has 0.
        best_pkg: Optional[PackageKey] = None
        best_cands: Optional[list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]]] = None
        min_extra_slots = 0

        for u in sorted(needed):
            valid_u: list[tuple[str, VersionKey, int, tuple[RequirementSpec, ...]]] = []
            has_free = False
            for entry in candidates.get(u, ()):
                rel_ver, rel_vk, cost, reqs = entry
                if cost > slots_left:
                    continue
                if not _compat_with_moved(u, rel_vk, reqs, cur_vks, cur_reqs, moved):
                    continue
                valid_u.append(entry)
                if cost == 0:
                    has_free = True
            if not valid_u:
                return None
            if not has_free:
                min_extra_slots += 1
            if best_cands is None or len(valid_u) < len(best_cands):
                best_pkg = u
                best_cands = valid_u

        if min_extra_slots > slots_left:
            return None

        assert best_pkg is not None and best_cands is not None
        old_vk = cur_vks[best_pkg]
        old_reqs = cur_reqs[best_pkg]
        moved.add(best_pkg)
        try:
            for rel_ver, rel_vk, cost, reqs in best_cands:
                assigned[best_pkg] = rel_ver
                cur_vks[best_pkg] = rel_vk
                cur_reqs[best_pkg] = reqs
                res = _search(
                    assigned,
                    cur_vks,
                    cur_reqs,
                    moved,
                    slots_left - cost,
                    size_left - 1,
                )
                if res is not None:
                    return res
                del assigned[best_pkg]
        finally:
            cur_vks[best_pkg] = old_vk
            cur_reqs[best_pkg] = old_reqs
            moved.remove(best_pkg)
        return None

    # Iterative deepening by bundle size guarantees the fewest upgrades.
    cur_vks = dict(base_vks)
    cur_reqs = dict(base_reqs)
    moved = set(existing_eco_moved)

    for target_size in range(1, max_possible + 1):
        moved.add(target_pkg)
        old_vk = cur_vks[target_pkg]
        old_reqs = cur_reqs[target_pkg]
        try:
            for rel_ver, rel_vk, cost, reqs in candidates[target_pkg]:
                if cost > rem_slots:
                    continue
                if not _compat_with_moved(
                    target_pkg, rel_vk, reqs, cur_vks, cur_reqs, existing_eco_moved
                ):
                    continue
                cur_vks[target_pkg] = rel_vk
                cur_reqs[target_pkg] = reqs
                res = _search(
                    {target_pkg: rel_ver},
                    cur_vks,
                    cur_reqs,
                    moved,
                    rem_slots - cost,
                    target_size - 1,
                )
                if res is not None:
                    return res
        finally:
            cur_vks[target_pkg] = old_vk
            cur_reqs[target_pkg] = old_reqs
            moved.remove(target_pkg)

    return None


def baseline_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Reference Stage-3 starting policy ('A starting policy' + §14).

    1. Ranks closable open exposures on in-window, non-frozen deployments by
       weight descending (ties by deployment_id, then advisory_id).
    2. Walks the list adding single upgrades at the oldest closing release that
       Rule 3 allows; whenever a walk adds an upgrade, walks the list again.
    3. When a walk adds nothing, takes the first remaining exposure on the list
       closable by a Rule-3-valid upgrade set on its deployment, adds such a set
       with the fewest upgrades, and walks again. Stops when none exists.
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
        running_key = _vk(ctx, exp.ecosystem, running_ver)

        releases = ctx.releases.get(pkg_key)
        if not releases:
            continue

        yanked = ctx.yanked_releases.get(pkg_key)
        adv = ctx.advisories[exp.advisory_id]
        has_closing = False
        for rel_ver in releases:
            if yanked is not None and rel_ver in yanked:
                continue
            rel_key = _vk(ctx, exp.ecosystem, rel_ver)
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
    dep_upgrades: dict[str, dict[PackageKey, str]] = {}
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    slots_used = 0

    def _add_upgrade(dep_id: str, eco: str, pkg: str, ver: str) -> None:
        nonlocal slots_used
        vk = _vk(ctx, eco, ver)
        dep_upgrades.setdefault(dep_id, {})[(eco, pkg)] = ver
        if eco == "plain":
            slots_used += 1
        else:
            slot_key = (eco, pkg, vk)
            if slot_key not in shared_slots:
                shared_slots.add(slot_key)
                slots_used += 1
        upgrades.append(
            PlannedUpgrade(
                deployment_id=dep_id,
                ecosystem=eco,
                package=pkg,
                version=ver,
            )
        )

    while True:
        added_single = False
        for _, dep_id, adv_id, eco, pkg, running_key in candidates:
            pkg_key = (eco, pkg)
            cur_dep_up = dep_upgrades.get(dep_id)
            if cur_dep_up is not None and pkg_key in cur_dep_up:
                continue
            if eco == "plain" and slots_used >= ctx.slots:
                continue

            dep = ctx.deployments[dep_id]
            releases = ctx.releases[pkg_key]
            yanked = ctx.yanked_releases.get(pkg_key)
            adv = ctx.advisories[adv_id]

            chosen_ver: Optional[str] = None
            for rel_ver in releases:
                if yanked is not None and rel_ver in yanked:
                    continue
                rel_key = _vk(ctx, eco, rel_ver)
                if rel_key <= running_key:
                    continue
                if version_in_ranges(rel_key, adv.ranges):
                    continue
                if eco == "plain":
                    if slots_used + 1 > ctx.slots:
                        continue
                else:
                    if (eco, pkg, rel_key) not in shared_slots and slots_used + 1 > ctx.slots:
                        continue
                trial = dict(cur_dep_up) if cur_dep_up is not None else {}
                trial[pkg_key] = rel_ver
                if (
                    broken_deployment_requirement(
                        dep.packages,
                        trial,
                        ctx.release_requires,
                        ctx.version_keys,
                    )
                    is None
                ):
                    chosen_ver = rel_ver
                    break

            if chosen_ver is not None:
                _add_upgrade(dep_id, eco, pkg, chosen_ver)
                added_single = True

        if added_single:
            continue

        # Single-upgrade walk added nothing: find first exposure closable by a bundle.
        added_bundle = False
        rem_slots = ctx.slots - slots_used
        for _, dep_id, adv_id, eco, pkg, _ in candidates:
            pkg_key = (eco, pkg)
            cur_dep_up = dep_upgrades.get(dep_id)
            if cur_dep_up is not None and pkg_key in cur_dep_up:
                continue
            if eco == "plain" and rem_slots < 2:
                continue
            dep = ctx.deployments[dep_id]
            adv = ctx.advisories[adv_id]
            bundle = _find_min_bundle_for_exposure(
                ctx=ctx,
                dep=dep,
                existing_dep_upgrades=cur_dep_up if cur_dep_up is not None else {},
                target_pkg=pkg_key,
                adv=adv,
                shared_slots=shared_slots,
                rem_slots=rem_slots,
            )
            if bundle is not None:
                for b_eco, b_pkg in sorted(bundle):
                    _add_upgrade(dep_id, b_eco, b_pkg, bundle[(b_eco, b_pkg)])
                added_bundle = True
                break

        if not added_bundle:
            break

    return upgrades
