"""Stage-4 optimized dependency-aware, acceptance/revision/failure-resilient patch planning engine.

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, strictly satisfying
Stage-4 Rules 3 & 4 (excluding exposures accepted on `ctx.day` from Rule 4 while preserving
accepted packages in the dependency domain and handling mixed accepted/unaccepted exposures
per package), dynamic Rule-5 `fix_by`, shared-slot accounting, yanked-release exclusion,
deployment freezes, determinism, and low single-request CPU latency.

Stage-4 Algorithmic Additions (evidence-backed against world_4.py across all 4 profiles):
1. Accepted-risk expiry-cliff valuation (`a_end`-shifted savings curves in `build_bundle_curve`,
   pricing unique-window-before-expiry risk avoidance while respecting Rule-4 exclusion).
2. Bayesian 2-state team-outage HMM (`app.planner.stage4_signals`) with deadzone against
   isolated random failures and exact Bellman Day-0 willingness-to-pay discounting
   `p_exec * (S(0) - V_alt)` on contended days plus 0-cost shared-slot recovery probing.
3. Per-(deployment, package, advisory) pending late-scan vs. failed-upgrade Bayesian
   posterior (conditioned on team outage history, scan timestamps, and amended advisory
   ranges), applied per exposure inside `build_bundle_curve` with `p_any`-weighted future
   slot costs so unrelated advisories on the same package or bundle are never discounted.
4. Exact `rem_slots=0` zero-cost CSP pruning, reusable `(dep, eco)` graph extraction, and
   hash-free `VersionRange` bitmask caching for low worst-case single-request latency.
"""

from __future__ import annotations

from typing import Any, Optional

from app.models import (
    PackageKey,
    VersionKey,
    broken_deployment_requirement,
    compute_weight,
    version_in_range,
    version_in_ranges,
)
from app.planner.bundles import (
    ReleaseCatalog,
    ReleaseEntry,
    _build_eco_graph,
    find_exact_closing_bundle,
    is_single_upgrade_valid,
    resolve_vk,
)
from app.planner.scheduler import (
    DEFAULT_HORIZON,
    DUAL_ITERS,
    FUTURE_CAP_FACTOR,
    build_bundle_curve,
    compute_advisory_weights,
    is_day_frozen,
    next_unfrozen_wait,
    solve_bundle_fl,
    solve_unified_walrasian_dual,
)
from app.planner.stage4_signals import ExecutionPriors, infer_execution_priors
from app.planner_contract import (
    PlanAdvisory,
    PlanExposure,
    PlannedUpgrade,
    PlanningContext,
)


def _piggyback_zero_cost_closures(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep_open_exps: dict[str, dict[PackageKey, list[PlanExposure]]],
    dep_upgrades: dict[str, dict[PackageKey, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    upgrades_out: list[PlannedUpgrade],
) -> None:
    """Attach zero-extra-slot Rule-3-valid exposure-closing bundles using already-paid shared slots."""
    if not shared_slots:
        return

    day = ctx.day
    dow = day % 7
    frozen_today = ctx.frozen_deployments
    deployments = ctx.deployments
    advisories = ctx.advisories

    # Group opened shared slots by ecosystem and by package for fast filtering
    shared_ecos = {sk[0] for sk in shared_slots}
    shared_by_pkg: dict[PackageKey, list[VersionKey]] = {}
    for eco, pkg, vk in shared_slots:
        shared_by_pkg.setdefault((eco, pkg), []).append(vk)

    for dep_id in sorted(dep_open_exps):
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows:
            continue
        pmap = dep_open_exps[dep_id]
        for pk in sorted(pmap):
            eco = pk[0]
            if eco == "plain" or eco not in shared_ecos:
                continue
            cur_dep_up = dep_upgrades.get(dep_id)
            if cur_dep_up is not None and pk in cur_dep_up:
                continue
            if pk not in shared_by_pkg:
                continue
            run_ver = dep.packages.get(pk)
            if run_ver is None:
                continue
            run_vk = resolve_vk(ctx, eco, run_ver)
            # Fast pre-filter: must have at least one already-opened shared slot > run_vk
            # that closes at least one open advisory on `pk`.
            exps = pmap[pk]
            advs = [advisories[e.advisory_id] for e in exps]
            avail = catalog.get_available(pk)
            if not avail:
                continue
            cand_shared_ents: list[ReleaseEntry] = []
            for ent in reversed(avail):
                if ent.vk <= run_vk:
                    break
                if (eco, pk[1], ent.vk) not in shared_slots:
                    continue
                if any(not version_in_ranges(ent.vk, adv.ranges) for adv in advs):
                    cand_shared_ents.append(ent)
            if not cand_shared_ents:
                continue

            # O(deg) single-upgrade fast path before entering CSP
            existing = cur_dep_up if cur_dep_up is not None else {}
            single_ver: Optional[str] = None
            for ent in cand_shared_ents:
                if ent.is_clean and is_single_upgrade_valid(ctx, dep, existing, pk, ent.vk, ent.requires):
                    single_ver = ent.version
                    break
            if single_ver is None:
                for ent in cand_shared_ents:
                    if not ent.is_clean and is_single_upgrade_valid(ctx, dep, existing, pk, ent.vk, ent.requires):
                        single_ver = ent.version
                        break
            if single_ver is not None:
                dep_upgrades.setdefault(dep_id, {})[pk] = single_ver
                upgrades_out.append(PlannedUpgrade(dep_id, eco, pk[1], single_ver))
                continue

            bundle = find_exact_closing_bundle(
                ctx=ctx,
                catalog=catalog,
                dep=dep,
                existing_dep_upgrades=existing,
                target_pkg=pk,
                closing_advisories=advs,
                shared_slots=shared_slots,
                rem_slots=0,
                require_close_all=False,
                minimize_slots=False,
                prefer_clean_newest=True,
            )
            if bundle is not None:
                dmap = dep_upgrades.setdefault(dep_id, {})
                for b_pk in sorted(bundle):
                    ver = bundle[b_pk]
                    dmap[b_pk] = ver
                    upgrades_out.append(PlannedUpgrade(dep_id, b_pk[0], b_pk[1], ver))


def _piggyback_proactive_clean_shared_slots(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep_upgrades: dict[str, dict[PackageKey, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str],
    upgrades_out: list[PlannedUpgrade],
) -> None:
    """Attach zero-extra-slot Rule-3-valid clean upgrades onto already-paid shared slots."""
    if not shared_slots:
        return

    day = ctx.day
    dow = day % 7
    frozen_today = ctx.frozen_deployments
    deployments = ctx.deployments

    # Only clean shared slots (no open advisories on the target version)
    clean_by_pkg: dict[PackageKey, list[tuple[VersionKey, str, tuple[Any, ...]]]] = {}
    for eco, pkg, tgt_vk in sorted(shared_slots, key=lambda x: (x[0], x[1], x[2]), reverse=True):
        pk = (eco, pkg)
        ver_str = shared_slot_ver_str[(eco, pkg, tgt_vk)]
        avail = catalog.get_available(pk)
        is_clean = False
        reqs: tuple[Any, ...] = ()
        for ent in avail:
            if ent.vk == tgt_vk:
                is_clean = ent.is_clean
                reqs = ent.requires
                break
        if not is_clean:
            continue
        clean_by_pkg.setdefault(pk, []).append((tgt_vk, ver_str, reqs))

    if not clean_by_pkg:
        return

    for dep_id in sorted(deployments):
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows:
            continue
        existing = dep_upgrades.get(dep_id)
        for pk in sorted(dep.packages):
            cands = clean_by_pkg.get(pk)
            if not cands:
                continue
            if existing is not None and pk in existing:
                continue
            run_vk = resolve_vk(ctx, pk[0], dep.packages[pk])
            for tgt_vk, ver_str, reqs in cands:
                if tgt_vk <= run_vk:
                    continue
                if is_single_upgrade_valid(
                    ctx, dep, existing if existing is not None else {}, pk, tgt_vk, reqs
                ):
                    dmap = dep_upgrades.setdefault(dep_id, {})
                    dmap[pk] = ver_str
                    existing = dmap
                    upgrades_out.append(PlannedUpgrade(dep_id, pk[0], pk[1], ver_str))
                    break


def _fill_rule3_safe_proactive_spare_slots(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    rem_slots: int,
    dep_upgrades: dict[str, dict[PackageKey, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str],
    upgrades_out: list[PlannedUpgrade],
    skip_pkgs_by_dep: Optional[dict[str, set[PackageKey]]] = None,
    priors: Optional[ExecutionPriors] = None,
) -> int:
    """Use leftover slots (after Rule 4 is 100% satisfied) for Rule-3-valid proactive hygiene."""
    if rem_slots <= 0:
        return 0

    day = ctx.day
    dow = day % 7
    deployments = ctx.deployments
    frozen_today = ctx.frozen_deployments
    freezes_map = ctx.deployment_freezes

    pkg_pop: dict[PackageKey, int] = {}
    for dep in deployments.values():
        for pk in dep.packages:
            pkg_pop[pk] = pkg_pop.get(pk, 0) + 1

    plain_cands: list[tuple[float, str, str, str, ReleaseEntry]] = []
    shared_groups: dict[tuple[str, str, VersionKey], list[Any]] = {}

    for dep_id in sorted(deployments):
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows:
            continue
        wait = next_unfrozen_wait(day, dep.windows, freezes_map.get(dep_id))
        team_mult = priors.get_team_exec(dep.team_id) if priors is not None else 1.0
        crit_w2 = float(dep.criticality * wait * wait) * team_mult
        existing = dep_upgrades.get(dep_id) or {}
        skip_pkgs = skip_pkgs_by_dep.get(dep_id) if skip_pkgs_by_dep else None

        for pk, running_ver in dep.packages.items():
            if pk in existing:
                continue
            if skip_pkgs is not None and pk in skip_pkgs:
                continue
            eco, pkg = pk
            clean_tip = catalog.get_clean_tip(pk)
            if clean_tip is None:
                continue
            run_vk = resolve_vk(ctx, eco, running_ver)
            if clean_tip.vk <= run_vk:
                continue
            # Only consider clean tip if it's a Rule-3-valid single upgrade on dep
            if not is_single_upgrade_valid(ctx, dep, existing, pk, clean_tip.vk, clean_tip.requires):
                continue
            activity = pkg_pop.get(pk, 1) + 2.0 * len(catalog.adv_by_pkg.get(pk, ()))
            score = crit_w2 * activity
            if eco == "plain":
                plain_cands.append((-score, dep_id, pkg, clean_tip.version, clean_tip))
            else:
                sk = (eco, pkg, clean_tip.vk)
                grp = shared_groups.get(sk)
                if grp is None:
                    shared_groups[sk] = [score, clean_tip, [dep_id]]
                else:
                    grp[0] += score
                    grp[2].append(dep_id)

    ranked: list[tuple[float, int, str, str, str, str, Optional[VersionKey], Optional[ReleaseEntry], Optional[list[str]]]] = []
    for neg_sc, dep_id, pkg, ver, ent in plain_cands:
        ranked.append((neg_sc, 1, "plain", pkg, dep_id, ver, None, ent, None))
    for (eco, pkg, c_vk), grp in shared_groups.items():
        sc_sum: float = grp[0]
        ent: ReleaseEntry = grp[1]
        d_ids: list[str] = grp[2]
        if (eco, pkg, c_vk) in shared_slots:
            ranked.append((-1e30, 0, eco, pkg, "", ent.version, c_vk, ent, d_ids))
        else:
            ranked.append((-sc_sum, 0, eco, pkg, "", ent.version, c_vk, ent, d_ids))

    ranked.sort(key=lambda x: (x[0], x[1], x[2], x[3], x[4]))
    used = 0
    for _, kind, eco, pkg, dep_id, ver, c_vk, ent, d_ids in ranked:
        if kind == 1:
            if used >= rem_slots:
                continue
            pk = ("plain", pkg)
            existing = dep_upgrades.get(dep_id) or {}
            if pk in existing:
                continue
            assert ent is not None
            if not is_single_upgrade_valid(ctx, deployments[dep_id], existing, pk, ent.vk, ent.requires):
                continue
            dep_upgrades.setdefault(dep_id, {})[pk] = ver
            upgrades_out.append(PlannedUpgrade(dep_id, "plain", pkg, ver))
            used += 1
        else:
            assert c_vk is not None and ent is not None and d_ids is not None
            sk = (eco, pkg, c_vk)
            is_free = sk in shared_slots
            if not is_free and used >= rem_slots:
                continue
            pk = (eco, pkg)
            added_any = False
            for did in d_ids:
                existing = dep_upgrades.get(did) or {}
                if pk in existing:
                    continue
                if not is_single_upgrade_valid(ctx, deployments[did], existing, pk, ent.vk, ent.requires):
                    continue
                dep_upgrades.setdefault(did, {})[pk] = ver
                upgrades_out.append(PlannedUpgrade(did, eco, pkg, ver))
                added_any = True
            if added_any and not is_free:
                shared_slots.add(sk)
                shared_slot_ver_str[sk] = ver
                used += 1
        if used >= rem_slots:
            break
    return used


def _enforce_rule4_exact(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep_open_exps: dict[str, dict[PackageKey, list[PlanExposure]]],
    dep_upgrades: dict[str, dict[PackageKey, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str],
    slots_used: int,
    upgrades_out: list[PlannedUpgrade],
) -> int:
    """100% exact Rule-4 completeness pass with sound infeasibility caching."""
    slots = ctx.slots
    day = ctx.day
    dow = day % 7
    frozen_today = ctx.frozen_deployments
    deployments = ctx.deployments
    advisories = ctx.advisories

    # Build weight-sorted list of eligible (dep_id, pk) pairs that still have open exposures
    pending_items: list[tuple[int, str, PackageKey, list[PlanAdvisory]]] = []
    for dep_id, pmap in dep_open_exps.items():
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows:
            continue
        for pk, exps in pmap.items():
            cur_up = dep_upgrades.get(dep_id)
            if cur_up is not None and pk in cur_up:
                continue
            total_w = 0
            advs: list[PlanAdvisory] = []
            for exp in exps:
                adv = advisories[exp.advisory_id]
                advs.append(adv)
                total_w += compute_weight(
                    criticality=dep.criticality,
                    severity=adv.severity,
                    exploited_day=adv.exploited_day,
                    fix_by=exp.fix_by,
                    day=day,
                )
            pending_items.append((-total_w, dep_id, pk, advs))

    if not pending_items:
        return slots_used

    pending_items.sort(key=lambda x: (x[0], x[1], x[2]))

    # Sound infeasibility cache:
    # (dep_id, pk) -> (rem_slots_at_failure, dep_version_epoch, shared_eco_epoch)
    dep_epoch: dict[str, int] = {}
    eco_shared_epoch: dict[str, int] = {}
    infeasible_cache: dict[tuple[str, PackageKey], tuple[int, int, int]] = {}

    while slots_used < slots:
        added_any = False
        rem = slots - slots_used
        for _, dep_id, pk, advs in pending_items:
            if slots_used >= slots:
                break
            rem = slots - slots_used
            cur_up = dep_upgrades.get(dep_id)
            if cur_up is not None and pk in cur_up:
                continue
            eco = pk[0]
            d_ep = dep_epoch.get(dep_id, 0)
            s_ep = 0 if eco == "plain" else eco_shared_epoch.get(eco, 0)
            cached = infeasible_cache.get((dep_id, pk))
            if cached is not None:
                c_rem, c_dep, c_sh = cached
                if c_dep == d_ep and c_sh == s_ep and rem <= c_rem:
                    continue

            dep = deployments[dep_id]
            bundle = find_exact_closing_bundle(
                ctx=ctx,
                catalog=catalog,
                dep=dep,
                existing_dep_upgrades=cur_up if cur_up is not None else {},
                target_pkg=pk,
                closing_advisories=advs,
                shared_slots=shared_slots,
                rem_slots=rem,
                require_close_all=False,
                minimize_slots=True,
                prefer_clean_newest=True,
            )
            if bundle is None:
                infeasible_cache[(dep_id, pk)] = (rem, d_ep, s_ep)
                continue

            dmap = dep_upgrades.setdefault(dep_id, {})
            opened_new_shared = False
            for b_pk in sorted(bundle):
                ver = bundle[b_pk]
                dmap[b_pk] = ver
                b_eco, b_pkg = b_pk
                if b_eco == "plain":
                    slots_used += 1
                else:
                    vk = resolve_vk(ctx, b_eco, ver)
                    sk = (b_eco, b_pkg, vk)
                    if sk not in shared_slots:
                        shared_slots.add(sk)
                        shared_slot_ver_str[sk] = ver
                        slots_used += 1
                        opened_new_shared = True
                upgrades_out.append(PlannedUpgrade(dep_id, b_eco, b_pkg, ver))

            dep_epoch[dep_id] = d_ep + 1
            if opened_new_shared:
                eco_shared_epoch[eco] = eco_shared_epoch.get(eco, 0) + 1
                # Immediately capture any 0-cost closures unlocked by the new shared slot(s)
                _piggyback_zero_cost_closures(
                    ctx, catalog, dep_open_exps, dep_upgrades, shared_slots, upgrades_out
                )
            added_any = True
            break

        if not added_any:
            break

    return slots_used


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build an optimized, deterministic, strictly Stage-4 Rule-3/Rule-4 compliant patch plan."""
    return _build_plan_impl(ctx)


def _build_plan_impl(
    ctx: PlanningContext,
    *,
    use_accepted_expiry: bool = True,
    use_team_hmm: bool = True,
    use_late_scan_dedup: bool = True,
) -> list[PlannedUpgrade]:
    slots = ctx.slots
    if slots <= 0:
        return []

    day = ctx.day
    dow = day % 7
    deployments = ctx.deployments
    advisories = ctx.advisories
    frozen_today = ctx.frozen_deployments
    freezes_map = ctx.deployment_freezes

    catalog = ReleaseCatalog(ctx)
    priors = infer_execution_priors(
        ctx,
        use_team_hmm=use_team_hmm,
        use_late_scan_dedup=use_late_scan_dedup,
    )
    dep_upgrades: dict[str, dict[PackageKey, str]] = {}
    shared_slots: set[tuple[str, str, VersionKey]] = set()
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str] = {}
    selected_upgrades: list[PlannedUpgrade] = []

    eff_h = DEFAULT_HORIZON if slots <= 80 else max(7, min(DEFAULT_HORIZON, 1120 // slots))

    # Freeze-aware allowed days within horizon [0, eff_h)
    win_days_cache: dict[frozenset[int], list[int]] = {}
    dep_allowed_cache: dict[str, list[int]] = {}

    def _get_allowed_days(dep_id: str) -> list[int]:
        al = dep_allowed_cache.get(dep_id)
        if al is not None:
            return al
        dep = deployments[dep_id]
        windows = dep.windows
        intervals = freezes_map.get(dep_id)
        if not intervals:
            base = win_days_cache.get(windows)
            if base is None:
                base = [t for t in range(eff_h) if ((dow + t) % 7) in windows]
                win_days_cache[windows] = base
            dep_allowed_cache[dep_id] = base
            return base
        end_day = day + eff_h - 1
        has_overlap = False
        for lo, hi in intervals:
            if lo <= end_day and hi >= day:
                has_overlap = True
                break
        if not has_overlap:
            base = win_days_cache.get(windows)
            if base is None:
                base = [t for t in range(eff_h) if ((dow + t) % 7) in windows]
                win_days_cache[windows] = base
            dep_allowed_cache[dep_id] = base
            return base
        al = [
            t
            for t in range(eff_h)
            if ((dow + t) % 7) in windows and not is_day_frozen(day + t, intervals)
        ]
        dep_allowed_cache[dep_id] = al
        return al

    # 1. Partition open exposures per-exposure (never per-package):
    # - `dep_open_exps`: strictly NON-accepted exposures on `day` (used for Rule-4 completeness!)
    # - `dep_all_exps`: ALL open exposures (for co-closure valuation when `use_accepted_expiry=True`)
    # - `dep_plan_exps`: candidate planning targets (`dep_open_exps` + urgent-expiring accepted pkgs)
    dep_open_exps: dict[str, dict[PackageKey, list[PlanExposure]]] = {}
    dep_all_exps: dict[str, dict[PackageKey, list[PlanExposure]]] = {}
    accepted_only_exps: dict[str, dict[PackageKey, list[PlanExposure]]] = {}
    accepted_pkgs_by_dep: dict[str, set[PackageKey]] = {}

    for exp in ctx.open_exposures:
        pk = (exp.ecosystem, exp.package)
        dep_all_exps.setdefault(exp.deployment_id, {}).setdefault(pk, []).append(exp)
        if exp.accepted_until is not None and exp.accepted_until >= day:
            accepted_pkgs_by_dep.setdefault(exp.deployment_id, set()).add(pk)
            accepted_only_exps.setdefault(exp.deployment_id, {}).setdefault(pk, []).append(exp)
        else:
            dep_open_exps.setdefault(exp.deployment_id, {}).setdefault(pk, []).append(exp)

    dep_plan_exps: dict[str, dict[PackageKey, list[PlanExposure]]] = {
        did: {pk: list(el) for pk, el in pmap.items()}
        for did, pmap in dep_open_exps.items()
    }

    # Challenger Point 4: price Day-0 unique-window-before-expiry accepted exposures!
    if use_accepted_expiry and accepted_only_exps:
        for dep_id, acc_pmap in accepted_only_exps.items():
            unacc_pmap = dep_open_exps.get(dep_id)
            allowed = _get_allowed_days(dep_id)
            if not allowed or allowed[0] != 0:
                continue
            next_t = allowed[1] if len(allowed) >= 2 else next_unfrozen_wait(
                day, deployments[dep_id].windows, freezes_map.get(dep_id)
            )
            for pk, acc_list in acc_pmap.items():
                if unacc_pmap is not None and pk in unacc_pmap:
                    # Already targeted for unaccepted exposure(s); co-closure valued via dep_all_exps
                    continue
                min_a_end = min((e.accepted_until - day + 1) for e in acc_list if e.accepted_until is not None)
                if min_a_end < next_t:
                    # Today is the unique window before acceptance expires!
                    dep_plan_exps.setdefault(dep_id, {})[pk] = list(acc_list)

    if not dep_plan_exps:
        _fill_rule3_safe_proactive_spare_slots(
            ctx,
            catalog,
            slots,
            dep_upgrades,
            shared_slots,
            shared_slot_ver_str,
            selected_upgrades,
            skip_pkgs_by_dep=accepted_pkgs_by_dep,
            priors=priors,
        )
        selected_upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
        return selected_upgrades

    adv_w = compute_advisory_weights(day, advisories, eff_h)
    dep_curve_exps = dep_all_exps if use_accepted_expiry else dep_open_exps

    # 2. Candidate Action Extraction across all horizon-eligible deployments
    # Build per-(dep_id, eco) fast incoming-requirement index ONLY for ecosystems with open exposures.
    empty_dict: dict[PackageKey, str] = {}
    component_cache: dict[Any, Optional[dict[PackageKey, str]]] = {}

    # Action record: (dep_id, bundle_dict, cost, ub, al_sv, is_day0, p_any)
    plain_actions: list[tuple[str, dict[PackageKey, str], int, float, list[tuple[int, float]], bool, float]] = []
    # Shared actions: (dep_id, eco, bundle_dict, cost, ub, al_sv, is_day0, p_any)
    shared_actions: list[tuple[str, str, dict[PackageKey, str], int, float, list[tuple[int, float]], bool, float]] = []
    # For non-plain single clean upgrades, track all Rule-3-valid clean versions so compatible
    # deployments can converge onto a consensus shared-slot version instead of fragmenting.
    # pk -> list of (shared_action_idx, valid_clean_versions_tuple, ub)
    shared_single_clean_choices: dict[PackageKey, list[tuple[int, tuple[str, ...], float]]] = {}
    # Also track versions already required by multi-package non-plain bundles (bonus for alignment)
    bundle_used_vers: dict[PackageKey, dict[str, float]] = {}

    req_map = ctx.release_requires

    # Process Day-0 deployments FIRST to warm component_cache before future-horizon deployments
    ordered_dep_ids = sorted(
        dep_plan_exps,
        key=lambda did: (0 if (did not in frozen_today and dow in deployments[did].windows) else 1, did),
    )

    vk_map = ctx.version_keys

    for dep_id in ordered_dep_ids:
        allowed = _get_allowed_days(dep_id)
        if not allowed:
            continue
        is_day0 = allowed[0] == 0
        dep = deployments[dep_id]
        pmap = dep_plan_exps[dep_id]
        pmap_curve = dep_curve_exps[dep_id]

        # Precompute per-eco base_vks & incoming reqs for ecosystems present in pmap
        ecos_needed = {pk[0] for pk in pmap}
        eco_base_vks: dict[str, dict[str, VersionKey]] = {}
        eco_base_in: dict[str, dict[str, list[Any]]] = {}
        eco_graphs: dict[str, Any] = {}
        for eco in ecos_needed:
            bv: dict[str, VersionKey] = {}
            bin_map: dict[str, list[Any]] = {}
            for dpk, ver in dep.packages.items():
                if dpk[0] == eco:
                    vk = vk_map.get((eco, ver))
                    bv[dpk[1]] = vk if vk is not None else resolve_vk(ctx, eco, ver)
            for pname, pvk in bv.items():
                reqs = req_map.get((eco, pname, pvk))
                if reqs:
                    for req in reqs:
                        if req.package in bv:
                            bin_map.setdefault(req.package, []).append(req.range)
            eco_base_vks[eco] = bv
            eco_base_in[eco] = bin_map

        seen_dep_bundles: set[frozenset[tuple[PackageKey, str]]] = set()

        for pk in sorted(pmap):
            eco, pkg = pk
            bv = eco_base_vks[eco]
            run_vk = bv.get(pkg)
            if run_vk is None:
                continue
            avail = catalog.get_available(pk)
            if not avail or avail[-1].vk <= run_vk:
                continue

            exps = pmap[pk]
            advs = [advisories[e.advisory_id] for e in exps]
            inc_rngs = eco_base_in[eco].get(pkg)

            def _single_ok(ent: ReleaseEntry) -> bool:
                if inc_rngs:
                    for rng in inc_rngs:
                        if not version_in_range(ent.vk, rng):
                            return False
                if ent.requires:
                    for req in ent.requires:
                        dst_vk = bv.get(req.package)
                        if dst_vk is None or not version_in_range(dst_vk, req.range):
                            return False
                return True

            # Step 2a: Check Rule-3-valid clean single upgrades (O(deg)!)
            best_bundle: Optional[dict[PackageKey, str]] = None
            partial_single_ver: Optional[str] = None
            valid_clean_vers: list[str] = []

            if eco != "plain":
                # Collect all valid clean single versions (newest first) for shared-slot consensus
                for ent in reversed(avail):
                    if ent.vk <= run_vk:
                        break
                    if ent.is_clean:
                        if _single_ok(ent):
                            valid_clean_vers.append(ent.version)
                            if best_bundle is None:
                                best_bundle = {pk: ent.version}
                    elif best_bundle is None and partial_single_ver is None:
                        for adv in advs:
                            if not version_in_ranges(ent.vk, adv.ranges):
                                if _single_ok(ent):
                                    partial_single_ver = ent.version
                                break
            else:
                for ent in reversed(avail):
                    if ent.vk <= run_vk:
                        break
                    if ent.is_clean:
                        if _single_ok(ent):
                            best_bundle = {pk: ent.version}
                            break
                    elif partial_single_ver is None:
                        for adv in advs:
                            if not version_in_ranges(ent.vk, adv.ranges):
                                if _single_ok(ent):
                                    partial_single_ver = ent.version
                                break

            # Step 2b: If no clean single upgrade works, run component-cached exact CSP bundle search!
            # Always run for Day-0 deployments (exact Rule 3/4) and non-plain horizon deployments
            # (for multi-day staggered shared-bundle facility location); skip uncached plain future CSP.
            if best_bundle is None and (is_day0 or eco != "plain"):
                eco_g = eco_graphs.get(eco)
                if eco_g is None:
                    eco_g = _build_eco_graph(ctx, catalog, dep, eco, empty_dict)
                    eco_graphs[eco] = eco_g
                if len(advs) > 1:
                    best_bundle = find_exact_closing_bundle(
                        ctx=ctx,
                        catalog=catalog,
                        dep=dep,
                        existing_dep_upgrades=empty_dict,
                        target_pkg=pk,
                        closing_advisories=advs,
                        shared_slots=set(),
                        rem_slots=slots,
                        require_close_all=True,
                        minimize_slots=True,
                        prefer_clean_newest=True,
                        component_cache=component_cache,
                        precomputed_graph=eco_g,
                    )
                if best_bundle is None:
                    best_bundle = find_exact_closing_bundle(
                        ctx=ctx,
                        catalog=catalog,
                        dep=dep,
                        existing_dep_upgrades=empty_dict,
                        target_pkg=pk,
                        closing_advisories=advs,
                        shared_slots=set(),
                        rem_slots=slots,
                        require_close_all=False,
                        minimize_slots=True,
                        prefer_clean_newest=True,
                        component_cache=component_cache,
                        precomputed_graph=eco_g,
                    )
                if partial_single_ver is not None and best_bundle is not None and len(best_bundle) > 1:
                    _, al_s, _ = build_bundle_curve(
                        ctx=ctx, catalog=catalog, dep=dep, bundle={pk: partial_single_ver},
                        dep_exps_by_pkg=pmap_curve, allowed=[allowed[0]], eff_h=eff_h, adv_w=adv_w,
                        priors=priors,
                    )
                    _, al_b, _ = build_bundle_curve(
                        ctx=ctx, catalog=catalog, dep=dep, bundle=best_bundle,
                        dep_exps_by_pkg=pmap_curve, allowed=[allowed[0]], eff_h=eff_h, adv_w=adv_w,
                        priors=priors,
                    )
                    val_s = al_s[0][1]
                    val_b = al_b[0][1]
                    if val_s > 0.0 and (val_b <= 0.0 or (eco == "plain" and val_s > val_b / len(best_bundle))):
                        best_bundle = {pk: partial_single_ver}
                elif best_bundle is None and partial_single_ver is not None:
                    best_bundle = {pk: partial_single_ver}
            elif best_bundle is None and partial_single_ver is not None:
                best_bundle = {pk: partial_single_ver}

            if best_bundle is None:
                continue

            bsig = frozenset(best_bundle.items())
            if bsig in seen_dep_bundles:
                continue
            seen_dep_bundles.add(bsig)

            ub, al_sv, p_any = build_bundle_curve(
                ctx=ctx,
                catalog=catalog,
                dep=dep,
                bundle=best_bundle,
                dep_exps_by_pkg=pmap_curve,
                allowed=allowed,
                eff_h=eff_h,
                adv_w=adv_w,
                priors=priors,
            )
            act_val = ub if is_day0 else al_sv[0][1]
            if act_val <= 0.0:
                continue

            cost = len(best_bundle)
            if eco == "plain":
                plain_actions.append((dep_id, best_bundle, cost, act_val, al_sv, is_day0, p_any))
            else:
                sa_idx = len(shared_actions)
                shared_actions.append((dep_id, eco, best_bundle, cost, act_val, al_sv, is_day0, p_any))
                if cost == 1 and valid_clean_vers:
                    shared_single_clean_choices.setdefault(pk, []).append(
                        (sa_idx, tuple(valid_clean_vers), act_val)
                    )
                elif cost >= 2:
                    for b_pk, b_ver in best_bundle.items():
                        vmap = bundle_used_vers.setdefault(b_pk, {})
                        vmap[b_ver] = vmap.get(b_ver, 0.0) + act_val

    # 2c. Shared-Slot Consensus Version Alignment for non-plain single clean upgrades:
    # Unify deployments that have overlapping valid clean versions onto the highest-value
    # shared version (breaking ties toward newer versions) to avoid fragmenting shared slots.
    for pk, entries in shared_single_clean_choices.items():
        if len(entries) < 2 and pk not in bundle_used_vers:
            continue
        # Check if all entries already chose the exact same version and no bundle prefers another
        first_v = entries[0][1][0]
        if pk not in bundle_used_vers and all(e[1][0] == first_v for e in entries):
            continue
        eco = pk[0]
        remaining = list(entries)
        b_bonus = bundle_used_vers.get(pk)
        while remaining:
            ver_score: dict[str, float] = {}
            for _sa_idx, cvers, ub in remaining:
                for v in cvers:
                    ver_score[v] = ver_score.get(v, 0.0) + ub
            if b_bonus:
                for v in list(ver_score):
                    if v in b_bonus:
                        ver_score[v] += b_bonus[v]
            # Pick version maximizing (total covered value, VersionKey)
            best_v = max(ver_score, key=lambda v: (ver_score[v], resolve_vk(ctx, eco, v)))
            next_remaining = []
            for sa_idx, cvers, ub in remaining:
                if best_v in cvers:
                    dep_id, e_eco, _bdict, cost, a_ub, al_sv, is_d0, p_any = shared_actions[sa_idx]
                    shared_actions[sa_idx] = (dep_id, e_eco, {pk: best_v}, cost, a_ub, al_sv, is_d0, p_any)
                else:
                    next_remaining.append((sa_idx, cvers, ub))
            if len(next_remaining) == len(remaining):
                break
            remaining = next_remaining

    # 3. Fast Uncontended Day-0 Short-Circuit
    day0_plain = [a for a in plain_actions if a[5]]
    day0_shared = [a for a in shared_actions if a[6]]
    day0_plain_slots = sum(a[2] for a in day0_plain)
    day0_shared_slot_set: set[tuple[str, str, VersionKey]] = set()
    for _, _, bdict, _, _, _, _, _ in day0_shared:
        for (b_eco, b_pkg), b_ver in bdict.items():
            day0_shared_slot_set.add((b_eco, b_pkg, resolve_vk(ctx, b_eco, b_ver)))

    slots_used = 0
    if day0_plain_slots + len(day0_shared_slot_set) <= slots:
        # Take all Day-0 actions cleanly (highest value first in case two actions on the same dep interact!)
        all_d0: list[tuple[float, str, dict[PackageKey, str]]] = []
        for dep_id, bdict, _, ub, _, _, _ in day0_plain:
            all_d0.append((-ub, dep_id, bdict))
        for dep_id, _, bdict, _, ub, _, _, _ in day0_shared:
            all_d0.append((-ub, dep_id, bdict))
        all_d0.sort(key=lambda x: (x[0], x[1]))

        for _, dep_id, bdict in all_d0:
            existing = dep_upgrades.get(dep_id) or {}
            if any(pk in existing for pk in bdict):
                continue
            trial = dict(existing)
            trial.update(bdict)
            if (
                broken_deployment_requirement(
                    deployments[dep_id].packages, trial, ctx.release_requires, ctx.version_keys
                )
                is not None
            ):
                continue
            dmap = dep_upgrades.setdefault(dep_id, {})
            for pk in sorted(bdict):
                ver = bdict[pk]
                dmap[pk] = ver
                b_eco, b_pkg = pk
                if b_eco == "plain":
                    slots_used += 1
                else:
                    vk = resolve_vk(ctx, b_eco, ver)
                    sk = (b_eco, b_pkg, vk)
                    if sk not in shared_slots:
                        shared_slots.add(sk)
                        shared_slot_ver_str[sk] = ver
                        slots_used += 1
                selected_upgrades.append(PlannedUpgrade(dep_id, b_eco, b_pkg, ver))

        _piggyback_zero_cost_closures(
            ctx, catalog, dep_open_exps, dep_upgrades, shared_slots, selected_upgrades
        )
        slots_used = _enforce_rule4_exact(
            ctx, catalog, dep_open_exps, dep_upgrades, shared_slots, shared_slot_ver_str,
            slots_used, selected_upgrades,
        )
        _piggyback_proactive_clean_shared_slots(
            ctx, catalog, dep_upgrades, shared_slots, shared_slot_ver_str, selected_upgrades
        )
        if slots_used < slots:
            _fill_rule3_safe_proactive_spare_slots(
                ctx,
                catalog,
                slots - slots_used,
                dep_upgrades,
                shared_slots,
                shared_slot_ver_str,
                selected_upgrades,
                skip_pkgs_by_dep=accepted_pkgs_by_dep,
                priors=priors,
            )
        selected_upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
        return selected_upgrades

    # 4. Contended Day: Multi-Slot Unified Walrasian Dual
    fut_cap = max(1, int(round(slots * FUTURE_CAP_FACTOR)))
    cap = [slots] + [fut_cap] * (eff_h - 1)

    # Cap extreme plain backlogs deterministically while retaining all high-value + Day-0 items
    max_keep_plain = min(max(sum(cap) + 4 * slots, 500), 900)
    if len(plain_actions) > max_keep_plain:
        plain_actions.sort(key=lambda a: (-(a[3] / a[2]), a[0]))
        kept = plain_actions[:max_keep_plain]
        d0_in = sum(1 for a in kept if a[5])
        if d0_in < slots:
            need = slots - d0_in
            for a in plain_actions[max_keep_plain:]:
                if a[5]:
                    kept.append(a)
                    need -= 1
                    if need == 0:
                        break
        plain_actions = kept

    # Group non-plain actions by exact canonical slot-key frozenset `bkey`.
    # 1-member shared bundles are mathematically identical to individual actions inside the
    # Walrasian dual (no multi-deployment facility sharing), so route them through `plain_al_sv`
    # for O(1) top-2 dual updates while preserving their `bkey` in `d0_shared_pool`!
    grouped_shared: dict[
        frozenset[tuple[str, str, VersionKey]],
        list[tuple[str, dict[PackageKey, str], list[tuple[int, float]], bool, float]],
    ] = {}
    for dep_id, _eco, bdict, _cost, _ub, al_sv, is_d0, p_any in shared_actions:
        bkey = frozenset((pk[0], pk[1], resolve_vk(ctx, pk[0], ver)) for pk, ver in bdict.items())
        grouped_shared.setdefault(bkey, []).append((dep_id, bdict, al_sv, is_d0, p_any))

    # Cap combined individual-action backlog (plain + 1-member shared) while keeping ALL Day-0 items
    indiv_raw: list[tuple[float, bool, str, dict[PackageKey, str], int, list[tuple[int, float]], Optional[frozenset[tuple[str, str, VersionKey]]], float]] = []
    for dep_id, bdict, cost, ub, al_sv, is_d0, p_any in plain_actions:
        indiv_raw.append((-(ub / cost), is_d0, dep_id, bdict, cost, al_sv, None, p_any))

    bundle_keys: list[frozenset[tuple[str, str, VersionKey]]] = []
    bundle_costs: list[int] = []
    bundle_p_any: list[float] = []
    bundle_day0_members: list[list[tuple[str, dict[PackageKey, str]]]] = []
    bundle_day0_probs: list[dict[int, float]] = []
    bundles_data: list[tuple[list[list[tuple[int, float]]], dict[int, list[tuple[int, float]]]]] = []

    for bkey, members in grouped_shared.items():
        if len(members) == 1:
            dep_id, bdict, al_sv, is_d0, p_any = members[0]
            k_b = len(bkey)
            ub_val = al_sv[0][1] if al_sv else 0.0
            indiv_raw.append((-(ub_val / k_b), is_d0, dep_id, bdict, k_b, al_sv, bkey, p_any))
            continue

        bi = len(bundle_keys)
        bundle_keys.append(bkey)
        bundle_costs.append(len(bkey))
        d0_mems: list[tuple[str, dict[PackageKey, str]]] = []
        d0_probs: dict[int, float] = {}
        m_curves: list[list[tuple[int, float]]] = []
        d_mems: dict[int, list[tuple[int, float]]] = {}
        b_p_any = 0.0
        for mi, (dep_id, bdict, al_sv, is_d0, p_any) in enumerate(members):
            m_curves.append(al_sv)
            if p_any > b_p_any:
                b_p_any = p_any
            if is_d0:
                d0_mems.append((dep_id, bdict))
                # Per-advisory `p_still_open` is already baked into `al_sv`; apply Day-0 team HMM here.
                eff_p = priors.get_team_exec(deployments[dep_id].team_id)
                if eff_p < 0.9999:
                    d0_probs[mi] = eff_p
            for t, sv in al_sv:
                dm = d_mems.get(t)
                if dm is None:
                    d_mems[t] = [(mi, sv)]
                else:
                    dm.append((mi, sv))
        bundle_p_any.append(b_p_any if b_p_any > 0.0 else 1.0)
        bundle_day0_members.append(d0_mems)
        bundle_day0_probs.append(d0_probs)
        bundles_data.append((m_curves, d_mems))

    max_keep_indiv = min(max(sum(cap) + 3 * slots, 400), 650)
    if len(indiv_raw) > max_keep_indiv:
        indiv_raw.sort(key=lambda x: (0 if x[1] else 1, x[0], x[2]))
        d0_items = [x for x in indiv_raw if x[1]]
        fut_items = [x for x in indiv_raw if not x[1]]
        rem_keep = max(0, max_keep_indiv - len(d0_items))
        indiv_raw = d0_items + fut_items[:rem_keep]

    plain_meta: list[tuple[str, dict[PackageKey, str], int, Optional[frozenset[tuple[str, str, VersionKey]]], float]] = []
    plain_al_sv: list[list[tuple[int, float]]] = []
    plain_costs: list[int] = []
    plain_on_day: list[list[tuple[int, float]]] = [[] for _ in range(eff_h)]

    for _, _, dep_id, bdict, cost, al_sv, sh_bkey, p_any in indiv_raw:
        p_idx = len(plain_meta)
        plain_meta.append((dep_id, bdict, cost, sh_bkey, p_any))
        plain_al_sv.append(al_sv)
        plain_costs.append(cost)
        for t, sv in al_sv:
            plain_on_day[t].append((p_idx, sv))

    bundles_on_day: list[list[int]] = [[] for _ in range(eff_h)]
    for bi, (_, d_mems) in enumerate(bundles_data):
        for t in d_mems:
            bundles_on_day[t].append(bi)

    dual_iters = 6 if len(plain_meta) > 350 else DUAL_ITERS
    pi = solve_unified_walrasian_dual(
        plain_al_sv=plain_al_sv,
        plain_on_day=plain_on_day,
        plain_costs=plain_costs,
        bundles=bundles_data,
        bundles_on_day=bundles_on_day,
        bundle_costs=bundle_costs,
        cap=cap,
        iters=dual_iters,
    )

    # 5. Compute Exact Day-0 Surplus for every Day-0 Plain Action and Shared Bundle
    # Plain pool entries: [surplus, cost, dep_id, bdict, active_flag]
    d0_plain_pool: list[list[Any]] = []
    # Shared pool entries: [surplus, bkey, members_list, active_flag, tie_key]
    d0_shared_pool: list[list[Any]] = []

    for p_idx, s_0 in plain_on_day[0]:
        dep_id, bdict, cost, sh_bkey, p_any = plain_meta[p_idx]
        eff_fut_cost = p_any * cost
        best_alt = 0.0
        for s, sv_k in plain_al_sv[p_idx]:
            if s != 0:
                v = sv_k - eff_fut_cost * pi[s]
                if v > best_alt:
                    best_alt = v
        raw_surplus = s_0 - best_alt
        if raw_surplus > 0.0:
            # Per-advisory `p_still_open` is already baked into `s_0`/`sv_k` and `eff_fut_cost`;
            # apply Day-0 team execution reliability via exact Bellman scaling.
            eff_p = priors.get_team_exec(deployments[dep_id].team_id)
            surplus = eff_p * raw_surplus
        else:
            surplus = raw_surplus
        if sh_bkey is None:
            d0_plain_pool.append([surplus, cost, dep_id, bdict, True])
        else:
            tie_key = tuple(sorted((sk[0], sk[1]) for sk in sh_bkey))
            d0_shared_pool.append([surplus, sh_bkey, [(dep_id, bdict)], True, tie_key])

    for bi in bundles_on_day[0]:
        m_curves, d_mems = bundles_data[bi]
        fut_slot_cost = bundle_p_any[bi] * bundle_costs[bi]
        v_without, open_without = solve_bundle_fl(
            m_curves, d_mems, pi, slot_cost=fut_slot_cost, forced_out=0, do_drop=True
        )
        d0_probs = bundle_day0_probs[bi]
        if d0_probs:
            open_wo_set = set(open_without)
            adj_d0: list[tuple[int, float]] = []
            for mi, sv_0 in d_mems[0]:
                eff_p = d0_probs.get(mi)
                if eff_p is None:
                    adj_d0.append((mi, sv_0))
                else:
                    alt_mi = 0.0
                    for t, sv_t in m_curves[mi]:
                        if t in open_wo_set and sv_t > alt_mi:
                            alt_mi = sv_t
                    base_alt = alt_mi if alt_mi < sv_0 else sv_0
                    adj_d0.append((mi, eff_p * sv_0 + (1.0 - eff_p) * base_alt))
            d_mems_eff = dict(d_mems)
            d_mems_eff[0] = adj_d0
            v_with, _ = solve_bundle_fl(
                m_curves, d_mems_eff, pi, slot_cost=fut_slot_cost, forced_in=0, do_drop=True
            )
        else:
            v_with, _ = solve_bundle_fl(
                m_curves, d_mems, pi, slot_cost=fut_slot_cost, forced_in=0, do_drop=True
            )
        surplus = v_with - v_without
        tie_key = tuple(sorted((sk[0], sk[1]) for sk in bundle_keys[bi]))
        d0_shared_pool.append([surplus, bundle_keys[bi], bundle_day0_members[bi], True, tie_key])

    # 6. Dynamic Incremental-Slot Day-0 Selection with Superset Synergy & Knapsack Lookahead
    def _try_apply_bundle_on_dep(dep_id: str, bdict: dict[PackageKey, str]) -> bool:
        existing = dep_upgrades.get(dep_id)
        if existing is not None:
            for pk in bdict:
                if pk in existing:
                    return False
            trial = dict(existing)
            trial.update(bdict)
        else:
            trial = bdict
        if (
            broken_deployment_requirement(
                deployments[dep_id].packages, trial, ctx.release_requires, ctx.version_keys
            )
            is not None
        ):
            return False
        dmap = dep_upgrades.setdefault(dep_id, {})
        for pk in sorted(bdict):
            ver = bdict[pk]
            dmap[pk] = ver
            b_eco, b_pkg = pk
            if b_eco != "plain":
                vk = resolve_vk(ctx, b_eco, ver)
                sk = (b_eco, b_pkg, vk)
                if sk not in shared_slots:
                    shared_slots.add(sk)
                    shared_slot_ver_str[sk] = ver
            selected_upgrades.append(PlannedUpgrade(dep_id, b_eco, b_pkg, ver))
        return True

    # Sort plain pool descending by surplus/cost once for fast scanning
    d0_plain_pool.sort(key=lambda e: (-(e[0] / e[1]), e[2]))

    while slots_used < slots:
        rem = slots - slots_used

        # 6a. Immediately apply any 0-incremental-cost shared bundles (FREE!)
        applied_free = False
        for item in d0_shared_pool:
            if not item[3]:
                continue
            bkey = item[1]
            if bkey.issubset(shared_slots):
                item[3] = False
                for dep_id, bdict in item[2]:
                    if _try_apply_bundle_on_dep(dep_id, bdict):
                        applied_free = True
        if applied_free:
            continue

        # 6b. Evaluate best affordable plain item and best affordable shared bundle
        best_kind = -1  # 0 = shared, 1 = plain
        best_idx = -1
        best_rate = -1e30
        best_tie: Any = None

        # Also track top 1-slot items and best multi-slot bundle for knapsack lookahead
        top_single_surpluses: list[float] = []
        best_multi_info: Optional[tuple[float, int, int, int]] = None  # (eff_surplus, inc_cost, kind, idx)

        for idx, item in enumerate(d0_plain_pool):
            if not item[4]:
                continue
            surplus, cost, dep_id, bdict, _ = item
            if cost > rem:
                continue
            existing = dep_upgrades.get(dep_id)
            if existing is not None and any(pk in existing for pk in bdict):
                item[4] = False
                continue
            if cost == 1 and len(top_single_surpluses) < rem:
                top_single_surpluses.append(surplus)
            rate = surplus / cost
            tie = (1, dep_id)
            if rate > best_rate or (rate == best_rate and (best_tie is None or tie < best_tie)):
                best_rate = rate
                best_kind = 1
                best_idx = idx
                best_tie = tie
            if cost >= 2:
                if best_multi_info is None or surplus > best_multi_info[0]:
                    best_multi_info = (surplus, cost, 1, idx)

        # Precompute unchosen slot sets for active shared bundles, indexing 1-slot bundles by slot key
        single_slot_bonus: dict[tuple[str, str, VersionKey], float] = {}
        active_multi: list[tuple[int, float, frozenset[tuple[str, str, VersionKey]], int, Any]] = []

        for idx, item in enumerate(d0_shared_pool):
            if not item[3]:
                continue
            new_slots = item[1] - shared_slots
            inc_cost = len(new_slots)
            if inc_cost == 0 or inc_cost > rem:
                continue
            surplus = item[0]
            tie_key = item[4]
            if inc_cost == 1:
                (only_sk,) = new_slots
                if surplus > 0.0:
                    single_slot_bonus[only_sk] = single_slot_bonus.get(only_sk, 0.0) + surplus
                top_single_surpluses.append(surplus)
                tie = (0, tie_key)
                if surplus > best_rate or (surplus == best_rate and (best_tie is None or tie < best_tie)):
                    best_rate = surplus
                    best_kind = 0
                    best_idx = idx
                    best_tie = tie
            else:
                active_multi.append((idx, surplus, new_slots, inc_cost, tie_key))

        for idx, surplus, new_slots, inc_cost, tie_key in active_multi:
            eff_surplus = surplus
            if single_slot_bonus:
                for sk in new_slots:
                    b_val = single_slot_bonus.get(sk)
                    if b_val is not None:
                        eff_surplus += b_val
            if len(active_multi) > 1:
                for o_idx, o_surp, o_new, o_cost, _ in active_multi:
                    if o_idx != idx and o_cost < inc_cost and o_new.issubset(new_slots) and o_surp > 0.0:
                        eff_surplus += o_surp
            rate = eff_surplus / inc_cost
            tie = (0, tie_key)
            if rate > best_rate or (rate == best_rate and (best_tie is None or tie < best_tie)):
                best_rate = rate
                best_kind = 0
                best_idx = idx
                best_tie = tie
            if best_multi_info is None or eff_surplus > best_multi_info[0]:
                best_multi_info = (eff_surplus, inc_cost, 0, idx)

        if best_kind < 0:
            break

        # 6c. Knapsack lookahead: if rem <= 6 and picking a 1-slot item would block a multi-slot
        # bundle whose total effective surplus beats the best `m_cost` single-slot fill!
        if best_multi_info is not None and rem <= 6:
            m_surp, m_cost, m_kind, m_idx = best_multi_info
            chosen_cost = d0_plain_pool[best_idx][1] if best_kind == 1 else len(d0_shared_pool[best_idx][1] - shared_slots)
            if chosen_cost < m_cost and (rem - chosen_cost) < m_cost:
                top_single_surpluses.sort(reverse=True)
                fill_val = sum(top_single_surpluses[:rem])
                if m_surp > fill_val:
                    best_kind = m_kind
                    best_idx = m_idx

        if best_kind == 1:
            item = d0_plain_pool[best_idx]
            item[4] = False
            _, cost, dep_id, bdict, _ = item
            if _try_apply_bundle_on_dep(dep_id, bdict):
                slots_used += cost
        else:
            item = d0_shared_pool[best_idx]
            item[3] = False
            bkey = item[1]
            prev_shared_len = len(shared_slots)
            applied_any = False
            for dep_id, bdict in item[2]:
                if _try_apply_bundle_on_dep(dep_id, bdict):
                    applied_any = True
            if applied_any:
                slots_used += len(shared_slots) - prev_shared_len

    # 7. Zero-cost bundle-aware shared-slot piggybacking (closes exposures for 0 extra slots!)
    _piggyback_zero_cost_closures(
        ctx, catalog, dep_open_exps, dep_upgrades, shared_slots, selected_upgrades
    )

    # 8. 100% Exact Rule-4 completeness guarantee
    if slots_used < slots:
        slots_used = _enforce_rule4_exact(
            ctx, catalog, dep_open_exps, dep_upgrades, shared_slots, shared_slot_ver_str,
            slots_used, selected_upgrades,
        )

    # 9. Zero-cost proactive clean piggybacking + Rule-3-safe spare-slot hygiene
    _piggyback_proactive_clean_shared_slots(
        ctx, catalog, dep_upgrades, shared_slots, shared_slot_ver_str, selected_upgrades
    )
    if slots_used < slots:
        _fill_rule3_safe_proactive_spare_slots(
            ctx,
            catalog,
            slots - slots_used,
            dep_upgrades,
            shared_slots,
            shared_slot_ver_str,
            selected_upgrades,
            skip_pkgs_by_dep=accepted_pkgs_by_dep,
            priors=priors,
        )

    selected_upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
    return selected_upgrades
