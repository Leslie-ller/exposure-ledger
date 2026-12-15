"""Stage-1 optimized patch planning decision engine (§1, §9, §10, §11).

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, adhering
strictly to Stage-1 Rules 3 & 4, bit-for-bit determinism across input ordering,
non-mutation of `ctx`, and low single-request CPU latency at maximum Stage-1 scale.

Algorithmic overview (grounded purely in Stage-1 domain rules):
1. Multi-advisory target version selection:
   Uses a clean-tip O(1) fast path whenever a package's newest release is unaffected
   by all advisories (avoiding full release-mask construction and binary search),
   and falls back to `bisect_left` range marking + rightmost-mask deduplication to
   evaluate every distinct reachable advisory bitmask when no clean latest release
   exists yet.
2. Expected multi-day risk modeling:
   Decomposes the Bayesian exponential survival hazard (`likelihood` + `published_day`)
   into two immutable global horizon prefix tables (`pref_base`, `pref_haz`), eliminating
   per-advisory prefix arrays and collapsing non-cliff exposures into O(1) savings
   evaluation per horizon day. Day-0 savings are summed in exact fixed-point integer
   arithmetic during a single pass over `open_exposures` for strict order invariance.
3. Rolling-horizon Walrasian dual scheduler:
   Models fleet-wide maintenance window calendars over a two-week horizon (`H = 14`
   days plus a 21-day discounted continuation tail) and solves for market-clearing
   daily shadow prices via exact-`(b1, b2)` incremental Gauss-Seidel coordinate
   ascent with direction-split updates and zero-rescan fast paths.
4. Spare-slot proactive hygiene:
   Only after every closable in-window exposure is scheduled (Rule 4 satisfied),
   any remaining slots upgrade outdated packages on in-window deployments to
   their newest completely clean release, prioritized by criticality, window
   scarcity, and package activity.
"""

from __future__ import annotations

import bisect
import math
from operator import attrgetter
from typing import Optional

from app.models import VersionTuple, fix_by_offset, parse_version
from app.planner_contract import (
    PlanAdvisory,
    PlanExposure,
    PlannedUpgrade,
    PlanningContext,
)

# Tuned rolling-horizon parameters (verified across multi-seed, largest-180d, and tight-slot suites)
_DEFAULT_HORIZON = 14
_TAIL_DAYS = 21
_STEP_DISCOUNT = 0.97
_TAIL_GAMMA = 0.95
_FUTURE_CAP_FACTOR = 0.90
_EXPLOIT_TAU = 10.0
_INV_TAU = 1.0 / _EXPLOIT_TAU
_DUAL_ITERS = 8

# Binary fixed-point scale (2**20) for exact, commutative, order-invariant day-0 summation
_FP_SCALE = 1048576.0
_INV_FP_SCALE = 1.0 / _FP_SCALE

_ATTR_ADVISORY_ID = attrgetter("advisory_id")
_MISSING = object()


def _build_horizon_tables(eff_h: int) -> tuple[
    int,
    tuple[float, ...],
    tuple[float, ...],
    tuple[float, ...],
    tuple[float, ...],
    float,
    float,
    float,
    float,
]:
    """Precompute immutable global base and hazard prefix-sum tables for horizon `eff_h`."""
    eval_h = eff_h + _TAIL_DAYS
    decay = math.exp(-_INV_TAU)

    pref_base = [0.0] * (eval_h + 1)
    pref_haz = [0.0] * (eval_h + 1)
    acc_b = 0.0
    acc_h = 0.0
    disc = 1.0
    dec_pow = 1.0

    for k in range(eff_h):
        acc_b += disc
        acc_h += (1.0 - dec_pow) * disc
        pref_base[k + 1] = acc_b
        pref_haz[k + 1] = acc_h
        disc *= _STEP_DISCOUNT
        dec_pow *= decay

    for k in range(eff_h, eval_h):
        acc_b += disc
        acc_h += (1.0 - dec_pow) * disc
        pref_base[k + 1] = acc_b
        pref_haz[k + 1] = acc_h
        disc *= _TAIL_GAMMA
        dec_pow *= decay

    b_end = pref_base[eval_h]
    h_end = pref_haz[eval_h]
    b_end5 = 5.0 * b_end
    h_end5 = 5.0 * h_end
    ub_b = tuple(b_end5 - 4.0 * pb for pb in pref_base)
    ub_h = tuple(h_end5 - 4.0 * ph for ph in pref_haz)
    return (
        eval_h,
        tuple(pref_base),
        tuple(pref_haz),
        ub_b,
        ub_h,
        b_end,
        h_end,
        b_end5,
        h_end5,
    )


# Pure immutable lookup tables keyed only by eff_h (7..14); no mutable cross-call state.
_HORIZON_TABLES: dict[
    int,
    tuple[
        int,
        tuple[float, ...],
        tuple[float, ...],
        tuple[float, ...],
        tuple[float, ...],
        float,
        float,
        float,
        float,
    ],
] = {h: _build_horizon_tables(h) for h in range(7, _DEFAULT_HORIZON + 1)}


def _next_window_wait(day: int, windows: frozenset[int]) -> int:
    """Return days (1..7) until the next maintenance window strictly after `day`."""
    dow = day % 7
    for delta in range(1, 8):
        if (dow + delta) % 7 in windows:
            return delta
    return 7


def _is_version_affected(vt: VersionTuple, advs: list[PlanAdvisory]) -> bool:
    """Return True iff `vt` lies inside any half-open range of any advisory in `advs`."""
    for adv in advs:
        for rng in adv.ranges:
            lo = rng.introduced
            if lo is not None and vt < lo:
                continue
            hi = rng.fixed
            if hi is not None and vt >= hi:
                continue
            return True
    return False


def _solve_walrasian_dual(
    *,
    job_al_sv: list[list[tuple[int, float]]],
    jobs_on_day: list[list[tuple[int, float]]],
    cap: list[int],
    iters: int,
) -> list[float]:
    """Compute market-clearing daily shadow prices `pi[0..H-1]` via exact-b2 Gauss-Seidel."""
    h_days = len(cap)
    n_jobs = len(job_al_sv)
    pi = [0.0] * h_days

    # Track per-job best (b1_v, b1_d) and second-best (b2_v, b2_d) net surplus over allowed days + overflow (0.0, -1)
    b1_v = [0.0] * n_jobs
    b1_d = [-1] * n_jobs
    b2_v = [0.0] * n_jobs
    b2_d = [-1] * n_jobs

    for idx in range(n_jobs):
        v1 = 0.0
        d1 = -1
        v2 = 0.0
        d2 = -1
        for s, v in job_al_sv[idx]:
            if v > v1:
                v2 = v1
                d2 = d1
                v1 = v
                d1 = s
            elif v > v2:
                v2 = v
                d2 = s
        b1_v[idx] = v1
        b1_d[idx] = d1
        b2_v[idx] = v2
        b2_d[idx] = d2

    last_it = iters - 1
    for it in range(iters):
        max_delta = 0.0
        damping = 1.0 if it == 0 else (0.75 if it < iters - 2 else 0.5)
        is_last = it == last_it
        # On the final iteration, pi[0] is never read by day-0 surplus ranking
        stop_t = 0 if is_last else -1

        for t in range(h_days - 1, stop_t, -1):
            c_t = cap[t]
            j_day = jobs_on_day[t]
            old_pi = pi[t]
            if len(j_day) <= c_t:
                if old_pi == 0.0:
                    continue
                new_pi = 0.0
            else:
                bids = [
                    bid
                    for idx, s_t in j_day
                    if (bid := s_t - (b2_v[idx] if b1_d[idx] == t else b1_v[idx])) > 0.0
                ]
                if len(bids) <= c_t:
                    if old_pi == 0.0:
                        continue
                    new_pi = 0.0
                else:
                    bids.sort(reverse=True)
                    new_pi = 0.5 * (bids[c_t - 1] + bids[c_t])

            upd = old_pi + damping * (new_pi - old_pi)
            delta = abs(upd - old_pi)
            if delta <= 1e-9 or (old_pi > 0.0 and delta <= 1e-4 * old_pi):
                continue
            if delta > max_delta:
                max_delta = delta
            pi[t] = upd

            if is_last and t == 1:
                break

            # Direction-split exact maintenance of (b1_v, b1_d, b2_v, b2_d)
            if upd > old_pi:
                # Price rose -> v_new fell; only jobs with b1_d == t or b2_d == t can change
                for idx, s_t in j_day:
                    if b1_d[idx] == t:
                        v_new = s_t - upd
                        v2_cur = b2_v[idx]
                        if v_new >= v2_cur:
                            b1_v[idx] = v_new
                        else:
                            d2_cur = b2_d[idx]
                            if d2_cur == -1:
                                b1_v[idx] = 0.0
                                b1_d[idx] = -1
                                b2_v[idx] = 0.0
                                b2_d[idx] = -1
                            else:
                                b1_v[idx] = v2_cur
                                b1_d[idx] = d2_cur
                                al_sv = job_al_sv[idx]
                                if len(al_sv) <= 2:
                                    if v_new > 0.0:
                                        b2_v[idx] = v_new
                                        b2_d[idx] = t
                                    else:
                                        b2_v[idx] = 0.0
                                        b2_d[idx] = -1
                                else:
                                    nv2 = 0.0
                                    nd2 = -1
                                    for s, sv_k in al_sv:
                                        if s != d2_cur:
                                            v = sv_k - pi[s]
                                            if v > nv2:
                                                nv2 = v
                                                nd2 = s
                                    b2_v[idx] = nv2
                                    b2_d[idx] = nd2
                    elif b2_d[idx] == t:
                        al_sv = job_al_sv[idx]
                        if len(al_sv) <= 2:
                            v_new = s_t - upd
                            if v_new > 0.0:
                                b2_v[idx] = v_new
                            else:
                                b2_v[idx] = 0.0
                                b2_d[idx] = -1
                        else:
                            d1 = b1_d[idx]
                            nv2 = 0.0
                            nd2 = -1
                            for s, sv_k in al_sv:
                                if s != d1:
                                    v = sv_k - pi[s]
                                    if v > nv2:
                                        nv2 = v
                                        nd2 = s
                            b2_v[idx] = nv2
                            b2_d[idx] = nd2
            else:
                # Price fell -> v_new rose; zero rescans possible, single guard skips ~85% of jobs
                for idx, s_t in j_day:
                    v_new = s_t - upd
                    if v_new > b2_v[idx]:
                        d1 = b1_d[idx]
                        if d1 == t:
                            b1_v[idx] = v_new
                        else:
                            v1_cur = b1_v[idx]
                            if v_new > v1_cur:
                                b2_v[idx] = v1_cur
                                b2_d[idx] = d1
                                b1_v[idx] = v_new
                                b1_d[idx] = t
                            else:
                                b2_v[idx] = v_new
                                b2_d[idx] = t

        if max_delta < 1e-2:
            break

    return pi


def _fill_proactive_spare_slots(
    ctx: PlanningContext,
    rem_slots: int,
    chosen_pairs: set[tuple[str, str]],
    adv_by_pkg: Optional[dict[str, list[PlanAdvisory]]] = None,
) -> list[PlannedUpgrade]:
    """Use leftover slots after all closable exposures to upgrade outdated packages to latest clean."""
    if rem_slots <= 0:
        return []

    day = ctx.day
    dow = day % 7
    vt_get = ctx.version_tuples.get
    releases = ctx.releases

    if adv_by_pkg is None:
        adv_by_pkg = {}
        for adv in ctx.advisories.values():
            pkg = adv.package
            bucket = adv_by_pkg.get(pkg)
            if bucket is None:
                adv_by_pkg[pkg] = [adv]
            else:
                bucket.append(adv)

    pkg_pop: dict[str, int] = {}
    for dep in ctx.deployments.values():
        for pkg in dep.packages:
            pkg_pop[pkg] = pkg_pop.get(pkg, 0) + 1

    latest_clean: dict[str, Optional[tuple[VersionTuple, str]]] = {}
    candidates: list[tuple[float, str, str, str]] = []
    cand_append = candidates.append
    empty_advs: list[PlanAdvisory] = []

    for dep_id, dep in ctx.deployments.items():
        if dow not in dep.windows:
            continue
        wait = _next_window_wait(day, dep.windows)
        crit_w2 = float(dep.criticality * wait * wait)
        for pkg, running_ver in dep.packages.items():
            if (dep_id, pkg) in chosen_pairs:
                continue
            rels = releases.get(pkg)
            if not rels or len(rels) < 2:
                continue
            clean_entry = latest_clean.get(pkg, _MISSING)
            if clean_entry is _MISSING:
                advs = adv_by_pkg.get(pkg, empty_advs)
                found: Optional[tuple[VersionTuple, str]] = None
                for ri in range(len(rels) - 1, -1, -1):
                    ver = rels[ri]
                    rt = vt_get(ver)
                    if rt is None:
                        rt = parse_version(ver)
                    if not advs or not _is_version_affected(rt, advs):
                        found = (rt, ver)
                        break
                latest_clean[pkg] = found
                clean_entry = found
            if clean_entry is None:
                continue
            clean_vt, clean_ver = clean_entry
            if running_ver == clean_ver:
                continue
            rv_t = vt_get(running_ver)
            if rv_t is None:
                rv_t = parse_version(running_ver)
            if clean_vt <= rv_t:
                continue
            activity = pkg_pop.get(pkg, 1) + 2.0 * len(adv_by_pkg.get(pkg, empty_advs))
            cand_append((-(crit_w2 * activity), dep_id, pkg, clean_ver))

    candidates.sort()
    upgrades: list[PlannedUpgrade] = []
    for _, dep_id, pkg, target_ver in candidates[:rem_slots]:
        chosen_pairs.add((dep_id, pkg))
        upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=target_ver))
    return upgrades


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build an optimized, deterministic Stage-1 patch plan for `ctx.day`."""
    slots = ctx.slots
    if slots <= 0:
        return []

    if not ctx.open_exposures:
        return _fill_proactive_spare_slots(ctx, slots, set())

    day = ctx.day
    dow = day % 7
    deployments = ctx.deployments
    advisories = ctx.advisories
    releases = ctx.releases
    vt_map = ctx.version_tuples
    vt_get = vt_map.get

    # Cap horizon dynamically under extreme slot counts to guarantee tight latency bounds
    eff_h = _DEFAULT_HORIZON if slots <= 80 else max(7, min(_DEFAULT_HORIZON, 1120 // slots))
    eval_h, pref_base, pref_haz, ub_b, ub_h, b_end, h_end, b_end5, h_end5 = _HORIZON_TABLES[eff_h]

    # 1. Single-pass advisory grouping & scalar + fixed-point weight precomputation
    adv_by_pkg: dict[str, list[PlanAdvisory]] = {}
    # Entry: (wb, wh, wb_s, wh_s, v0_ov_i, v0_far_i)
    adv_w: dict[str, tuple[float, float, float, float, int, int]] = {}
    exp_fn = math.exp
    fp_scale = _FP_SCALE
    for aid, adv in advisories.items():
        pkg = adv.package
        ab = adv_by_pkg.get(pkg)
        if ab is None:
            adv_by_pkg[pkg] = [adv]
        else:
            ab.append(adv)
        sev = float(adv.severity)
        ed = adv.exploited_day
        if ed is not None and ed <= day:
            wb = 10.0 * sev
            wh = 0.0
            v0_ov = wb * b_end5
            v0_far = wb * b_end
        elif adv.likelihood <= 0:
            wb = sev
            wh = 0.0
            v0_ov = wb * b_end5
            v0_far = wb * b_end
        else:
            p = adv.likelihood * 0.001
            age = day - adv.published_day
            s_age = exp_fn(-age * _INV_TAU) if age > 0 else 1.0
            p_still = p / ((1.0 - p) + p * s_age)
            wb = sev
            wh = sev * (9.0 * p_still * s_age)
            v0_ov = wb * b_end5 + wh * h_end5
            v0_far = wb * b_end + wh * h_end
        adv_w[aid] = (
            wb,
            wh,
            wb * fp_scale,
            wh * fp_scale,
            int(v0_ov * fp_scale + 0.5),
            int(v0_far * fp_scale + 0.5),
        )

    # 2. Clean-tip shortcut per released package (only check newest release against package advisories)
    pkg_tip_clean: dict[str, tuple[VersionTuple, str]] = {}
    for pkg, rels in releases.items():
        if not rels:
            continue
        last_ver = rels[-1]
        rt_last = vt_get(last_ver)
        if rt_last is None:
            rt_last = parse_version(last_ver)
        advs = adv_by_pkg.get(pkg)
        if not advs or not _is_version_affected(rt_last, advs):
            pkg_tip_clean[pkg] = (rt_last, last_ver)

    # 3. Single pass over open_exposures:
    #    - Clean-tip packages accumulate exact order-invariant integer day-0 savings immediately.
    #    - Non-clean-tip packages group exposures for exact bitmask analysis.
    dep_clean: dict[str, dict[str, Optional[list[object]]]] = {}
    dep_partial: dict[str, dict[str, list[PlanExposure]]] = {}
    pkg_tip_get = pkg_tip_clean.get
    dep_clean_get = dep_clean.get
    dep_partial_get = dep_partial.get
    missing = _MISSING
    day_m1 = day - 1  # kov = exp.fix_by - day_m1 == exp.fix_by - day + 1

    for exp in ctx.open_exposures:
        pkg = exp.package
        tip = pkg_tip_get(pkg)
        dep_id = exp.deployment_id
        if tip is not None:
            pmap = dep_clean_get(dep_id)
            if pmap is None:
                running_ver = deployments[dep_id].packages.get(pkg)
                if running_ver is None:
                    dep_clean[dep_id] = {pkg: None}
                    continue
                rv_t = vt_get(running_ver)
                if rv_t is None:
                    rv_t = parse_version(running_ver)
                if rv_t >= tip[0]:
                    dep_clean[dep_id] = {pkg: None}
                    continue
                _, _, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[exp.advisory_id]
                kov = exp.fix_by - day_m1
                v0_i = (
                    v0_ov_i
                    if kov <= 0
                    else (
                        v0_far_i
                        if kov >= eval_h
                        else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                    )
                )
                dep_clean[dep_id] = {pkg: [v0_i, [exp]]}
            else:
                entry = pmap.get(pkg, missing)
                if entry is missing:
                    running_ver = deployments[dep_id].packages.get(pkg)
                    if running_ver is None:
                        pmap[pkg] = None
                        continue
                    rv_t = vt_get(running_ver)
                    if rv_t is None:
                        rv_t = parse_version(running_ver)
                    if rv_t >= tip[0]:
                        pmap[pkg] = None
                        continue
                    _, _, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[exp.advisory_id]
                    kov = exp.fix_by - day_m1
                    v0_i = (
                        v0_ov_i
                        if kov <= 0
                        else (
                            v0_far_i
                            if kov >= eval_h
                            else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                        )
                    )
                    pmap[pkg] = [v0_i, [exp]]
                elif entry is not None:
                    _, _, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[exp.advisory_id]
                    kov = exp.fix_by - day_m1
                    entry[0] = entry[0] + (  # type: ignore[operator]
                        v0_ov_i
                        if kov <= 0
                        else (
                            v0_far_i
                            if kov >= eval_h
                            else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                        )
                    )
                    entry[1].append(exp)  # type: ignore[union-attr]
        else:
            pmap_p = dep_partial_get(dep_id)
            if pmap_p is None:
                dep_partial[dep_id] = {pkg: [exp]}
            else:
                bucket = pmap_p.get(pkg)
                if bucket is None:
                    pmap_p[pkg] = [exp]
                else:
                    bucket.append(exp)

    # Lazy exact bitmask analyzer for non-clean-tip packages only
    pkg_full_info: dict[
        str,
        Optional[
            tuple[
                list[VersionTuple],
                tuple[str, ...],
                int,
                list[tuple[int, int]],
                dict[str, int],
                list[tuple[float, float, int, int]],
                dict[int, int],
            ]
        ],
    ] = {}
    bisect_left = bisect.bisect_left
    bisect_right = bisect.bisect_right

    def _get_pkg_full(pkg: str):
        info = pkg_full_info.get(pkg, missing)
        if info is not missing:
            return info
        rels = releases.get(pkg)
        if not rels:
            pkg_full_info[pkg] = None
            return None
        n_rels = len(rels)
        try:
            rtuples = [vt_map[v] for v in rels]
        except KeyError:
            rtuples = [vt_map[v] if v in vt_map else parse_version(v) for v in rels]
        advs = adv_by_pkg.get(pkg)
        if not advs:
            info = (rtuples, rels, n_rels - 1, [(n_rels - 1, 0)], {}, [], {0: 0})
            pkg_full_info[pkg] = info
            return info
        sorted_advs = sorted(advs, key=_ATTR_ADVISORY_ID)
        masks = [0] * n_rels
        pbits: dict[str, int] = {}
        reg_meta: list[tuple[float, float, int, int]] = []
        for bit_idx, adv in enumerate(sorted_advs):
            aid = adv.advisory_id
            pbits[aid] = bit_idx
            bit = 1 << bit_idx
            for rng in adv.ranges:
                lo = 0 if rng.introduced is None else bisect_left(rtuples, rng.introduced)
                hi = n_rels if rng.fixed is None else bisect_left(rtuples, rng.fixed)
                for ri in range(lo, hi):
                    masks[ri] |= bit
            wb, wh, wb_s, wh_s, _, v0_far_i = adv_w[aid]
            kov = fix_by_offset(adv.severity) + 1
            unit_v0_i = (
                v0_far_i
                if kov >= eval_h
                else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
            )
            reg_meta.append((wb, wh, kov, unit_v0_i))

        clean_ri = -1
        for ri in range(n_rels - 1, -1, -1):
            if masks[ri] == 0:
                clean_ri = ri
                break
        last_by_mask: dict[int, int] = {}
        for ri, m in enumerate(masks):
            last_by_mask[m] = ri
        last_masks_desc = sorted(((ri, m) for m, ri in last_by_mask.items()), reverse=True)
        info = (rtuples, rels, clean_ri, last_masks_desc, pbits, reg_meta, {0: 0})
        pkg_full_info[pkg] = info
        return info

    def _eval_partial_dep(
        dep_id: str,
        pmap: dict[str, list[PlanExposure]],
        out_jobs: list[tuple[int, str, str, str, frozenset[int], int, list[PlanExposure]]],
    ) -> None:
        dep = deployments[dep_id]
        dep_pkgs_get = dep.packages.get
        crit = dep.criticality
        windows = dep.windows
        out_append = out_jobs.append
        for pkg, exps in pmap.items():
            running_ver = dep_pkgs_get(pkg)
            if running_ver is None:
                continue
            info = _get_pkg_full(pkg)
            if info is None:
                continue
            rtuples, rels, clean_ri, last_masks_desc, pbits, reg_meta, reg_sum_cache = info
            rv_t = vt_get(running_ver)
            if rv_t is None:
                rv_t = parse_version(running_ver)
            start_idx = bisect_right(rtuples, rv_t)
            if start_idx >= len(rtuples):
                continue
            if clean_ri >= start_idx:
                raw_ub_i = 0
                for exp in exps:
                    _, _, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[exp.advisory_id]
                    kov = exp.fix_by - day_m1
                    raw_ub_i += (
                        v0_ov_i
                        if kov <= 0
                        else (
                            v0_far_i
                            if kov >= eval_h
                            else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                        )
                    )
                out_append((-(crit * raw_ub_i), dep_id, pkg, rels[clean_ri], windows, 0, exps))
                continue

            open_mask = 0
            open_items: list[tuple[int, int]] = []
            for exp in exps:
                aid = exp.advisory_id
                b = pbits[aid]
                bit = 1 << b
                open_mask |= bit
                _, _, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[aid]
                kov = exp.fix_by - day_m1
                v0_i = (
                    v0_ov_i
                    if kov <= 0
                    else (
                        v0_far_i
                        if kov >= eval_h
                        else int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                    )
                )
                open_items.append((bit, v0_i))

            best_ri = -1
            best_m = 0
            best_raw_ub_i = -(1 << 62)
            found_any = False
            reg_get = reg_sum_cache.get
            for ri, m in last_masks_desc:
                if ri < start_idx:
                    break
                if (open_mask & ~m) == 0:
                    continue
                found_any = True
                val_i = 0
                for bit, v0_i in open_items:
                    if not (m & bit):
                        val_i += v0_i
                ob = m & ~open_mask
                if ob:
                    reg_i = reg_get(ob)
                    if reg_i is None:
                        reg_i = 0
                        tmp = ob
                        while tmp:
                            lsb = tmp & -tmp
                            reg_i += reg_meta[lsb.bit_length() - 1][3]
                            tmp ^= lsb
                        reg_sum_cache[ob] = reg_i
                    val_i -= reg_i
                if val_i > best_raw_ub_i or (val_i == best_raw_ub_i and ri > best_ri):
                    best_raw_ub_i = val_i
                    best_ri = ri
                    best_m = m

            if found_any:
                out_append(
                    (-(crit * best_raw_ub_i), dep_id, pkg, rels[best_ri], windows, best_m, exps)
                )

    # 4. Collect in-window closable jobs first; short-circuit when all fit in `slots`
    # Entry: (-ub_i, dep_id, pkg, target_ver, windows, best_m, exps)
    raw_jobs: list[tuple[int, str, str, str, frozenset[int], int, list[PlanExposure]]] = []
    raw_append = raw_jobs.append

    for dep_id, pmap in dep_clean.items():
        dep = deployments[dep_id]
        windows = dep.windows
        if dow not in windows:
            continue
        crit = dep.criticality
        for pkg, entry in pmap.items():
            if entry is not None:
                raw_append(
                    (
                        -(crit * entry[0]),  # type: ignore[operator]
                        dep_id,
                        pkg,
                        pkg_tip_clean[pkg][1],
                        windows,
                        0,
                        entry[1],  # type: ignore[arg-type]
                    )
                )

    for dep_id, pmap in dep_partial.items():
        if dow in deployments[dep_id].windows:
            _eval_partial_dep(dep_id, pmap, raw_jobs)

    selected_upgrades: list[PlannedUpgrade] = []
    chosen_pairs: set[tuple[str, str]] = set()

    if len(raw_jobs) <= slots:
        raw_jobs.sort(key=lambda j: (j[1], j[2]))
        for _, dep_id, pkg, ver, *_ in raw_jobs:
            chosen_pairs.add((dep_id, pkg))
            selected_upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=ver))
        if len(selected_upgrades) < slots:
            selected_upgrades.extend(
                _fill_proactive_spare_slots(
                    ctx, slots - len(selected_upgrades), chosen_pairs, adv_by_pkg
                )
            )
        return selected_upgrades

    # 5. Contended day: also include out-of-window closable jobs to price future-day congestion
    for dep_id, pmap in dep_clean.items():
        dep = deployments[dep_id]
        windows = dep.windows
        if dow in windows:
            continue
        crit = dep.criticality
        for pkg, entry in pmap.items():
            if entry is not None:
                raw_append(
                    (
                        -(crit * entry[0]),  # type: ignore[operator]
                        dep_id,
                        pkg,
                        pkg_tip_clean[pkg][1],
                        windows,
                        0,
                        entry[1],  # type: ignore[arg-type]
                    )
                )

    for dep_id, pmap in dep_partial.items():
        if dow not in deployments[dep_id].windows:
            _eval_partial_dep(dep_id, pmap, raw_jobs)

    fut_cap = max(1, int(round(slots * _FUTURE_CAP_FACTOR)))
    cap = [slots] + [fut_cap] * (eff_h - 1)
    max_keep = min(sum(cap) + 2 * slots, max(slots + 250, 1200))

    if len(raw_jobs) > max_keep:
        # Pure C tuple sort on unique prefix (-ub_i, dep_id, pkg)
        raw_jobs.sort()
        kept = raw_jobs[:max_keep]
        in_win_kept = 0
        for x in kept:
            if dow in x[4]:
                in_win_kept += 1
        if in_win_kept < slots:
            need = slots - in_win_kept
            for x in raw_jobs[max_keep:]:
                if dow in x[4]:
                    kept.append(x)
                    need -= 1
                    if need == 0:
                        break
        raw_jobs = kept
    else:
        raw_jobs.sort(key=lambda x: (x[1], x[2]))

    # 6. Build O(1)-collapsed savings curves for the <= max_keep kept jobs only
    win_days_cache: dict[frozenset[int], list[int]] = {}
    job_al_sv: list[list[tuple[int, float]]] = []
    jobs_on_day: list[list[tuple[int, float]]] = [[] for _ in range(eff_h)]
    inv_fp = _INV_FP_SCALE

    for idx, (neg_ub_i, dep_id, pkg, _ver, windows, best_m, exps) in enumerate(raw_jobs):
        allowed = win_days_cache.get(windows)
        if allowed is None:
            allowed = [t for t in range(eff_h) if ((dow + t) % 7) in windows]
            win_days_cache[windows] = allowed

        if len(exps) > 1:
            exps.sort(key=_ATTR_ADVISORY_ID)

        ub = -neg_ub_i * inv_fp
        crit = float(deployments[dep_id].criticality)
        slope_b = 0.0
        slope_h = 0.0
        cliffs: list[tuple[int, float, float, float]] = []

        if best_m == 0:
            for exp in exps:
                wb, wh, _, _, _, _ = adv_w[exp.advisory_id]
                kov = exp.fix_by - day_m1
                if kov <= 0:
                    slope_b += 5.0 * wb
                    slope_h += 5.0 * wh
                elif kov >= eff_h:
                    slope_b += wb
                    slope_h += wh
                else:
                    slope_b += wb
                    slope_h += wh
                    wb4 = 4.0 * wb
                    wh4 = 4.0 * wh
                    cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
        else:
            info = _get_pkg_full(pkg)
            assert info is not None
            _, _, _, _, pbits, reg_meta, _ = info
            open_mask = 0
            for exp in exps:
                aid = exp.advisory_id
                b = pbits[aid]
                bit = 1 << b
                open_mask |= bit
                if not (best_m & bit):
                    wb, wh, _, _, _, _ = adv_w[aid]
                    kov = exp.fix_by - day_m1
                    if kov <= 0:
                        slope_b += 5.0 * wb
                        slope_h += 5.0 * wh
                    elif kov >= eff_h:
                        slope_b += wb
                        slope_h += wh
                    else:
                        slope_b += wb
                        slope_h += wh
                        wb4 = 4.0 * wb
                        wh4 = 4.0 * wh
                        cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
            ob = best_m & ~open_mask
            while ob:
                lsb = ob & -ob
                b = lsb.bit_length() - 1
                ob ^= lsb
                wb, wh, kov, _ = reg_meta[b]
                if kov <= 0:
                    slope_b -= 5.0 * wb
                    slope_h -= 5.0 * wh
                elif kov >= eff_h:
                    slope_b -= wb
                    slope_h -= wh
                else:
                    slope_b -= wb
                    slope_h -= wh
                    wb4 = -4.0 * wb
                    wh4 = -4.0 * wh
                    cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))

        c_slope_b = crit * slope_b
        c_slope_h = crit * slope_h
        al_sv: list[tuple[int, float]] = []
        al_append = al_sv.append
        if not cliffs:
            for t in allowed:
                s_val = ub if t == 0 else ub - c_slope_b * pref_base[t] - c_slope_h * pref_haz[t]
                al_append((t, s_val))
                jobs_on_day[t].append((idx, s_val))
        else:
            c_cliffs = [(kov, crit * cc, crit * wb4, crit * wh4) for kov, cc, wb4, wh4 in cliffs]
            for t in allowed:
                if t == 0:
                    s_val = ub
                else:
                    bt = pref_base[t]
                    ht = pref_haz[t]
                    s_val = ub - c_slope_b * bt - c_slope_h * ht
                    for kov, cc, wb4, wh4 in c_cliffs:
                        if kov <= t:
                            s_val += cc - wb4 * bt - wh4 * ht
                al_append((t, s_val))
                jobs_on_day[t].append((idx, s_val))
        job_al_sv.append(al_sv)

    dual_iters = _DUAL_ITERS if len(raw_jobs) <= 800 else 6
    pi = _solve_walrasian_dual(
        job_al_sv=job_al_sv,
        jobs_on_day=jobs_on_day,
        cap=cap,
        iters=dual_iters,
    )

    # 7. Rank today's in-window jobs by exact Walrasian net surplus over best future window
    day0_scored: list[tuple[float, str, str, str]] = []
    d0_append = day0_scored.append
    for idx, s_0 in jobs_on_day[0]:
        _, dep_id, pkg, ver, *_ = raw_jobs[idx]
        best_alt = 0.0
        for s, sv_k in job_al_sv[idx]:
            if s != 0:
                v = sv_k - pi[s]
                if v > best_alt:
                    best_alt = v
        d0_append((-(s_0 - best_alt), dep_id, pkg, ver))

    day0_scored.sort()
    for _, dep_id, pkg, ver in day0_scored[:slots]:
        chosen_pairs.add((dep_id, pkg))
        selected_upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=ver))

    return selected_upgrades
