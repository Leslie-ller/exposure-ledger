"""Stage-2 optimized patch planning decision engine (ecosystems, shared slots, yanks, freezes).

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, adhering
strictly to Stage-2 Rules 3 & 4, shared-slot accounting, yanked-release
exclusion, deployment freezes, determinism, and low single-request CPU latency.

Algorithmic overview (grounded purely in Stage-2 domain rules):
1. Ecosystem-scoped, yank-aware target version selection:
   For each `(ecosystem, package)`, filters out yanked releases once, uses an O(1)
   clean-tip fast path whenever the newest non-yanked release is unaffected by all
   advisories, and falls back to exact `bisect_left` bitmask analysis with
   rightmost-mask deduplication otherwise.
2. Freeze-aware expected multi-day risk modeling:
   Combines exact future freeze intervals (`ctx.deployment_freezes`) with weekly
   maintenance windows (`dep.windows`) to compute exact eligible days over a
   rolling horizon, paired with two-basis Bayesian exponential exploitation
   survival (`likelihood` + `published_day`) and SLA overdue cliff curves.
3. Unified Walrasian dual scheduler (plain jobs + shared-slot bundles):
   Models both individual `plain` upgrades (1 slot each) and non-`plain`
   `(ecosystem, package, target_version)` bundles (1 shared slot per day across
   all eligible deployments via online coordinate-ascent facility-location pricing)
   in a single market-clearing daily auction, followed by exact Day-0 facility-
   location willingness-to-pay ranking.
4. Zero-cost shared-slot piggybacking & spare-slot proactive hygiene:
   For every selected non-`plain` shared slot, piggybacks all remaining eligible
   deployments (all outdated deployments onto clean targets, and any closable
   open exposures onto non-clean targets) at 0 extra slot cost. After all
   closable exposures are scheduled (Rule 4 satisfied), fills leftover slots with
   shared-slot-aware proactive upgrades to newest non-yanked clean releases.
"""

from __future__ import annotations

import bisect
import math
from operator import attrgetter
from typing import Optional

from app.models import (
    PackageKey,
    VersionKey,
    fix_by_offset,
    parse_version,
)
from app.planner_contract import (
    PlanAdvisory,
    PlanExposure,
    PlannedUpgrade,
    PlanningContext,
)

# Tuned rolling-horizon and survival parameters
_DEFAULT_HORIZON = 15
_TAIL_DAYS = 35
_STEP_DISCOUNT = 0.985
_TAIL_GAMMA = 0.97
_FUTURE_CAP_FACTOR = 0.90
_EXPLOIT_TAU = 10.0
_INV_TAU = 1.0 / _EXPLOIT_TAU
_DUAL_ITERS = 8

# Binary fixed-point scale (2**20) for exact, order-invariant day-0 summation
_FP_SCALE = 1048576.0
_INV_FP_SCALE = 1.0 / _FP_SCALE

_ATTR_ADVISORY_ID = attrgetter("advisory_id")
_MISSING = object()


def _build_horizon_tables(
    eff_h: int,
    tail_days: int = _TAIL_DAYS,
    step_disc: float = _STEP_DISCOUNT,
    tail_gamma: float = _TAIL_GAMMA,
) -> tuple[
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
    eval_h = eff_h + tail_days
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
        disc *= step_disc
        dec_pow *= decay

    for k in range(eff_h, eval_h):
        acc_b += disc
        acc_h += (1.0 - dec_pow) * disc
        pref_base[k + 1] = acc_b
        pref_haz[k + 1] = acc_h
        disc *= tail_gamma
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


_HORIZON_TABLES = {h: _build_horizon_tables(h) for h in range(7, _DEFAULT_HORIZON + 1)}


def _is_day_frozen(d: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in intervals:
        if d < lo:
            return False
        if d <= hi:
            return True
    return False


def _next_unfrozen_wait(
    day: int,
    windows: frozenset[int],
    intervals: Optional[tuple[tuple[int, int], ...]],
) -> int:
    """Return days (>=1, capped at 28) until the next unfrozen maintenance window after `day`."""
    dow = day % 7
    if not intervals:
        for delta in range(1, 8):
            if (dow + delta) % 7 in windows:
                return delta
        return 7
    for delta in range(1, 29):
        if (dow + delta) % 7 in windows and not _is_day_frozen(day + delta, intervals):
            return delta
    return 28


def _is_version_affected(vk: VersionKey, advs: list[PlanAdvisory]) -> bool:
    """Return True iff `vk` lies inside any half-open range of any advisory in `advs`."""
    for adv in advs:
        for rng in adv.ranges:
            lo = rng.introduced
            if lo is not None and vk < lo:
                continue
            hi = rng.fixed
            if hi is not None and vk >= hi:
                continue
            return True
    return False


def _solve_bundle_fl(
    member_curves: list[list[tuple[int, float]]],
    day_members: dict[int, list[tuple[int, float]]],
    pi: list[float],
    forced_in: int = -1,
    forced_out: int = -1,
    do_drop: bool = True,
) -> tuple[float, list[int]]:
    """Solve single-package multi-day facility location over active horizon days.

    Returns `(net_value, open_days)` where `pi[forced_in]` is NOT subtracted so
    `val(forced_in=t) - val(forced_out=t)` is the exact willingness-to-pay bid for day `t`.
    """
    n_mem = len(member_curves)
    if not day_members:
        return 0.0, []

    if len(day_members) == 1:
        (only_d, dm), = day_members.items()
        if only_d == forced_out:
            return 0.0, []
        val = 0.0
        for _, sv in dm:
            if sv > 0.0:
                val += sv
        if only_d == forced_in:
            return val, [only_d]
        net = val - pi[only_d]
        return (net, [only_d]) if net > 0.0 else (0.0, [])

    cur_val = [0.0] * n_mem
    open_set: set[int] = set()
    total_val = 0.0
    total_cost = 0.0

    if forced_in >= 0:
        open_set.add(forced_in)
        dm = day_members.get(forced_in)
        if dm:
            for mi, sv in dm:
                if sv > 0.0:
                    cur_val[mi] = sv
                    total_val += sv

    cand_days = [d for d in day_members if d != forced_in and d != forced_out]

    while cand_days:
        best_d = -1
        best_gain = 1e-9
        for d in cand_days:
            if d in open_set:
                continue
            inc = 0.0
            for mi, sv in day_members[d]:
                cv = cur_val[mi]
                if sv > cv:
                    inc += sv - cv
            gain = inc - pi[d]
            if gain > best_gain:
                best_gain = gain
                best_d = d
        if best_d < 0:
            break
        open_set.add(best_d)
        total_cost += pi[best_d]
        for mi, sv in day_members[best_d]:
            cv = cur_val[mi]
            if sv > cv:
                total_val += sv - cv
                cur_val[mi] = sv

    if do_drop and len(open_set) > (1 if forced_in >= 0 else 0):
        improved = True
        while improved:
            improved = False
            for d in list(open_set):
                if d == forced_in:
                    continue
                loss_if_drop = 0.0
                for mi, sv in day_members[d]:
                    if cur_val[mi] == sv:
                        alt = 0.0
                        for t, sv_t in member_curves[mi]:
                            if t != d and t in open_set and sv_t > alt:
                                alt = sv_t
                        loss_if_drop += sv - alt
                if pi[d] - loss_if_drop > 1e-9:
                    open_set.remove(d)
                    total_cost -= pi[d]
                    total_val -= loss_if_drop
                    for mi, sv in day_members[d]:
                        if cur_val[mi] == sv:
                            alt = 0.0
                            for t, sv_t in member_curves[mi]:
                                if t in open_set and sv_t > alt:
                                    alt = sv_t
                            cur_val[mi] = alt
                    improved = True
                    break

    return total_val - total_cost, sorted(open_set)


def _solve_unified_walrasian_dual(
    *,
    plain_al_sv: list[list[tuple[int, float]]],
    plain_on_day: list[list[tuple[int, float]]],
    bundles: list[tuple[list[list[tuple[int, float]]], dict[int, list[tuple[int, float]]]]],
    bundles_on_day: list[list[int]],
    cap: list[int],
    iters: int,
) -> list[float]:
    """Compute market-clearing daily shadow prices `pi[0..H-1]` via online Gauss-Seidel."""
    h_days = len(cap)
    n_plain = len(plain_al_sv)
    n_bundles = len(bundles)
    pi = [0.0] * h_days

    b1_v = [0.0] * n_plain
    b1_d = [-1] * n_plain
    b2_v = [0.0] * n_plain
    b2_d = [-1] * n_plain

    for idx in range(n_plain):
        v1 = 0.0
        d1 = -1
        v2 = 0.0
        d2 = -1
        for s, v in plain_al_sv[idx]:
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

    # Online bundle open-day schedules updated immediately as each day's price `pi[t]` clears
    bundle_open: list[set[int]] = [set() for _ in range(n_bundles)]

    last_it = iters - 1
    for it in range(iters):
        # Periodic global bundle refresh after initial prices stabilize
        if it == 2 or it == 5:
            for bi in range(n_bundles):
                m_curves, d_mems = bundles[bi]
                _, open_days = _solve_bundle_fl(m_curves, d_mems, pi, do_drop=False)
                bundle_open[bi] = set(open_days)

        max_delta = 0.0
        damping = 1.0 if it == 0 else (0.75 if it < iters - 2 else 0.5)
        is_last = it == last_it
        stop_t = 0 if is_last else -1

        for t in range(h_days - 1, stop_t, -1):
            c_t = cap[t]
            p_day = plain_on_day[t]
            b_day = bundles_on_day[t]
            old_pi = pi[t]
            b_bids: list[tuple[int, float]] = []

            if len(p_day) + len(b_day) <= c_t:
                for bi in b_day:
                    bundle_open[bi].add(t)
                if old_pi == 0.0:
                    continue
                new_pi = 0.0
            else:
                bids: list[float] = [
                    bid
                    for idx, s_t in p_day
                    if (bid := s_t - (b2_v[idx] if b1_d[idx] == t else b1_v[idx])) > 0.0
                ]
                for bi in b_day:
                    m_curves, d_mems = bundles[bi]
                    bo = bundle_open[bi]
                    if not bo or (len(bo) == 1 and t in bo):
                        inc = 0.0
                        for _, sv in d_mems[t]:
                            if sv > 0.0:
                                inc += sv
                    else:
                        inc = 0.0
                        for mi, sv in d_mems[t]:
                            alt = 0.0
                            for s, sv_s in m_curves[mi]:
                                if s != t and s in bo and sv_s > alt:
                                    alt = sv_s
                            if sv > alt:
                                inc += sv - alt
                    b_bids.append((bi, inc))
                    if inc > 0.0:
                        bids.append(inc)

                if len(bids) <= c_t:
                    new_pi = 0.0
                else:
                    bids.sort(reverse=True)
                    new_pi = 0.5 * (bids[c_t - 1] + bids[c_t])

            upd = old_pi + damping * (new_pi - old_pi)
            delta = abs(upd - old_pi)

            # Keep bundle_open[bi] immediately consistent with cleared price `upd` on day `t`
            if b_bids:
                for bi, inc in b_bids:
                    if inc > upd:
                        bundle_open[bi].add(t)
                    else:
                        bundle_open[bi].discard(t)

            if delta <= 1e-9 or (old_pi > 0.0 and delta <= 1e-4 * old_pi):
                continue
            if delta > max_delta:
                max_delta = delta
            pi[t] = upd

            if is_last and t == 1:
                break

            if upd > old_pi:
                for idx, s_t in p_day:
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
                                al_sv = plain_al_sv[idx]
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
                        al_sv = plain_al_sv[idx]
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
                for idx, s_t in p_day:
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


def _find_latest_clean_non_yanked(
    pkg_key: PackageKey,
    rels: tuple[str, ...],
    yanked: Optional[frozenset[str]],
    advs: list[PlanAdvisory],
    vk_map: dict[tuple[str, str], VersionKey],
) -> Optional[tuple[VersionKey, str]]:
    """Return `(VersionKey, version_str)` of the newest non-yanked release unaffected by `advs`."""
    eco = pkg_key[0]
    vk_get = vk_map.get
    for ri in range(len(rels) - 1, -1, -1):
        ver = rels[ri]
        if yanked is not None and ver in yanked:
            continue
        vk = vk_get((eco, ver))
        if vk is None:
            vk = parse_version(eco, ver)
        if not advs or not _is_version_affected(vk, advs):
            return (vk, ver)
    return None


def _fill_proactive_spare_slots(
    ctx: PlanningContext,
    rem_slots: int,
    chosen_triples: set[tuple[str, str, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    adv_by_pkg: Optional[dict[PackageKey, list[PlanAdvisory]]] = None,
) -> list[PlannedUpgrade]:
    """Use leftover slots after all closable exposures to proactively upgrade to latest clean."""
    if rem_slots <= 0:
        return []

    day = ctx.day
    dow = day % 7
    vk_map = ctx.version_keys
    vk_get = vk_map.get
    releases = ctx.releases
    yanked_map = ctx.yanked_releases
    frozen_today = ctx.frozen_deployments
    freezes_map = ctx.deployment_freezes

    if adv_by_pkg is None:
        adv_by_pkg = {}
        for adv in ctx.advisories.values():
            pk = (adv.ecosystem, adv.package)
            adv_by_pkg.setdefault(pk, []).append(adv)

    pkg_pop: dict[PackageKey, int] = {}
    for dep in ctx.deployments.values():
        for pk in dep.packages:
            pkg_pop[pk] = pkg_pop.get(pk, 0) + 1

    latest_clean: dict[PackageKey, Optional[tuple[VersionKey, str]]] = {}
    empty_advs: list[PlanAdvisory] = []

    plain_cands: list[tuple[float, str, str, str]] = []
    shared_groups: dict[PackageKey, list[object]] = {}

    for dep_id, dep in ctx.deployments.items():
        if dep_id in frozen_today or dow not in dep.windows:
            continue
        wait = _next_unfrozen_wait(day, dep.windows, freezes_map.get(dep_id))
        crit_w2 = float(dep.criticality * wait * wait)
        for pk, running_ver in dep.packages.items():
            eco, pkg = pk
            if (dep_id, eco, pkg) in chosen_triples:
                continue
            rels = releases.get(pk)
            if not rels or len(rels) < 2:
                continue
            clean_entry = latest_clean.get(pk, _MISSING)
            if clean_entry is _MISSING:
                clean_entry = _find_latest_clean_non_yanked(
                    pk, rels, yanked_map.get(pk), adv_by_pkg.get(pk, empty_advs), vk_map
                )
                latest_clean[pk] = clean_entry
            if clean_entry is None:
                continue
            clean_vk, clean_ver = clean_entry
            rv_k = vk_get((eco, running_ver))
            if rv_k is None:
                rv_k = parse_version(eco, running_ver)
            if clean_vk <= rv_k:
                continue
            activity = pkg_pop.get(pk, 1) + 2.0 * len(adv_by_pkg.get(pk, empty_advs))
            score = crit_w2 * activity
            if eco == "plain":
                plain_cands.append((-score, dep_id, pkg, clean_ver))
            else:
                grp = shared_groups.get(pk)
                if grp is None:
                    shared_groups[pk] = [score, clean_ver, clean_vk, [dep_id]]
                else:
                    grp[0] = grp[0] + score  # type: ignore[operator]
                    grp[3].append(dep_id)  # type: ignore[union-attr]

    ranked: list[tuple[float, int, str, str, str, str, Optional[VersionKey], Optional[list[str]]]] = []
    for neg_sc, dep_id, pkg, ver in plain_cands:
        ranked.append((neg_sc, 1, "plain", pkg, dep_id, ver, None, None))
    for (eco, pkg), grp in shared_groups.items():
        sc_sum: float = grp[0]  # type: ignore[assignment]
        c_ver: str = grp[1]  # type: ignore[assignment]
        c_vk: VersionKey = grp[2]  # type: ignore[assignment]
        d_ids: list[str] = sorted(grp[3])  # type: ignore[arg-type]
        if (eco, pkg, c_vk) in shared_slots:
            ranked.append((-1e30, 0, eco, pkg, "", c_ver, c_vk, d_ids))
        else:
            ranked.append((-sc_sum, 0, eco, pkg, "", c_ver, c_vk, d_ids))

    ranked.sort(key=lambda x: (x[0], x[1], x[2], x[3], x[4]))
    upgrades: list[PlannedUpgrade] = []
    used = 0
    for _, kind, eco, pkg, dep_id, ver, c_vk, d_ids in ranked:
        if kind == 1:
            if used >= rem_slots:
                continue
            triple = (dep_id, eco, pkg)
            if triple in chosen_triples:
                continue
            chosen_triples.add(triple)
            used += 1
            upgrades.append(PlannedUpgrade(dep_id, eco, pkg, ver))
        else:
            assert c_vk is not None and d_ids is not None
            slot_key = (eco, pkg, c_vk)
            is_free = slot_key in shared_slots
            if not is_free and used >= rem_slots:
                continue
            added_any = False
            for did in d_ids:
                triple = (did, eco, pkg)
                if triple in chosen_triples:
                    continue
                chosen_triples.add(triple)
                upgrades.append(PlannedUpgrade(did, eco, pkg, ver))
                added_any = True
            if added_any and not is_free:
                shared_slots.add(slot_key)
                used += 1
        if used >= rem_slots:
            break
    return upgrades


def _piggyback_chosen_shared_slots(
    ctx: PlanningContext,
    chosen_triples: set[tuple[str, str, str]],
    shared_slots: set[tuple[str, str, VersionKey]],
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str],
    adv_by_pkg: dict[PackageKey, list[PlanAdvisory]],
    exp_by_dep_pkg: dict[tuple[str, str, str], list[PlanExposure]],
) -> list[PlannedUpgrade]:
    """Attach zero-slot-cost eligible deployments to already-selected non-plain shared slots."""
    if not shared_slots:
        return []

    day = ctx.day
    dow = day % 7
    vk_map = ctx.version_keys
    vk_get = vk_map.get
    frozen_today = ctx.frozen_deployments
    advisories = ctx.advisories
    empty_advs: list[PlanAdvisory] = []

    slots_by_pkg: dict[PackageKey, list[tuple[VersionKey, str, bool]]] = {}
    for eco, pkg, tgt_vk in sorted(shared_slots, key=lambda x: (x[0], x[1], x[2]), reverse=True):
        pk = (eco, pkg)
        ver_str = shared_slot_ver_str[(eco, pkg, tgt_vk)]
        advs = adv_by_pkg.get(pk, empty_advs)
        is_clean = not advs or not _is_version_affected(tgt_vk, advs)
        slots_by_pkg.setdefault(pk, []).append((tgt_vk, ver_str, is_clean))

    extra: list[PlannedUpgrade] = []
    for dep_id in sorted(ctx.deployments):
        if dep_id in frozen_today:
            continue
        dep = ctx.deployments[dep_id]
        if dow not in dep.windows:
            continue
        for pk, running_ver in dep.packages.items():
            cand_list = slots_by_pkg.get(pk)
            if not cand_list:
                continue
            eco, pkg = pk
            triple = (dep_id, eco, pkg)
            if triple in chosen_triples:
                continue
            rv_k = vk_get((eco, running_ver))
            if rv_k is None:
                rv_k = parse_version(eco, running_ver)

            chosen_ver: Optional[str] = None
            for tgt_vk, ver_str, is_clean in cand_list:
                if is_clean and tgt_vk > rv_k:
                    chosen_ver = ver_str
                    break
            if chosen_ver is None:
                open_exps = exp_by_dep_pkg.get(triple)
                if open_exps:
                    for tgt_vk, ver_str, is_clean in cand_list:
                        if is_clean or tgt_vk <= rv_k:
                            continue
                        for exp in open_exps:
                            adv = advisories[exp.advisory_id]
                            if not _is_version_affected(tgt_vk, [adv]):
                                chosen_ver = ver_str
                                break
                        if chosen_ver is not None:
                            break
            if chosen_ver is not None:
                chosen_triples.add(triple)
                extra.append(PlannedUpgrade(dep_id, eco, pkg, chosen_ver))

    return extra


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build an optimized, deterministic Stage-2 patch plan for `ctx.day`."""
    slots = ctx.slots
    if slots <= 0:
        return []

    if not ctx.open_exposures:
        upgrades = _fill_proactive_spare_slots(ctx, slots, set(), set())
        upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
        return upgrades

    day = ctx.day
    dow = day % 7
    deployments = ctx.deployments
    advisories = ctx.advisories
    releases = ctx.releases
    vk_map = ctx.version_keys
    vk_get = vk_map.get
    yanked_map = ctx.yanked_releases
    frozen_today = ctx.frozen_deployments
    freezes_map = ctx.deployment_freezes

    eff_h = _DEFAULT_HORIZON if slots <= 80 else max(7, min(_DEFAULT_HORIZON, 1120 // slots))
    eval_h, pref_base, pref_haz, ub_b, ub_h, b_end, h_end, b_end5, h_end5 = _HORIZON_TABLES[eff_h]

    # 1. Single-pass advisory grouping & scalar + fixed-point weight precomputation
    adv_by_pkg: dict[PackageKey, list[PlanAdvisory]] = {}
    adv_w: dict[str, tuple[float, float, float, float, int, int]] = {}
    exp_fn = math.exp
    fp_scale = _FP_SCALE

    for aid, adv in advisories.items():
        pk = (adv.ecosystem, adv.package)
        ab = adv_by_pkg.get(pk)
        if ab is None:
            adv_by_pkg[pk] = [adv]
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

    # 2. Clean-tip shortcut per released (ecosystem, package), skipping yanked releases
    pkg_tip_clean: dict[PackageKey, tuple[VersionKey, str]] = {}
    for pk, rels in releases.items():
        if not rels:
            continue
        yanked = yanked_map.get(pk)
        last_ver: Optional[str] = None
        for ri in range(len(rels) - 1, -1, -1):
            v = rels[ri]
            if yanked is None or v not in yanked:
                last_ver = v
                break
        if last_ver is None:
            continue
        eco = pk[0]
        vk_last = vk_get((eco, last_ver))
        if vk_last is None:
            vk_last = parse_version(eco, last_ver)
        advs = adv_by_pkg.get(pk)
        if not advs or not _is_version_affected(vk_last, advs):
            pkg_tip_clean[pk] = (vk_last, last_ver)

    # 3. Single pass over open_exposures
    dep_clean: dict[str, dict[PackageKey, Optional[list[object]]]] = {}
    dep_partial: dict[str, dict[PackageKey, list[PlanExposure]]] = {}
    exp_by_dep_pkg: dict[tuple[str, str, str], list[PlanExposure]] = {}
    pkg_tip_get = pkg_tip_clean.get
    dep_clean_get = dep_clean.get
    dep_partial_get = dep_partial.get
    missing = _MISSING
    day_m1 = day - 1

    for exp in ctx.open_exposures:
        dep_id = exp.deployment_id
        eco = exp.ecosystem
        pkg = exp.package
        pk = (eco, pkg)
        triple = (dep_id, eco, pkg)
        eb = exp_by_dep_pkg.get(triple)
        if eb is None:
            exp_by_dep_pkg[triple] = [exp]
        else:
            eb.append(exp)

        tip = pkg_tip_get(pk)
        if tip is not None:
            pmap = dep_clean_get(dep_id)
            if pmap is None:
                running_ver = deployments[dep_id].packages.get(pk)
                if running_ver is None:
                    dep_clean[dep_id] = {pk: None}
                    continue
                rv_k = vk_get((eco, running_ver))
                if rv_k is None:
                    rv_k = parse_version(eco, running_ver)
                if rv_k >= tip[0]:
                    dep_clean[dep_id] = {pk: None}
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
                dep_clean[dep_id] = {pk: [v0_i, [exp]]}
            else:
                entry = pmap.get(pk, missing)
                if entry is missing:
                    running_ver = deployments[dep_id].packages.get(pk)
                    if running_ver is None:
                        pmap[pk] = None
                        continue
                    rv_k = vk_get((eco, running_ver))
                    if rv_k is None:
                        rv_k = parse_version(eco, running_ver)
                    if rv_k >= tip[0]:
                        pmap[pk] = None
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
                    pmap[pk] = [v0_i, [exp]]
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
                dep_partial[dep_id] = {pk: [exp]}
            else:
                bucket = pmap_p.get(pk)
                if bucket is None:
                    pmap_p[pk] = [exp]
                else:
                    bucket.append(exp)

    # Lazy exact non-yanked bitmask analyzer for non-clean-tip packages only
    pkg_full_info: dict[
        PackageKey,
        Optional[
            tuple[
                list[VersionKey],
                list[str],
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

    def _get_pkg_full(pk: PackageKey):
        info = pkg_full_info.get(pk, missing)
        if info is not missing:
            return info
        rels = releases.get(pk)
        if not rels:
            pkg_full_info[pk] = None
            return None
        yanked = yanked_map.get(pk)
        avail_rels = [v for v in rels if yanked is None or v not in yanked]
        if not avail_rels:
            pkg_full_info[pk] = None
            return None
        eco = pk[0]
        n_rels = len(avail_rels)
        rkeys = [
            vk_map[(eco, v)] if (eco, v) in vk_map else parse_version(eco, v)
            for v in avail_rels
        ]
        advs = adv_by_pkg.get(pk)
        if not advs:
            info = (rkeys, avail_rels, n_rels - 1, [(n_rels - 1, 0)], {}, [], {0: 0})
            pkg_full_info[pk] = info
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
                lo = 0 if rng.introduced is None else bisect_left(rkeys, rng.introduced)
                hi = n_rels if rng.fixed is None else bisect_left(rkeys, rng.fixed)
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
        info = (rkeys, avail_rels, clean_ri, last_masks_desc, pbits, reg_meta, {0: 0})
        pkg_full_info[pk] = info
        return info

    def _eval_partial_dep(
        dep_id: str,
        pmap: dict[PackageKey, list[PlanExposure]],
        out_jobs: list[tuple[int, str, str, str, str, VersionKey, int, list[PlanExposure]]],
    ) -> None:
        dep = deployments[dep_id]
        dep_pkgs_get = dep.packages.get
        crit = dep.criticality
        out_append = out_jobs.append
        for pk, exps in pmap.items():
            running_ver = dep_pkgs_get(pk)
            if running_ver is None:
                continue
            info = _get_pkg_full(pk)
            if info is None:
                continue
            eco, pkg = pk
            rkeys, avail_rels, clean_ri, last_masks_desc, pbits, reg_meta, reg_sum_cache = info
            rv_k = vk_get((eco, running_ver))
            if rv_k is None:
                rv_k = parse_version(eco, running_ver)
            start_idx = bisect_right(rkeys, rv_k)
            if start_idx >= len(rkeys):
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
                out_append(
                    (
                        -(crit * raw_ub_i),
                        dep_id,
                        eco,
                        pkg,
                        avail_rels[clean_ri],
                        rkeys[clean_ri],
                        0,
                        exps,
                    )
                )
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
                    (
                        -(crit * best_raw_ub_i),
                        dep_id,
                        eco,
                        pkg,
                        avail_rels[best_ri],
                        rkeys[best_ri],
                        best_m,
                        exps,
                    )
                )

    # 4. Collect eligible-today closable jobs first; short-circuit when total slot cost <= slots
    today_jobs: list[tuple[int, str, str, str, str, VersionKey, int, list[PlanExposure]]] = []
    today_append = today_jobs.append

    for dep_id, pmap in dep_clean.items():
        if dep_id in frozen_today:
            continue
        dep = deployments[dep_id]
        if dow not in dep.windows:
            continue
        crit = dep.criticality
        for pk, entry in pmap.items():
            if entry is not None:
                tip_vk, tip_ver = pkg_tip_clean[pk]
                today_append(
                    (
                        -(crit * entry[0]),  # type: ignore[operator]
                        dep_id,
                        pk[0],
                        pk[1],
                        tip_ver,
                        tip_vk,
                        0,
                        entry[1],  # type: ignore[arg-type]
                    )
                )

    for dep_id, pmap in dep_partial.items():
        if dep_id not in frozen_today and dow in deployments[dep_id].windows:
            _eval_partial_dep(dep_id, pmap, today_jobs)

    today_plain_count = 0
    today_shared_slots: set[tuple[str, str, VersionKey]] = set()
    for _, _, eco, pkg, _, tgt_vk, _, _ in today_jobs:
        if eco == "plain":
            today_plain_count += 1
        else:
            today_shared_slots.add((eco, pkg, tgt_vk))
    today_slots_needed = today_plain_count + len(today_shared_slots)

    selected_upgrades: list[PlannedUpgrade] = []
    chosen_triples: set[tuple[str, str, str]] = set()
    chosen_shared_slots: set[tuple[str, str, VersionKey]] = set()
    shared_slot_ver_str: dict[tuple[str, str, VersionKey], str] = {}

    if today_slots_needed <= slots:
        today_jobs.sort(key=lambda j: (j[1], j[2], j[3]))
        for _, dep_id, eco, pkg, ver, tgt_vk, _, _ in today_jobs:
            chosen_triples.add((dep_id, eco, pkg))
            if eco != "plain":
                sk = (eco, pkg, tgt_vk)
                chosen_shared_slots.add(sk)
                shared_slot_ver_str[sk] = ver
            selected_upgrades.append(PlannedUpgrade(dep_id, eco, pkg, ver))

        selected_upgrades.extend(
            _piggyback_chosen_shared_slots(
                ctx,
                chosen_triples,
                chosen_shared_slots,
                shared_slot_ver_str,
                adv_by_pkg,
                exp_by_dep_pkg,
            )
        )
        rem = slots - today_slots_needed
        if rem > 0:
            selected_upgrades.extend(
                _fill_proactive_spare_slots(
                    ctx, rem, chosen_triples, chosen_shared_slots, adv_by_pkg
                )
            )
        selected_upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
        return selected_upgrades

    # 5. Contended day: gather out-of-window / frozen-today closable jobs to price future days
    all_jobs = list(today_jobs)
    all_append = all_jobs.append

    for dep_id, pmap in dep_clean.items():
        dep = deployments[dep_id]
        if dep_id not in frozen_today and dow in dep.windows:
            continue
        crit = dep.criticality
        for pk, entry in pmap.items():
            if entry is not None:
                tip_vk, tip_ver = pkg_tip_clean[pk]
                all_append(
                    (
                        -(crit * entry[0]),  # type: ignore[operator]
                        dep_id,
                        pk[0],
                        pk[1],
                        tip_ver,
                        tip_vk,
                        0,
                        entry[1],  # type: ignore[arg-type]
                    )
                )

    for dep_id, pmap in dep_partial.items():
        if dep_id in frozen_today or dow not in deployments[dep_id].windows:
            _eval_partial_dep(dep_id, pmap, all_jobs)

    fut_cap = max(1, int(round(slots * _FUTURE_CAP_FACTOR)))
    cap = [slots] + [fut_cap] * (eff_h - 1)

    plain_raw = [j for j in all_jobs if j[2] == "plain"]
    shared_raw = [j for j in all_jobs if j[2] != "plain"]

    # Keep enough future plain jobs even on low-slot days while capping extreme stress backlogs
    max_keep_plain = min(max(sum(cap) + 4 * slots, 500), 900)
    if len(plain_raw) > max_keep_plain:
        plain_raw.sort(key=lambda x: (x[0], x[1], x[3]))
        kept_plain = plain_raw[:max_keep_plain]
        in_win_kept = 0
        for x in kept_plain:
            did = x[1]
            if did not in frozen_today and dow in deployments[did].windows:
                in_win_kept += 1
        if in_win_kept < slots:
            need = slots - in_win_kept
            for x in plain_raw[max_keep_plain:]:
                did = x[1]
                if did not in frozen_today and dow in deployments[did].windows:
                    kept_plain.append(x)
                    need -= 1
                    if need == 0:
                        break
        plain_raw = kept_plain
    plain_raw.sort(key=lambda x: (x[1], x[3]))
    shared_raw.sort(key=lambda x: (x[1], x[2], x[3]))

    # 6. Build exact freeze-aware allowed days and O(1)-collapsed savings curves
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
            if ((dow + t) % 7) in windows and not _is_day_frozen(day + t, intervals)
        ]
        dep_allowed_cache[dep_id] = al
        return al

    inv_fp = _INV_FP_SCALE

    def _build_curve(
        neg_ub_i: int,
        dep_id: str,
        pk: PackageKey,
        best_m: int,
        exps: list[PlanExposure],
        allowed: list[int],
    ) -> list[tuple[int, float]]:
        if not allowed:
            return []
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
            info = _get_pkg_full(pk)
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
        return al_sv

    plain_meta: list[tuple[str, str, str]] = []
    plain_al_sv: list[list[tuple[int, float]]] = []
    plain_on_day: list[list[tuple[int, float]]] = [[] for _ in range(eff_h)]

    for neg_ub_i, dep_id, _eco, pkg, tgt_ver, _tgt_vk, best_m, exps in plain_raw:
        allowed = _get_allowed_days(dep_id)
        if not allowed:
            continue
        al_sv = _build_curve(neg_ub_i, dep_id, ("plain", pkg), best_m, exps, allowed)
        p_idx = len(plain_meta)
        plain_meta.append((dep_id, pkg, tgt_ver))
        plain_al_sv.append(al_sv)
        for t, sv in al_sv:
            plain_on_day[t].append((p_idx, sv))

    bundle_index: dict[tuple[str, str, VersionKey], int] = {}
    bundle_meta: list[tuple[str, str, str, VersionKey]] = []
    bundle_day0_deps: list[list[str]] = []
    bundles_data: list[tuple[list[list[tuple[int, float]]], dict[int, list[tuple[int, float]]]]] = []

    for neg_ub_i, dep_id, eco, pkg, tgt_ver, tgt_vk, best_m, exps in shared_raw:
        allowed = _get_allowed_days(dep_id)
        if not allowed:
            continue
        al_sv = _build_curve(neg_ub_i, dep_id, (eco, pkg), best_m, exps, allowed)
        bkey = (eco, pkg, tgt_vk)
        bi = bundle_index.get(bkey)
        if bi is None:
            bi = len(bundle_meta)
            bundle_index[bkey] = bi
            bundle_meta.append((eco, pkg, tgt_ver, tgt_vk))
            bundle_day0_deps.append([])
            bundles_data.append(([], {}))
        m_curves, d_mems = bundles_data[bi]
        mi = len(m_curves)
        m_curves.append(al_sv)
        for t, sv in al_sv:
            if t == 0:
                bundle_day0_deps[bi].append(dep_id)
            dm = d_mems.get(t)
            if dm is None:
                d_mems[t] = [(mi, sv)]
            else:
                dm.append((mi, sv))

    bundles_on_day: list[list[int]] = [[] for _ in range(eff_h)]
    for bi, (_, d_mems) in enumerate(bundles_data):
        for t in d_mems:
            bundles_on_day[t].append(bi)

    dual_iters = _DUAL_ITERS if len(plain_meta) <= 650 else 6
    pi = _solve_unified_walrasian_dual(
        plain_al_sv=plain_al_sv,
        plain_on_day=plain_on_day,
        bundles=bundles_data,
        bundles_on_day=bundles_on_day,
        cap=cap,
        iters=dual_iters,
    )

    # 7. Exact Day-0 marginal willingness-to-pay ranking across plain jobs and shared bundles
    day0_ranked: list[tuple[float, int, str, str, str, str, int]] = []
    d0_append = day0_ranked.append

    for p_idx, s_0 in plain_on_day[0]:
        dep_id, pkg, ver = plain_meta[p_idx]
        best_alt = 0.0
        for s, sv_k in plain_al_sv[p_idx]:
            if s != 0:
                v = sv_k - pi[s]
                if v > best_alt:
                    best_alt = v
        d0_append((-(s_0 - best_alt), 1, "plain", pkg, dep_id, ver, -1))

    for bi in bundles_on_day[0]:
        eco, pkg, ver, _tgt_vk = bundle_meta[bi]
        m_curves, d_mems = bundles_data[bi]
        v_with, _ = _solve_bundle_fl(m_curves, d_mems, pi, forced_in=0, do_drop=True)
        v_without, _ = _solve_bundle_fl(m_curves, d_mems, pi, forced_out=0, do_drop=True)
        bid0 = v_with - v_without
        d0_append((-bid0, 0, eco, pkg, "", ver, bi))

    day0_ranked.sort()

    slots_used = 0
    for _, kind, eco, pkg, dep_id, ver, idx_ref in day0_ranked:
        if slots_used >= slots:
            break
        if kind == 1:
            triple = (dep_id, "plain", pkg)
            if triple in chosen_triples:
                continue
            chosen_triples.add(triple)
            slots_used += 1
            selected_upgrades.append(PlannedUpgrade(dep_id, "plain", pkg, ver))
        else:
            _, _, _, tgt_vk = bundle_meta[idx_ref]
            sk = (eco, pkg, tgt_vk)
            added_any = False
            for did in bundle_day0_deps[idx_ref]:
                triple = (did, eco, pkg)
                if triple in chosen_triples:
                    continue
                chosen_triples.add(triple)
                selected_upgrades.append(PlannedUpgrade(did, eco, pkg, ver))
                added_any = True
            if added_any and sk not in chosen_shared_slots:
                chosen_shared_slots.add(sk)
                shared_slot_ver_str[sk] = ver
                slots_used += 1

    # 8. Zero-cost piggybacking onto all chosen shared slots
    selected_upgrades.extend(
        _piggyback_chosen_shared_slots(
            ctx,
            chosen_triples,
            chosen_shared_slots,
            shared_slot_ver_str,
            adv_by_pkg,
            exp_by_dep_pkg,
        )
    )

    # 9. Rule-4 safety guarantee + spare-slot proactive hygiene if any slot remained unused
    if slots_used < slots:
        for _, dep_id, eco, pkg, ver, tgt_vk, _, _ in sorted(
            today_jobs, key=lambda j: (j[0], j[1], j[2], j[3])
        ):
            if slots_used >= slots:
                break
            triple = (dep_id, eco, pkg)
            if triple in chosen_triples:
                continue
            if eco == "plain":
                chosen_triples.add(triple)
                slots_used += 1
                selected_upgrades.append(PlannedUpgrade(dep_id, eco, pkg, ver))
            else:
                sk = (eco, pkg, tgt_vk)
                chosen_triples.add(triple)
                if sk not in chosen_shared_slots:
                    chosen_shared_slots.add(sk)
                    shared_slot_ver_str[sk] = ver
                    slots_used += 1
                selected_upgrades.append(PlannedUpgrade(dep_id, eco, pkg, ver))
        if slots_used < slots:
            selected_upgrades.extend(
                _fill_proactive_spare_slots(
                    ctx, slots - slots_used, chosen_triples, chosen_shared_slots, adv_by_pkg
                )
            )

    selected_upgrades.sort(key=lambda u: (u.deployment_id, u.ecosystem, u.package))
    return selected_upgrades
