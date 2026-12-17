"""Multi-day expected risk modeling and weighted multi-slot Walrasian dual scheduler.

Generalizes Stage-2's single-slot facility-location + Walrasian dual scheduler to
Stage-3 multi-package dependency bundles (`slot_cost >= 1`), supporting:
- Exact future maintenance windows combined with future deployment freeze intervals.
- Two-basis Bayesian exponential exploitation survival (`likelihood` + `published_day`)
  and 5x SLA overdue cliff curves across multi-exposure bundle closures.
- Multi-slot shared-bundle facility location (`cost = k * pi[t]` across all eligible
  deployments sharing the same `(ecosystem, package, VersionKey)` bundle).
- Weighted market-clearing shadow prices `pi[0..H-1]` over plain actions (cost `k >= 1`)
  and shared-slot bundles (cost `k >= 1`).
"""

from __future__ import annotations

import math
from typing import Optional

from app.models import PackageKey, VersionKey, fix_by_offset
from app.planner.bundles import ReleaseCatalog, is_version_affected, resolve_vk
from app.planner.stage4_signals import ExecutionPriors
from app.planner_contract import PlanAdvisory, PlanDeployment, PlanExposure, PlanningContext

DEFAULT_HORIZON = 15
TAIL_DAYS = 35
STEP_DISCOUNT = 0.985
TAIL_GAMMA = 0.97
FUTURE_CAP_FACTOR = 0.90
EXPLOIT_TAU = 10.0
INV_TAU = 1.0 / EXPLOIT_TAU
DUAL_ITERS = 8

FP_SCALE = 1048576.0
INV_FP_SCALE = 1.0 / FP_SCALE


def _build_horizon_tables(
    eff_h: int,
    tail_days: int = TAIL_DAYS,
    step_disc: float = STEP_DISCOUNT,
    tail_gamma: float = TAIL_GAMMA,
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
    eval_h = eff_h + tail_days
    decay = math.exp(-INV_TAU)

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


HORIZON_TABLES = {h: _build_horizon_tables(h) for h in range(7, DEFAULT_HORIZON + 1)}


def is_day_frozen(d: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in intervals:
        if d < lo:
            return False
        if d <= hi:
            return True
    return False


def next_unfrozen_wait(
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
        if (dow + delta) % 7 in windows and not is_day_frozen(day + delta, intervals):
            return delta
    return 28


def compute_advisory_weights(
    day: int,
    advisories: dict[str, PlanAdvisory],
    eff_h: int,
) -> dict[str, tuple[float, float, float, float, int, int]]:
    """Precompute `(wb, wh, wb_fp, wh_fp, v0_overdue_fp, v0_far_fp)` for every advisory."""
    _, _, _, _, _, b_end, h_end, b_end5, h_end5 = HORIZON_TABLES[eff_h]
    adv_w: dict[str, tuple[float, float, float, float, int, int]] = {}
    exp_fn = math.exp
    fp_scale = FP_SCALE

    for aid, adv in advisories.items():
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
            s_age = exp_fn(-age * INV_TAU) if age > 0 else 1.0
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
    return adv_w


def _accepted_exp_savings(
    k0: int,
    kov: int,
    wb: float,
    wh: float,
    eval_h: int,
    pref_base: tuple[float, ...],
    pref_haz: tuple[float, ...],
    b_end: float,
    h_end: float,
) -> float:
    """Exact discounted risk saved on days `[k0, eval_h)` with 5x overdue cliff at `kov`."""
    if k0 >= eval_h:
        return 0.0
    if kov <= k0:
        return 5.0 * (wb * (b_end - pref_base[k0]) + wh * (h_end - pref_haz[k0]))
    if kov >= eval_h:
        return wb * (b_end - pref_base[k0]) + wh * (h_end - pref_haz[k0])
    b_1x = pref_base[kov] - pref_base[k0]
    h_1x = pref_haz[kov] - pref_haz[k0]
    b_5x = b_end - pref_base[kov]
    h_5x = h_end - pref_haz[kov]
    return wb * (b_1x + 5.0 * b_5x) + wh * (h_1x + 5.0 * h_5x)


def build_bundle_curve(
    *,
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    bundle: dict[PackageKey, str],
    dep_exps_by_pkg: dict[PackageKey, list[PlanExposure]],
    allowed: list[int],
    eff_h: int,
    adv_w: dict[str, tuple[float, float, float, float, int, int]],
    priors: Optional[ExecutionPriors] = None,
) -> tuple[float, list[tuple[int, float]], float]:
    """Compute `(day0_ub, [(t, sv_t), ...], p_any_open)` savings curve for executing `bundle` on `dep`.

    Credits every open exposure closed by any package in `bundle` weighted by its exact
    per-advisory pending-late-scan probability `p_still_open`, and subtracts expected
    risk of any new advisory opened by moving a package in `bundle` to a non-clean release:
    at `t == 0` weighted by per-advisory `p_new_0 = P(not already exposed and V_pre < tgt_vk)`,
    and at `t > 0` weighted by `min(p_any_open, p_new_0)` for exact Step-5 Bellman consistency.
    `p_any_open` is `max(p_still_open)` over contributing closed exposures (or `1.0`).
    """
    if not allowed:
        return 0.0, [], 1.0

    eval_h, pref_base, pref_haz, ub_b, ub_h, b_end, h_end, _, _ = HORIZON_TABLES[eff_h]
    day = ctx.day
    day_m1 = day - 1
    advisories = ctx.advisories
    crit = float(dep.criticality)
    dep_id = dep.deployment_id
    team_id = dep.team_id
    check_late = priors is not None and priors.has_unconfirmed_dep(dep_id)

    ub_fp = 0
    day0_extra_pen_fp = 0
    slope_b = 0.0
    slope_h = 0.0
    cliffs: list[tuple[int, float, float, float]] = []
    accepted_terms: list[tuple[int, int, float, float]] = []
    non_clean_pkgs: list[tuple[PackageKey, VersionKey, set[str], bool]] = []
    p_any = 0.0
    has_contrib = False

    for pk, tgt_ver in bundle.items():
        open_exps = dep_exps_by_pkg.get(pk)
        pkg_has_unconf = check_late and priors.has_unconfirmed_pkg(dep_id, pk)  # type: ignore[union-attr]
        if catalog.is_clean(pk, tgt_ver):
            # Clean release closes EVERY open exposure on `pk` and opens ZERO new advisories!
            if open_exps:
                for exp in open_exps:
                    aid = exp.advisory_id
                    wb, wh, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[aid]
                    kov = exp.fix_by - day_m1
                    acc_until = exp.accepted_until
                    if acc_until is not None and acc_until >= day:
                        a_end = acc_until - day + 1
                        if a_end < eval_h:
                            if pkg_has_unconf:
                                p_open = priors.get_adv_still_open(dep_id, team_id, pk, advisories[aid])  # type: ignore[union-attr]
                            else:
                                p_open = 1.0
                            if check_late:
                                has_contrib = True
                                if p_open > p_any:
                                    p_any = p_open
                            accepted_terms.append((a_end, kov, p_open * wb, p_open * wh))
                        continue
                    if pkg_has_unconf:
                        p_open = priors.get_adv_still_open(dep_id, team_id, pk, advisories[aid])  # type: ignore[union-attr]
                    else:
                        p_open = 1.0
                    if check_late:
                        has_contrib = True
                        if p_open > p_any:
                            p_any = p_open
                    if p_open >= 0.999999:
                        if kov <= 0:
                            ub_fp += v0_ov_i
                            slope_b += 5.0 * wb
                            slope_h += 5.0 * wh
                        elif kov >= eval_h:
                            ub_fp += v0_far_i
                            slope_b += wb
                            slope_h += wh
                        else:
                            ub_fp += int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                            slope_b += wb
                            slope_h += wh
                            if kov < eff_h:
                                wb4 = 4.0 * wb
                                wh4 = 4.0 * wh
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
                    else:
                        wb_p = p_open * wb
                        wh_p = p_open * wh
                        if kov <= 0:
                            ub_fp += int(p_open * v0_ov_i + 0.5)
                            slope_b += 5.0 * wb_p
                            slope_h += 5.0 * wh_p
                        elif kov >= eval_h:
                            ub_fp += int(p_open * v0_far_i + 0.5)
                            slope_b += wb_p
                            slope_h += wh_p
                        else:
                            ub_fp += int(p_open * (wb_s * ub_b[kov] + wh_s * ub_h[kov]) + 0.5)
                            slope_b += wb_p
                            slope_h += wh_p
                            if kov < eff_h:
                                wb4 = 4.0 * wb_p
                                wh4 = 4.0 * wh_p
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
            continue

        eco = pk[0]
        tgt_vk = resolve_vk(ctx, eco, tgt_ver)
        open_aids: set[str] = set()

        if open_exps:
            for exp in open_exps:
                aid = exp.advisory_id
                open_aids.add(aid)
                adv = advisories[aid]
                if not is_version_affected(tgt_vk, [adv]):
                    wb, wh, wb_s, wh_s, v0_ov_i, v0_far_i = adv_w[aid]
                    kov = exp.fix_by - day_m1
                    acc_until = exp.accepted_until
                    if acc_until is not None and acc_until >= day:
                        a_end = acc_until - day + 1
                        if a_end < eval_h:
                            if pkg_has_unconf:
                                p_open = priors.get_adv_still_open(dep_id, team_id, pk, adv)  # type: ignore[union-attr]
                            else:
                                p_open = 1.0
                            if check_late:
                                has_contrib = True
                                if p_open > p_any:
                                    p_any = p_open
                            accepted_terms.append((a_end, kov, p_open * wb, p_open * wh))
                        continue
                    if pkg_has_unconf:
                        p_open = priors.get_adv_still_open(dep_id, team_id, pk, adv)  # type: ignore[union-attr]
                    else:
                        p_open = 1.0
                    if check_late:
                        has_contrib = True
                        if p_open > p_any:
                            p_any = p_open
                    if p_open >= 0.999999:
                        if kov <= 0:
                            ub_fp += v0_ov_i
                            slope_b += 5.0 * wb
                            slope_h += 5.0 * wh
                        elif kov >= eval_h:
                            ub_fp += v0_far_i
                            slope_b += wb
                            slope_h += wh
                        else:
                            ub_fp += int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                            slope_b += wb
                            slope_h += wh
                            if kov < eff_h:
                                wb4 = 4.0 * wb
                                wh4 = 4.0 * wh
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
                    else:
                        wb_p = p_open * wb
                        wh_p = p_open * wh
                        if kov <= 0:
                            ub_fp += int(p_open * v0_ov_i + 0.5)
                            slope_b += 5.0 * wb_p
                            slope_h += 5.0 * wh_p
                        elif kov >= eval_h:
                            ub_fp += int(p_open * v0_far_i + 0.5)
                            slope_b += wb_p
                            slope_h += wh_p
                        else:
                            ub_fp += int(p_open * (wb_s * ub_b[kov] + wh_s * ub_h[kov]) + 0.5)
                            slope_b += wb_p
                            slope_h += wh_p
                            if kov < eff_h:
                                wb4 = 4.0 * wb_p
                                wh4 = 4.0 * wh_p
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))

        non_clean_pkgs.append((pk, tgt_vk, open_aids, pkg_has_unconf))

    p_any_eff = p_any if (check_late and has_contrib) else 1.0

    # Subtract newly introduced advisories on any non-clean package target:
    # - Day 0 (`t == 0`) executes before late scans arrive, so each newly introduced advisory
    #   incurs its exact per-advisory probability `p_new_0 = P(not already in adv.ranges and V_pre < tgt_vk)`.
    # - Future days (`t > 0`) execute only if at least one closed exposure is still open
    #   (probability `p_any_eff`, matching Step 5's `p_any * cost * pi[s]`), so their curve
    #   uses `p_new_fut = min(p_any_eff, p_new_0)`, and the Day-0-only excess `(p_new_0 - p_new_fut)`
    #   is charged solely to Day 0 (`ub`).
    if non_clean_pkgs:
        for pk, tgt_vk, open_aids, pkg_has_unconf in non_clean_pkgs:
            pkg_advs = catalog.adv_by_pkg.get(pk)
            if not pkg_advs:
                continue
            for adv in pkg_advs:
                aid = adv.advisory_id
                if aid in open_aids:
                    continue
                if is_version_affected(tgt_vk, [adv]):
                    wb, wh, wb_s, wh_s, _, v0_far_i = adv_w[aid]
                    kov = fix_by_offset(adv.severity) + 1
                    if pkg_has_unconf:
                        p_new_0 = priors.get_adv_newly_introduced(dep_id, team_id, pk, adv, tgt_vk)  # type: ignore[union-attr]
                    else:
                        p_new_0 = 1.0
                    p_new_fut = p_any_eff if p_any_eff < p_new_0 else p_new_0

                    if p_new_fut >= 0.999999:
                        if kov >= eval_h:
                            ub_fp -= v0_far_i
                            slope_b -= wb
                            slope_h -= wh
                        else:
                            ub_fp -= int(wb_s * ub_b[kov] + wh_s * ub_h[kov] + 0.5)
                            slope_b -= wb
                            slope_h -= wh
                            if kov < eff_h:
                                wb4 = -4.0 * wb
                                wh4 = -4.0 * wh
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))
                    else:
                        wb_p = p_new_fut * wb
                        wh_p = p_new_fut * wh
                        if kov >= eval_h:
                            sub_fut = int(p_new_fut * v0_far_i + 0.5)
                            ub_fp -= sub_fut
                            slope_b -= wb_p
                            slope_h -= wh_p
                            if p_new_0 > p_new_fut + 1e-9:
                                sub_0 = v0_far_i if p_new_0 >= 0.999999 else int(p_new_0 * v0_far_i + 0.5)
                                day0_extra_pen_fp += sub_0 - sub_fut
                        else:
                            v0_raw = wb_s * ub_b[kov] + wh_s * ub_h[kov]
                            sub_fut = int(p_new_fut * v0_raw + 0.5)
                            ub_fp -= sub_fut
                            slope_b -= wb_p
                            slope_h -= wh_p
                            if p_new_0 > p_new_fut + 1e-9:
                                sub_0 = int(v0_raw + 0.5) if p_new_0 >= 0.999999 else int(p_new_0 * v0_raw + 0.5)
                                day0_extra_pen_fp += sub_0 - sub_fut
                            if kov < eff_h:
                                wb4 = -4.0 * wb_p
                                wh4 = -4.0 * wh_p
                                cliffs.append((kov, wb4 * pref_base[kov] + wh4 * pref_haz[kov], wb4, wh4))

    ub_unacc = (dep.criticality * ub_fp) * INV_FP_SCALE
    ub = ub_unacc if day0_extra_pen_fp == 0 else (dep.criticality * (ub_fp - day0_extra_pen_fp)) * INV_FP_SCALE
    if accepted_terms:
        for a_end, kov, wb, wh in accepted_terms:
            ub += crit * _accepted_exp_savings(a_end, kov, wb, wh, eval_h, pref_base, pref_haz, b_end, h_end)

    c_slope_b = crit * slope_b
    c_slope_h = crit * slope_h
    al_sv: list[tuple[int, float]] = []
    al_append = al_sv.append

    if not cliffs and not accepted_terms:
        for t in allowed:
            s_val = ub if t == 0 else ub_unacc - c_slope_b * pref_base[t] - c_slope_h * pref_haz[t]
            al_append((t, s_val))
    else:
        c_cliffs = [(kov, crit * cc, crit * wb4, crit * wh4) for kov, cc, wb4, wh4 in cliffs] if cliffs else ()
        for t in allowed:
            if t == 0:
                s_val = ub
            else:
                bt = pref_base[t]
                ht = pref_haz[t]
                s_val = ub_unacc - c_slope_b * bt - c_slope_h * ht
                for kov, cc, wb4, wh4 in c_cliffs:
                    if kov <= t:
                        s_val += cc - wb4 * bt - wh4 * ht
                if accepted_terms:
                    for a_end, kov, wb, wh in accepted_terms:
                        k0 = t if t >= a_end else a_end
                        s_val += crit * _accepted_exp_savings(
                            k0, kov, wb, wh, eval_h, pref_base, pref_haz, b_end, h_end
                        )
            al_append((t, s_val))

    return ub, al_sv, p_any_eff


def solve_bundle_fl(
    member_curves: list[list[tuple[int, float]]],
    day_members: dict[int, list[tuple[int, float]]],
    pi: list[float],
    *,
    slot_cost: float = 1.0,
    forced_in: int = -1,
    forced_out: int = -1,
    do_drop: bool = True,
) -> tuple[float, list[int]]:
    """Solve multi-slot facility location over active horizon days for one shared bundle.

    Opening the bundle on day `d` costs `slot_cost * pi[d]`.
    `slot_cost * pi[forced_in]` is NOT subtracted so `val(forced_in=0) - val(forced_out=0)`
    equals the exact Day-0 total willingness-to-pay for this bundle.
    """
    n_mem = len(member_curves)
    if not day_members:
        return 0.0, []

    k_mult = float(slot_cost)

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
        net = val - k_mult * pi[only_d]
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
            gain = inc - k_mult * pi[d]
            if gain > best_gain:
                best_gain = gain
                best_d = d
        if best_d < 0:
            break
        open_set.add(best_d)
        total_cost += k_mult * pi[best_d]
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
                cost_d = k_mult * pi[d]
                if cost_d - loss_if_drop > 1e-9:
                    open_set.remove(d)
                    total_cost -= cost_d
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


def _weighted_clearing_price(weighted_bids: list[tuple[float, int]], capacity: int) -> float:
    """Compute exact market-clearing per-slot price for weighted `(bid_per_slot, slot_weight)` bids."""
    if capacity <= 0 or not weighted_bids:
        return 0.0
    total_w = 0
    for _, w in weighted_bids:
        total_w += w
    if total_w <= capacity:
        return 0.0

    weighted_bids.sort(reverse=True)
    cum = 0
    n = len(weighted_bids)
    for i in range(n):
        bid, w = weighted_bids[i]
        cum += w
        if cum >= capacity:
            if cum > capacity:
                # This multi-slot bundle straddles the capacity boundary
                return bid
            # cum == capacity exactly
            if i + 1 < n:
                return 0.5 * (bid + weighted_bids[i + 1][0])
            return bid
    return 0.0


def solve_unified_walrasian_dual(
    *,
    plain_al_sv: list[list[tuple[int, float]]],
    plain_on_day: list[list[tuple[int, float]]],
    plain_costs: list[int],
    bundles: list[tuple[list[list[tuple[int, float]]], dict[int, list[tuple[int, float]]]]],
    bundles_on_day: list[list[int]],
    bundle_costs: list[int],
    cap: list[int],
    iters: int,
) -> list[float]:
    """Compute market-clearing daily shadow prices `pi[0..H-1]` over multi-slot plain & shared actions."""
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

    bundle_open: list[set[int]] = [set() for _ in range(n_bundles)]
    last_it = iters - 1

    for it in range(iters):
        if it == 2 or it == 5:
            for bi in range(n_bundles):
                m_curves, d_mems = bundles[bi]
                _, open_days = solve_bundle_fl(
                    m_curves, d_mems, pi, slot_cost=bundle_costs[bi], do_drop=False
                )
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

            # Quick check if total slot demand on day t <= c_t
            max_demand = 0
            for idx, _ in p_day:
                max_demand += plain_costs[idx]
            for bi in b_day:
                max_demand += bundle_costs[bi]

            if max_demand <= c_t:
                for bi in b_day:
                    bundle_open[bi].add(t)
                if old_pi == 0.0:
                    continue
                new_pi = 0.0
            else:
                wbids: list[tuple[float, int]] = []
                for idx, s_t in p_day:
                    alt = b2_v[idx] if b1_d[idx] == t else b1_v[idx]
                    surplus = s_t - alt
                    if surplus > 0.0:
                        k_p = plain_costs[idx]
                        wbids.append((surplus / k_p, k_p))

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
                    k_b = bundle_costs[bi]
                    per_slot = inc / k_b
                    b_bids.append((bi, per_slot))
                    if per_slot > 0.0:
                        wbids.append((per_slot, k_b))

                new_pi = _weighted_clearing_price(wbids, c_t)

            upd = old_pi + damping * (new_pi - old_pi)
            delta = abs(upd - old_pi)

            if b_bids:
                for bi, per_slot in b_bids:
                    if per_slot > upd:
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
                    k_p = plain_costs[idx]
                    if b1_d[idx] == t:
                        v_new = s_t - k_p * upd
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
                                            v = sv_k - k_p * pi[s]
                                            if v > nv2:
                                                nv2 = v
                                                nd2 = s
                                    b2_v[idx] = nv2
                                    b2_d[idx] = nd2
                    elif b2_d[idx] == t:
                        al_sv = plain_al_sv[idx]
                        if len(al_sv) <= 2:
                            v_new = s_t - k_p * upd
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
                                    v = sv_k - k_p * pi[s]
                                    if v > nv2:
                                        nv2 = v
                                        nd2 = s
                            b2_v[idx] = nv2
                            b2_d[idx] = nd2
            else:
                for idx, s_t in p_day:
                    k_p = plain_costs[idx]
                    v_new = s_t - k_p * upd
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
