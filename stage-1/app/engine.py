"""Stage-1 optimized patch planning decision engine (§1, §9, §10, §11).

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, adhering
strictly to Stage-1 Rules 3 & 4, bit-for-bit determinism across input ordering,
non-mutation of `ctx`, and sub-400ms latency at maximum Stage-1 scale.

Algorithmic overview (grounded purely in Stage-1 domain rules):
1. Multi-advisory target version selection:
   Groups open exposures by `(deployment_id, package)` and evaluates every
   distinct advisory bitmask reachable via newer released versions, preferring
   the newest completely clean release (`mask == 0`, closing all open exposures
   and opening zero regressions) or the highest net-value newer release when no
   fully clean release exists yet.
2. Expected multi-day risk modeling:
   Combines exact SLA overdue step transitions (`5x` for `d > fix_by`), exact
   exploitation status (`10x` for `exploited_day <= d`), and a Bayesian
   exponential survival posterior from `likelihood` and `published_day` for
   not-yet-exploited advisories, using O(1) prefix-sum lookups per exposure.
3. Rolling-horizon Walrasian dual scheduler:
   Models fleet-wide maintenance window calendars over a two-week horizon
   (`H = 14` days plus a discounted continuation tail) and solves for
   market-clearing daily shadow prices via O(1)-incremental Gauss-Seidel
   coordinate ascent. Day-0 upgrades are selected by exact net surplus over
   their best future maintenance window opportunity.
4. Spare-slot proactive hygiene:
   Only after every closable in-window exposure is scheduled (Rule 4 satisfied),
   any remaining slots upgrade outdated packages on in-window deployments to
   their newest completely clean release, prioritized by criticality, window
   scarcity, and package activity.
"""

from __future__ import annotations

import bisect
import math
from typing import Optional

from app.models import VersionTuple, compute_fix_by, is_in_window, parse_version, version_in_ranges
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
_DUAL_ITERS = 12


def _version_tuple(ctx: PlanningContext, ver: str) -> VersionTuple:
    vt = ctx.version_tuples.get(ver)
    return vt if vt is not None else parse_version(ver)


def _next_window_wait(day: int, windows: frozenset[int]) -> int:
    """Return days (1..7) until the next maintenance window strictly after `day`."""
    dow = day % 7
    for delta in range(1, 8):
        if (dow + delta) % 7 in windows:
            return delta
    return 7


def _precompute_package_masks(
    ctx: PlanningContext,
    needed_pkgs: set[str],
) -> tuple[
    dict[str, list[PlanAdvisory]],
    dict[str, int],
    dict[str, list[int]],
    dict[str, list[VersionTuple]],
]:
    """Compute per-package sorted advisories, bit indices, release tuples, and vuln bitmasks."""
    adv_by_pkg: dict[str, list[PlanAdvisory]] = {}
    for adv in ctx.advisories.values():
        if adv.package in needed_pkgs:
            adv_by_pkg.setdefault(adv.package, []).append(adv)

    adv_bit: dict[str, int] = {}
    pkg_rel_masks: dict[str, list[int]] = {}
    pkg_rel_tuples: dict[str, list[VersionTuple]] = {}

    for pkg in needed_pkgs:
        rels = ctx.releases.get(pkg)
        if not rels:
            continue
        rtuples = [_version_tuple(ctx, v) for v in rels]
        pkg_rel_tuples[pkg] = rtuples
        advs = adv_by_pkg.get(pkg)
        if not advs:
            pkg_rel_masks[pkg] = [0] * len(rels)
            continue
        advs.sort(key=lambda a: a.advisory_id)
        masks = [0] * len(rels)
        for bit_idx, adv in enumerate(advs):
            adv_bit[adv.advisory_id] = bit_idx
            bit = 1 << bit_idx
            for rel_idx, rt in enumerate(rtuples):
                if version_in_ranges(rt, adv.ranges):
                    masks[rel_idx] |= bit
        pkg_rel_masks[pkg] = masks

    return adv_by_pkg, adv_bit, pkg_rel_masks, pkg_rel_tuples


def _precompute_advisory_prefixes(
    adv_by_pkg: dict[str, list[PlanAdvisory]],
    day: int,
    eval_h: int,
    k_disc: list[float],
) -> dict[str, list[float]]:
    """Precompute prefix sums of `k_disc[k] * E[exploit_mult(adv, day + k)]` per advisory."""
    adv_pref: dict[str, list[float]] = {}
    decay = math.exp(-1.0 / _EXPLOIT_TAU)

    for advs in adv_by_pkg.values():
        for adv in advs:
            pref = [0.0] * (eval_h + 1)
            if adv.exploited_day is not None and adv.exploited_day <= day:
                acc = 0.0
                for k in range(eval_h):
                    acc += 10.0 * k_disc[k]
                    pref[k + 1] = acc
            elif adv.likelihood <= 0:
                acc = 0.0
                for k in range(eval_h):
                    acc += k_disc[k]
                    pref[k + 1] = acc
            else:
                p = adv.likelihood / 1000.0
                age = max(0, day - adv.published_day)
                s_age = math.exp(-age / _EXPLOIT_TAU)
                p_still = p / ((1.0 - p) + p * s_age)
                acc = k_disc[0]
                pref[1] = acc
                s_cur = s_age
                for k in range(1, eval_h):
                    s_cur *= decay
                    q = p_still * (s_age - s_cur)
                    acc += (1.0 + 9.0 * q) * k_disc[k]
                    pref[k + 1] = acc
            adv_pref[adv.advisory_id] = pref

    return adv_pref


def _suffix_integral(pref: list[float], kov: int, start_t: int, eval_h: int) -> float:
    """Return O(1) expected discounted risk integral from `start_t` to `eval_h - 1`."""
    tot_end = pref[eval_h]
    if kov <= start_t:
        return 5.0 * (tot_end - pref[start_t])
    if kov >= eval_h:
        return tot_end - pref[start_t]
    return (pref[kov] - pref[start_t]) + 5.0 * (tot_end - pref[kov])


def _solve_walrasian_dual(
    *,
    job_allowed: list[list[int]],
    job_sav: list[list[float]],
    jobs_on_day: list[list[tuple[int, float]]],
    cap: list[int],
    iters: int,
) -> list[float]:
    """Compute market-clearing daily shadow prices `pi[0..H-1]` via incremental Gauss-Seidel."""
    h_days = len(cap)
    n_jobs = len(job_allowed)
    pi = [0.0] * h_days

    # Track per-job best (b1_v, b1_d) and second-best (b2_v) net surplus over allowed days + overflow (0.0)
    b1_v = [0.0] * n_jobs
    b1_d = [-1] * n_jobs
    b2_v = [0.0] * n_jobs
    for idx in range(n_jobs):
        al = job_allowed[idx]
        sv = job_sav[idx]
        v1 = 0.0
        d1 = -1
        v2 = 0.0
        for k in range(len(al)):
            v = sv[k]
            if v > v1:
                v2 = v1
                v1 = v
                d1 = al[k]
            elif v > v2:
                v2 = v
        b1_v[idx] = v1
        b1_d[idx] = d1
        b2_v[idx] = v2

    for it in range(iters):
        max_delta = 0.0
        damping = 1.0 if it == 0 else (0.75 if it < iters - 3 else 0.5)
        for t in range(h_days - 1, -1, -1):
            c_t = cap[t]
            j_day = jobs_on_day[t]
            bids: list[float] = []
            for idx, s_t in j_day:
                alt = b2_v[idx] if b1_d[idx] == t else b1_v[idx]
                bid = s_t - alt
                if bid > 0.0:
                    bids.append(bid)
            if len(bids) <= c_t:
                new_pi = 0.0
            else:
                bids.sort(reverse=True)
                new_pi = 0.5 * (bids[c_t - 1] + bids[c_t])

            old_pi = pi[t]
            upd = old_pi + damping * (new_pi - old_pi)
            delta = abs(upd - old_pi)
            if delta <= 1e-9:
                continue
            if delta > max_delta:
                max_delta = delta
            pi[t] = upd

            # Incrementally refresh (b1, b2) only for jobs whose windows include day t
            for idx, s_t in j_day:
                v_new = s_t - upd
                d1 = b1_d[idx]
                if d1 == t:
                    if v_new >= b2_v[idx]:
                        b1_v[idx] = v_new
                    else:
                        al = job_allowed[idx]
                        sv = job_sav[idx]
                        v1 = 0.0
                        nd1 = -1
                        v2 = 0.0
                        for k in range(len(al)):
                            s = al[k]
                            v = sv[k] - pi[s]
                            if v > v1:
                                v2 = v1
                                v1 = v
                                nd1 = s
                            elif v > v2:
                                v2 = v
                        b1_v[idx] = v1
                        b1_d[idx] = nd1
                        b2_v[idx] = v2
                else:
                    if v_new > b1_v[idx]:
                        b2_v[idx] = b1_v[idx]
                        b1_v[idx] = v_new
                        b1_d[idx] = t
                    elif v_new > b2_v[idx]:
                        b2_v[idx] = v_new
                    elif upd > old_pi and (s_t - old_pi) >= b2_v[idx] - 1e-9:
                        al = job_allowed[idx]
                        sv = job_sav[idx]
                        v1 = 0.0
                        nd1 = -1
                        v2 = 0.0
                        for k in range(len(al)):
                            s = al[k]
                            v = sv[k] - pi[s]
                            if v > v1:
                                v2 = v1
                                v1 = v
                                nd1 = s
                            elif v > v2:
                                v2 = v
                        b1_v[idx] = v1
                        b1_d[idx] = nd1
                        b2_v[idx] = v2

        if max_delta < 1e-2:
            break

    return pi


def _fill_proactive_spare_slots(
    ctx: PlanningContext,
    rem_slots: int,
    chosen_pairs: set[tuple[str, str]],
) -> list[PlannedUpgrade]:
    """Use leftover slots after all closable exposures to upgrade outdated packages to latest clean."""
    if rem_slots <= 0:
        return []

    day = ctx.day
    dow = day % 7

    adv_by_pkg: dict[str, list[PlanAdvisory]] = {}
    for adv in ctx.advisories.values():
        adv_by_pkg.setdefault(adv.package, []).append(adv)

    pkg_pop: dict[str, int] = {}
    for dep in ctx.deployments.values():
        for pkg in dep.packages:
            pkg_pop[pkg] = pkg_pop.get(pkg, 0) + 1

    latest_clean: dict[str, Optional[tuple[VersionTuple, str]]] = {}
    candidates: list[tuple[float, str, str, str]] = []

    for dep_id, dep in ctx.deployments.items():
        if dow not in dep.windows:
            continue
        wait = _next_window_wait(day, dep.windows)
        crit = dep.criticality
        for pkg, running_ver in dep.packages.items():
            if (dep_id, pkg) in chosen_pairs:
                continue
            rels = ctx.releases.get(pkg)
            if not rels or len(rels) < 2:
                continue
            if pkg not in latest_clean:
                advs = adv_by_pkg.get(pkg, ())
                found: Optional[tuple[VersionTuple, str]] = None
                for ri in range(len(rels) - 1, -1, -1):
                    ver = rels[ri]
                    rt = _version_tuple(ctx, ver)
                    if not any(version_in_ranges(rt, a.ranges) for a in advs):
                        found = (rt, ver)
                        break
                latest_clean[pkg] = found
            clean_entry = latest_clean[pkg]
            if clean_entry is None:
                continue
            clean_vt, clean_ver = clean_entry
            if clean_vt <= _version_tuple(ctx, running_ver):
                continue
            activity = pkg_pop.get(pkg, 1) + 2.0 * len(adv_by_pkg.get(pkg, ()))
            score = float(crit * wait * wait) * activity
            candidates.append((-score, dep_id, pkg, clean_ver))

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

    day = ctx.day
    dow = day % 7

    # Cap horizon dynamically under extreme slot counts to guarantee <400ms latency
    eff_h = _DEFAULT_HORIZON if slots <= 80 else max(7, min(_DEFAULT_HORIZON, 1120 // slots))
    eval_h = eff_h + _TAIL_DAYS

    k_disc = [_STEP_DISCOUNT**k for k in range(eff_h)]
    tail_base = _STEP_DISCOUNT**eff_h
    for k in range(_TAIL_DAYS):
        k_disc.append(tail_base * (_TAIL_GAMMA**k))

    # 1. Group open exposures by (deployment_id, package), sorted deterministically by advisory_id
    exps_by_pair: dict[tuple[str, str], list[PlanExposure]] = {}
    needed_pkgs: set[str] = set()
    for exp in ctx.open_exposures:
        exps_by_pair.setdefault((exp.deployment_id, exp.package), []).append(exp)
        needed_pkgs.add(exp.package)
    for exps in exps_by_pair.values():
        if len(exps) > 1:
            exps.sort(key=lambda e: e.advisory_id)

    # 2. Precompute release bitmasks and O(1) advisory risk prefix tables
    adv_by_pkg, adv_bit, pkg_rel_masks, pkg_rel_tuples = _precompute_package_masks(
        ctx, needed_pkgs
    )
    adv_pref = _precompute_advisory_prefixes(adv_by_pkg, day, eval_h, k_disc)

    # 3. Evaluate best target release per closable (deployment_id, package) pair
    # Entry: (ub_sav0, dep_id, pkg, target_ver, windows, in_win, terms)
    raw_jobs: list[
        tuple[
            float,
            str,
            str,
            str,
            frozenset[int],
            bool,
            list[tuple[float, list[float], int]],
        ]
    ] = []
    in_win_count = 0

    for (dep_id, pkg), exps in exps_by_pair.items():
        rtuples = pkg_rel_tuples.get(pkg)
        if not rtuples:
            continue
        dep = ctx.deployments[dep_id]
        running_ver = dep.packages.get(pkg)
        if running_ver is None:
            continue
        start_idx = bisect.bisect_right(rtuples, _version_tuple(ctx, running_ver))
        if start_idx >= len(rtuples):
            continue

        masks = pkg_rel_masks[pkg]
        open_mask = 0
        for exp in exps:
            open_mask |= 1 << adv_bit[exp.advisory_id]

        # Track newest release for each distinct advisory mask that closes >=1 open exposure
        newest_for_mask: dict[int, int] = {}
        for rel_idx in range(start_idx, len(rtuples)):
            m = masks[rel_idx]
            if (open_mask & ~m) != 0:
                newest_for_mask[m] = rel_idx
        if not newest_for_mask:
            continue

        in_win = is_in_window(day, dep.windows)
        if in_win:
            in_win_count += 1
        crit = dep.criticality
        rels = ctx.releases[pkg]

        if 0 in newest_for_mask:
            # Fast path: newest completely clean release dominates all partial/regressing targets
            best_ri = newest_for_mask[0]
            terms: list[tuple[float, list[float], int]] = []
            ub = 0.0
            for exp in exps:
                adv = ctx.advisories[exp.advisory_id]
                base = float(crit * adv.severity)
                pref = adv_pref[exp.advisory_id]
                kov = exp.fix_by - day + 1
                terms.append((base, pref, kov))
                ub += base * _suffix_integral(pref, kov, 0, eval_h)
        else:
            best_ri = -1
            ub = -1e30
            terms = []
            pkg_advs = adv_by_pkg[pkg]
            open_by_bit = {adv_bit[e.advisory_id]: e for e in exps}
            for m, rel_idx in newest_for_mask.items():
                cand_terms: list[tuple[float, list[float], int]] = []
                val = 0.0
                cb = open_mask & ~m
                while cb:
                    lsb = cb & -cb
                    b = lsb.bit_length() - 1
                    cb ^= lsb
                    exp = open_by_bit[b]
                    adv = ctx.advisories[exp.advisory_id]
                    base = float(crit * adv.severity)
                    pref = adv_pref[exp.advisory_id]
                    kov = exp.fix_by - day + 1
                    cand_terms.append((base, pref, kov))
                    val += base * _suffix_integral(pref, kov, 0, eval_h)
                ob = m & ~open_mask
                while ob:
                    lsb = ob & -ob
                    b = lsb.bit_length() - 1
                    ob ^= lsb
                    adv = pkg_advs[b]
                    base = -float(crit * adv.severity)
                    pref = adv_pref[adv.advisory_id]
                    kov = compute_fix_by(day, adv.severity) - day + 1
                    cand_terms.append((base, pref, kov))
                    val += base * _suffix_integral(pref, kov, 0, eval_h)
                if val > ub or (val == ub and rel_idx > best_ri):
                    ub = val
                    best_ri = rel_idx
                    terms = cand_terms

        raw_jobs.append((ub, dep_id, pkg, rels[best_ri], dep.windows, in_win, terms))

    selected_upgrades: list[PlannedUpgrade] = []
    chosen_pairs: set[tuple[str, str]] = set()

    # 4. Select closable upgrades (short-circuit when all in-window closable jobs fit in slots)
    if in_win_count <= slots:
        in_win_list = [j for j in raw_jobs if j[5]]
        in_win_list.sort(key=lambda j: (j[1], j[2]))
        for _, dep_id, pkg, ver, *_ in in_win_list:
            chosen_pairs.add((dep_id, pkg))
            selected_upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=ver))
    else:
        fut_cap = max(1, int(round(slots * _FUTURE_CAP_FACTOR)))
        cap = [slots] + [fut_cap] * (eff_h - 1)
        max_keep = min(sum(cap) + 2 * slots, max(slots + 250, 1200))

        if len(raw_jobs) > max_keep:
            raw_jobs.sort(key=lambda x: (-x[0], x[1], x[2]))
            kept = raw_jobs[:max_keep]
            in_win_kept = sum(1 for x in kept if x[5])
            if in_win_kept < slots:
                extra = [x for x in raw_jobs[max_keep:] if x[5]][: slots - in_win_kept]
                kept.extend(extra)
            raw_jobs = kept
        else:
            raw_jobs.sort(key=lambda x: (x[1], x[2]))

        win_days_cache: dict[frozenset[int], list[int]] = {}
        job_allowed: list[list[int]] = []
        job_sav: list[list[float]] = []
        jobs_on_day: list[list[tuple[int, float]]] = [[] for _ in range(eff_h)]

        for idx, (ub, _dep_id, _pkg, _ver, windows, _in_win, terms) in enumerate(raw_jobs):
            allowed = win_days_cache.get(windows)
            if allowed is None:
                allowed = [t for t in range(eff_h) if ((dow + t) % 7) in windows]
                win_days_cache[windows] = allowed
            sav: list[float] = []
            for t in allowed:
                if t == 0:
                    s_val = ub
                else:
                    s_val = 0.0
                    for base, pref, kov in terms:
                        tot_end = pref[eval_h]
                        if kov <= t:
                            s_val += base * 5.0 * (tot_end - pref[t])
                        elif kov >= eval_h:
                            s_val += base * (tot_end - pref[t])
                        else:
                            s_val += base * ((pref[kov] - pref[t]) + 5.0 * (tot_end - pref[kov]))
                sav.append(s_val)
                jobs_on_day[t].append((idx, s_val))
            job_allowed.append(allowed)
            job_sav.append(sav)

        dual_iters = _DUAL_ITERS if len(raw_jobs) <= 800 else 6
        pi = _solve_walrasian_dual(
            job_allowed=job_allowed,
            job_sav=job_sav,
            jobs_on_day=jobs_on_day,
            cap=cap,
            iters=dual_iters,
        )

        # Rank today's in-window jobs by exact Walrasian net surplus over best future window
        day0_scored: list[tuple[float, str, str, str]] = []
        for idx, s_0 in jobs_on_day[0]:
            _, dep_id, pkg, ver, *_ = raw_jobs[idx]
            best_alt = 0.0
            al = job_allowed[idx]
            sv = job_sav[idx]
            for k_i in range(len(al)):
                s = al[k_i]
                if s != 0:
                    v = sv[k_i] - pi[s]
                    if v > best_alt:
                        best_alt = v
            day0_scored.append((-(s_0 - best_alt), dep_id, pkg, ver))

        day0_scored.sort()
        for _, dep_id, pkg, ver in day0_scored[:slots]:
            chosen_pairs.add((dep_id, pkg))
            selected_upgrades.append(PlannedUpgrade(deployment_id=dep_id, package=pkg, version=ver))

    # 5. Spare-slot proactive hygiene (Rule 4 is already 100% satisfied)
    if len(selected_upgrades) < slots:
        selected_upgrades.extend(
            _fill_proactive_spare_slots(ctx, slots - len(selected_upgrades), chosen_pairs)
        )

    return selected_upgrades
