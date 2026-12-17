"""Exact, deterministic Rule-3/Rule-4 dependency bundle solver for Stage-3 planning.

Implements:
- Precomputed per-package non-yanked release catalog (shared across a `build_plan` call).
- O(degree) single-package Rule-3 validity fast path.
- Exact forward + backward domain propagation, forced-singleton unit propagation,
  slot lower-bound pruning, MRV branching, and failure-state memoization.
- Exact candidate deduplication by `(slot_cost, outgoing_reqs, incoming_range_mask)`
  preserving 100% Rule-4 completeness with zero heuristic cutoffs.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Optional

from app.models import (
    PackageKey,
    RequirementSpec,
    VersionKey,
    VersionRange,
    parse_version,
    version_in_range,
    version_in_ranges,
)
from app.planner_contract import (
    PlanAdvisory,
    PlanDeployment,
    PlanningContext,
)


@dataclass(slots=True)
class SolverStats:
    """Optional instrumentation counters for benchmarking propagation & caching."""

    calls: int = 0
    fast_single_hits: int = 0
    branch_nodes: int = 0
    unit_propagations: int = 0
    domain_prunings: int = 0
    cache_hits: int = 0


@dataclass(frozen=True, slots=True)
class ReleaseEntry:
    """Precomputed non-yanked release metadata for one `(ecosystem, package)`."""

    version: str
    vk: VersionKey
    requires: tuple[RequirementSpec, ...]
    is_clean: bool


def resolve_vk(ctx: PlanningContext, eco: str, ver: str) -> VersionKey:
    vk = ctx.version_keys.get((eco, ver))
    if vk is None:
        return parse_version(eco, ver)
    return vk


def is_version_affected(vk: VersionKey, advs: list[PlanAdvisory]) -> bool:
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


class ReleaseCatalog:
    """Per-`build_plan` cache of non-yanked releases, clean flags, and advisories by package."""

    __slots__ = ("ctx", "adv_by_pkg", "avail_by_pkg", "clean_tip_by_pkg")

    def __init__(
        self,
        ctx: PlanningContext,
        adv_by_pkg: Optional[dict[PackageKey, list[PlanAdvisory]]] = None,
    ) -> None:
        self.ctx = ctx
        if adv_by_pkg is None:
            adv_by_pkg = {}
            for adv in ctx.advisories.values():
                adv_by_pkg.setdefault((adv.ecosystem, adv.package), []).append(adv)
        self.adv_by_pkg = adv_by_pkg
        self.avail_by_pkg: dict[PackageKey, tuple[ReleaseEntry, ...]] = {}
        self.clean_tip_by_pkg: dict[PackageKey, Optional[ReleaseEntry]] = {}

    def get_available(self, pkg_key: PackageKey) -> tuple[ReleaseEntry, ...]:
        cached = self.avail_by_pkg.get(pkg_key)
        if cached is not None:
            return cached
        rels = self.ctx.releases.get(pkg_key)
        if not rels:
            self.avail_by_pkg[pkg_key] = ()
            self.clean_tip_by_pkg[pkg_key] = None
            return ()
        eco, pkg = pkg_key
        yanked = self.ctx.yanked_releases.get(pkg_key)
        advs = self.adv_by_pkg.get(pkg_key)
        req_map = self.ctx.release_requires
        vk_map = self.ctx.version_keys
        entries: list[ReleaseEntry] = []
        clean_tip: Optional[ReleaseEntry] = None
        for ver in rels:
            if yanked is not None and ver in yanked:
                continue
            vk = vk_map.get((eco, ver))
            if vk is None:
                vk = parse_version(eco, ver)
            reqs = req_map.get((eco, pkg, vk), ())
            clean = not advs or not is_version_affected(vk, advs)
            ent = ReleaseEntry(version=ver, vk=vk, requires=reqs, is_clean=clean)
            entries.append(ent)
            if clean:
                clean_tip = ent
        tup = tuple(entries)
        self.avail_by_pkg[pkg_key] = tup
        self.clean_tip_by_pkg[pkg_key] = clean_tip
        return tup

    def get_clean_tip(self, pkg_key: PackageKey) -> Optional[ReleaseEntry]:
        if pkg_key not in self.avail_by_pkg:
            self.get_available(pkg_key)
        return self.clean_tip_by_pkg[pkg_key]


def _upgrade_slot_cost(
    eco: str,
    pkg: str,
    vk: VersionKey,
    shared_slots: set[tuple[str, str, VersionKey]],
) -> int:
    if eco != "plain" and (eco, pkg, vk) in shared_slots:
        return 0
    return 1


def is_single_upgrade_valid(
    ctx: PlanningContext,
    dep: PlanDeployment,
    existing_dep_upgrades: Mapping[PackageKey, str],
    pkg_key: PackageKey,
    target_vk: VersionKey,
    target_reqs: tuple[RequirementSpec, ...],
) -> bool:
    """O(deg) exact Rule-3 check for adding a single upgrade `pkg_key -> target_vk` on `dep`.

    Assumes `existing_dep_upgrades` already satisfies Rule 3 on `dep` and `pkg_key`
    is installed on `dep` and not in `existing_dep_upgrades`.
    """
    eco, pkg = pkg_key
    req_map = ctx.release_requires
    vk_map = ctx.version_keys

    # 1. Every outgoing requirement of target_vk must hold against current after-state.
    for req in target_reqs:
        dst = (eco, req.package)
        dst_ver = existing_dep_upgrades.get(dst)
        if dst_ver is None:
            dst_ver = dep.packages.get(dst)
            if dst_ver is None:
                return False
        dst_vk = vk_map.get((eco, dst_ver))
        if dst_vk is None:
            dst_vk = parse_version(eco, dst_ver)
        if not version_in_range(dst_vk, req.range):
            return False

    # 2. Every running package in `eco` whose current after-version requires `pkg` must hold for target_vk.
    for cur_pk, orig_ver in dep.packages.items():
        if cur_pk[0] != eco or cur_pk == pkg_key:
            continue
        cur_ver = existing_dep_upgrades.get(cur_pk, orig_ver)
        cur_vk = vk_map.get((eco, cur_ver))
        if cur_vk is None:
            cur_vk = parse_version(eco, cur_ver)
        reqs = req_map.get((eco, cur_pk[1], cur_vk))
        if not reqs:
            continue
        for req in reqs:
            if req.package == pkg:
                if not version_in_range(target_vk, req.range):
                    return False
                break

    return True


def _build_eco_problem(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    eco: str,
    existing_dep_upgrades: Mapping[PackageKey, str],
    target_pkg: PackageKey,
    target_allowed_entries: list[ReleaseEntry],
    shared_slots: set[tuple[str, str, VersionKey]],
    *,
    prefer_clean_newest: bool = True,
    deduplicate_non_target: bool = True,
    deduplicate_target: bool = False,
    preferred_versions: Optional[Mapping[PackageKey, set[VersionKey]]] = None,
) -> Optional[dict[str, Any]]:
    """Build compact integer-indexed ecosystem CSP model for `dep`."""
    pkgs = sorted(pk[1] for pk in dep.packages if pk[0] == eco)
    if target_pkg[1] not in pkgs:
        return None
    n = len(pkgs)
    pkg_to_idx = {name: i for i, name in enumerate(pkgs)}
    t_idx = pkg_to_idx[target_pkg[1]]

    vk_map = ctx.version_keys
    req_map = ctx.release_requires

    base_vks: list[VersionKey] = []
    base_reqs: list[tuple[tuple[int, VersionRange], ...]] = []
    base_req_on: list[dict[int, VersionRange]] = []
    locked_mask = 0

    for i, name in enumerate(pkgs):
        pk = (eco, name)
        if pk in existing_dep_upgrades:
            locked_mask |= 1 << i
            ver = existing_dep_upgrades[pk]
        else:
            ver = dep.packages[pk]
        vk = vk_map.get((eco, ver))
        if vk is None:
            vk = parse_version(eco, ver)
        base_vks.append(vk)

        raw_reqs = req_map.get((eco, name, vk), ())
        idx_reqs: list[tuple[int, VersionRange]] = []
        rmap: dict[int, VersionRange] = {}
        for req in raw_reqs:
            dst_i = pkg_to_idx.get(req.package)
            if dst_i is not None:
                idx_reqs.append((dst_i, req.range))
                rmap[dst_i] = req.range
        base_reqs.append(tuple(idx_reqs))
        base_req_on.append(rmap)

    if locked_mask & (1 << t_idx):
        return None

    # Precompute locked constraints on every unmoved package i:
    # - locked_incoming[i]: list of VersionRange imposed on i by locked packages
    # - locked_outgoing_vks: base_vks[j] for locked j
    locked_incoming: list[list[VersionRange]] = [[] for _ in range(n)]
    for j in range(n):
        if locked_mask & (1 << j):
            for dst_i, rng in base_reqs[j]:
                if not (locked_mask & (1 << dst_i)):
                    locked_incoming[dst_i].append(rng)

    # Collect raw valid candidates (filtered against missing installed deps & locked pkgs)
    # Candidate tuple: (version_str, vk, cost, out_reqs_tuple, out_req_map, is_clean, pref_rank)
    raw_cands: list[list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool, int]]] = [
        [] for _ in range(n)
    ]
    incoming_ranges: list[set[VersionRange]] = [set() for _ in range(n)]
    for j in range(n):
        for dst_i, rng in base_reqs[j]:
            incoming_ranges[dst_i].add(rng)

    for i, name in enumerate(pkgs):
        if locked_mask & (1 << i):
            continue
        pk = (eco, name)
        run_vk = base_vks[i]
        inc_lock = locked_incoming[i]
        entries = target_allowed_entries if i == t_idx else catalog.get_available(pk)
        pref_set = preferred_versions.get(pk) if preferred_versions is not None else None
        out_list: list[
            tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool, int]
        ] = []
        for idx_ent, ent in enumerate(entries):
            if ent.vk <= run_vk:
                continue
            # Check locked incoming ranges on i
            ok = True
            for rng in inc_lock:
                if not version_in_range(ent.vk, rng):
                    ok = False
                    break
            if not ok:
                continue
            # Check outgoing reqs: all must be installed, and locked targets must satisfy range
            idx_reqs_l: list[tuple[int, VersionRange]] = []
            rmap_c: dict[int, VersionRange] = {}
            for req in ent.requires:
                dst_i = pkg_to_idx.get(req.package)
                if dst_i is None:
                    ok = False
                    break
                if (locked_mask & (1 << dst_i)) and not version_in_range(base_vks[dst_i], req.range):
                    ok = False
                    break
                idx_reqs_l.append((dst_i, req.range))
                rmap_c[dst_i] = req.range
            if not ok:
                continue
            cost = _upgrade_slot_cost(eco, name, ent.vk, shared_slots)
            in_pref = 1 if (pref_set is not None and ent.vk in pref_set) else 0
            out_list.append(
                (ent.version, ent.vk, cost, tuple(idx_reqs_l), rmap_c, ent.is_clean, idx_ent + (1000000 if in_pref else 0))
            )
            for dst_i, rng in idx_reqs_l:
                incoming_ranges[dst_i].add(rng)

        # Deterministic ordering of candidates for package i:
        # Prefer: lower slot cost (0 before 1), clean before non-clean, preferred/shared, then newest (or oldest).
        if prefer_clean_newest:
            out_list.sort(
                key=lambda c: (
                    c[2],                 # cost 0 before 1
                    0 if c[5] else 1,     # clean before non-clean
                    -c[6],                # preferred + newest first
                )
            )
        else:
            out_list.sort(key=lambda c: (c[2], c[6]))
        raw_cands[i] = out_list

    if not raw_cands[t_idx]:
        return None

    # Exact deduplication preserving feasibility, cost, and preference order.
    cands: list[list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool]]] = [
        [] for _ in range(n)
    ]
    for i in range(n):
        rc = raw_cands[i]
        if not rc:
            continue
        do_dedup = deduplicate_target if i == t_idx else deduplicate_non_target
        if not do_dedup or len(rc) <= 1:
            cands[i] = [(c[0], c[1], c[2], c[3], c[4], c[5]) for c in rc]
            continue
        inc_tuple = tuple(incoming_ranges[i])
        seen_sigs: set[tuple[Any, ...]] = set()
        deduped: list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool]] = []
        for c in rc:
            ver, vk, cost, out_reqs, rmap_c, is_clean, _ = c
            mask = 0
            for bit_i, rng in enumerate(inc_tuple):
                if version_in_range(vk, rng):
                    mask |= 1 << bit_i
            sig = (cost, out_reqs, mask)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                deduped.append((ver, vk, cost, out_reqs, rmap_c, is_clean))
        cands[i] = deduped

    # Precompute potential incoming sources per package u (any src != u that has u in base_reqs or any cand)
    pot_in_sets: list[set[int]] = [set() for _ in range(n)]
    for src in range(n):
        for dst_i in base_req_on[src]:
            pot_in_sets[dst_i].add(src)
        for c in cands[src]:
            for dst_i in c[4]:
                pot_in_sets[dst_i].add(src)
    pot_incoming = [tuple(sorted(s)) for s in pot_in_sets]

    return {
        "n": n,
        "eco": eco,
        "pkgs": pkgs,
        "t_idx": t_idx,
        "base_vks": base_vks,
        "base_reqs": base_reqs,
        "base_req_on": base_req_on,
        "locked_mask": locked_mask,
        "cands": cands,
        "pot_incoming": pot_incoming,
    }


def _solve_csp(
    model: dict[str, Any],
    rem_slots: int,
    *,
    minimize_slots: bool = False,
    enable_propagation: bool = True,
    enable_memo: bool = True,
    stats: Optional[SolverStats] = None,
) -> Optional[dict[PackageKey, str]]:
    """Exact solver on compact integer-indexed ecosystem CSP model.

    Guarantees:
    - 100% sound (every returned bundle satisfies Rule 3 jointly with `locked_mask` and costs <= rem_slots).
    - 100% complete (if ANY Rule-3 bundle moving `t_idx` within `rem_slots` exists, returns one;
      with `minimize_slots=True`, returns one with minimum incremental slot cost).
    """
    n: int = model["n"]
    eco: str = model["eco"]
    pkgs: list[str] = model["pkgs"]
    t_idx: int = model["t_idx"]
    base_vks: list[VersionKey] = model["base_vks"]
    base_req_on: list[dict[int, VersionRange]] = model["base_req_on"]
    locked_mask: int = model["locked_mask"]
    cands = model["cands"]
    pot_incoming: list[tuple[int, ...]] = model["pot_incoming"]

    if stats is not None:
        stats.calls += 1

    # Helper to assign and propagate (returns new state or None on contradiction)
    def assign_and_propagate(
        start_u: int,
        start_ci: int,
        moved_mask: int,
        must_move_mask: int,
        chosen_ci: dict[int, int],
        domains: list[tuple[int, ...]],
        slots_left: int,
    ) -> Optional[tuple[int, int, dict[int, int], list[tuple[int, ...]], int]]:
        queue: list[tuple[int, int]] = [(start_u, start_ci)]
        new_moved = moved_mask
        new_must = must_move_mask
        new_chosen = dict(chosen_ci)
        new_domains = list(domains)
        cur_slots = slots_left

        while queue:
            u, ci = queue.pop()
            if new_moved & (1 << u):
                if new_chosen.get(u) != ci:
                    return None
                continue
            cand = cands[u][ci]
            _, u_vk, u_cost, u_reqs, u_req_map, _ = cand
            if u_cost > cur_slots:
                return None
            cur_slots -= u_cost
            new_moved |= 1 << u
            new_must &= ~(1 << u)
            new_chosen[u] = ci
            new_domains[u] = (ci,)

            # 1. Outgoing requirements of u
            for dst, rng in u_reqs:
                if new_moved & (1 << dst):
                    dst_vk = base_vks[dst] if (locked_mask & (1 << dst)) else cands[dst][new_chosen[dst]][1]
                    if not version_in_range(dst_vk, rng):
                        return None
                else:
                    if not version_in_range(base_vks[dst], rng):
                        new_must |= 1 << dst
                    old_dom = new_domains[dst]
                    if enable_propagation:
                        dst_cands = cands[dst]
                        filt = tuple(dci for dci in old_dom if version_in_range(dst_cands[dci][1], rng))
                        if len(filt) != len(old_dom):
                            if stats is not None:
                                stats.domain_prunings += len(old_dom) - len(filt)
                            new_domains[dst] = filt
                        if (new_must & (1 << dst)) and not filt:
                            return None
                    else:
                        if (new_must & (1 << dst)) and not old_dom:
                            return None

            # 2. Incoming requirements targeting u
            for src in pot_incoming[u]:
                if src == u:
                    continue
                if new_moved & (1 << src):
                    if locked_mask & (1 << src):
                        rng_in = base_req_on[src].get(u)
                    else:
                        rng_in = cands[src][new_chosen[src]][4].get(u)
                    if rng_in is not None and not version_in_range(u_vk, rng_in):
                        return None
                else:
                    rng_base = base_req_on[src].get(u)
                    if rng_base is not None and not version_in_range(u_vk, rng_base):
                        new_must |= 1 << src
                    if enable_propagation:
                        old_dom = new_domains[src]
                        src_cands = cands[src]
                        filt_l: list[int] = []
                        for sci in old_dom:
                            rng_c = src_cands[sci][4].get(u)
                            if rng_c is None or version_in_range(u_vk, rng_c):
                                filt_l.append(sci)
                        if len(filt_l) != len(old_dom):
                            if stats is not None:
                                stats.domain_prunings += len(old_dom) - len(filt_l)
                            new_domains[src] = tuple(filt_l)
                        if (new_must & (1 << src)) and not filt_l:
                            return None
                    else:
                        if (new_must & (1 << src)) and not new_domains[src]:
                            return None

            # 3. Unit propagation: forced singletons in must_move_mask
            if enable_propagation and not queue and new_must:
                tmp = new_must
                while tmp:
                    lsb = tmp & -tmp
                    w = lsb.bit_length() - 1
                    tmp ^= lsb
                    dom_w = new_domains[w]
                    if not dom_w:
                        return None
                    # Filter by current cur_slots too
                    if cur_slots == 0:
                        w_cands = cands[w]
                        dom_w_z = tuple(wci for wci in dom_w if w_cands[wci][2] == 0)
                        if not dom_w_z:
                            return None
                        if len(dom_w_z) != len(dom_w):
                            new_domains[w] = dom_w_z
                            dom_w = dom_w_z
                    if len(dom_w) == 1:
                        if stats is not None:
                            stats.unit_propagations += 1
                        queue.append((w, dom_w[0]))
                        break

        # 4. Slot-budget lower bound on remaining must_move packages
        if new_must:
            min_needed = 0
            tmp = new_must
            while tmp:
                lsb = tmp & -tmp
                w = lsb.bit_length() - 1
                tmp ^= lsb
                dom_w = new_domains[w]
                if not dom_w:
                    return None
                w_cands = cands[w]
                has_free = False
                has_any = False
                for wci in dom_w:
                    c_cost = w_cands[wci][2]
                    if c_cost <= cur_slots:
                        has_any = True
                        if c_cost == 0:
                            has_free = True
                            break
                if not has_any:
                    return None
                if not has_free:
                    min_needed += 1
            if min_needed > cur_slots:
                return None

        return (new_moved, new_must, new_chosen, new_domains, cur_slots)

    failed_max_slots: dict[tuple[tuple[int, int], ...], int] = {}
    best_solution: Optional[dict[int, int]] = None
    best_cost = rem_slots + 1

    def dfs(
        moved_mask: int,
        must_move_mask: int,
        chosen_ci: dict[int, int],
        domains: list[tuple[int, ...]],
        slots_left: int,
        cost_so_far: int,
    ) -> Optional[dict[int, int]]:
        nonlocal best_solution, best_cost

        if must_move_mask == 0:
            if minimize_slots:
                if cost_so_far < best_cost:
                    best_cost = cost_so_far
                    best_solution = dict(chosen_ci)
                return best_solution
            return dict(chosen_ci)

        # Effective remaining budget (tightened by branch-and-bound if minimize_slots)
        eff_left = min(slots_left, (best_cost - 1) - cost_so_far) if minimize_slots else slots_left
        if eff_left < 0:
            return None

        state_key: Optional[tuple[tuple[int, int], ...]] = None
        if enable_memo:
            state_key = tuple(sorted(chosen_ci.items()))
            prev_fail = failed_max_slots.get(state_key, -1)
            if eff_left <= prev_fail:
                if stats is not None:
                    stats.cache_hits += 1
                return None

        # MRV: pick must_move package with smallest domain (tie-break by index)
        best_u = -1
        best_dom_len = 1 << 30
        tmp = must_move_mask
        while tmp:
            lsb = tmp & -tmp
            u = lsb.bit_length() - 1
            tmp ^= lsb
            dlen = len(domains[u])
            if dlen == 0:
                if enable_memo and state_key is not None:
                    if eff_left > failed_max_slots.get(state_key, -1):
                        failed_max_slots[state_key] = eff_left
                return None
            if dlen < best_dom_len:
                best_dom_len = dlen
                best_u = u

        assert best_u >= 0
        if stats is not None:
            stats.branch_nodes += 1

        found_any_here = False
        for ci in domains[best_u]:
            if minimize_slots:
                eff_left_now = min(slots_left, (best_cost - 1) - cost_so_far)
                if eff_left_now < 0:
                    break
            else:
                eff_left_now = slots_left
            c_cost = cands[best_u][ci][2]
            if c_cost > eff_left_now:
                continue
            prop = assign_and_propagate(
                best_u,
                ci,
                moved_mask,
                must_move_mask,
                chosen_ci,
                domains,
                eff_left_now,
            )
            if prop is None:
                continue
            n_moved, n_must, n_chosen, n_doms, n_slots_left = prop
            spent = eff_left_now - n_slots_left
            res = dfs(
                n_moved,
                n_must,
                n_chosen,
                n_doms,
                slots_left - spent,
                cost_so_far + spent,
            )
            if res is not None:
                if not minimize_slots:
                    return res
                found_any_here = True

        if not found_any_here and enable_memo and state_key is not None:
            # No solution improved below eff_left
            if eff_left > failed_max_slots.get(state_key, -1):
                failed_max_slots[state_key] = eff_left
        return best_solution if (minimize_slots and found_any_here) else None

    init_domains = [tuple(range(len(cands[i]))) for i in range(n)]

    # Fast single-upgrade pass before general propagation/search when possible
    has_zero_cost_target = bool(init_domains[t_idx] and cands[t_idx][init_domains[t_idx][0]][2] == 0)
    for t_ci in init_domains[t_idx]:
        t_cand = cands[t_idx][t_ci]
        t_cost = t_cand[2]
        if t_cost > rem_slots:
            continue
        if minimize_slots and t_cost >= best_cost:
            continue
        # Quick check if single upgrade suffices (no broken reqs!)
        t_vk = t_cand[1]
        t_reqs = t_cand[3]
        single_ok = True
        for dst, rng in t_reqs:
            if not version_in_range(base_vks[dst], rng):
                single_ok = False
                break
        if single_ok:
            for src in pot_incoming[t_idx]:
                if src == t_idx:
                    continue
                rng_base = base_req_on[src].get(t_idx)
                if rng_base is not None and not version_in_range(t_vk, rng_base):
                    single_ok = False
                    break
        if single_ok:
            if stats is not None:
                stats.fast_single_hits += 1
            if not minimize_slots or t_cost == 0 or not has_zero_cost_target:
                return {(eco, pkgs[t_idx]): t_cand[0]}
            # Record 1-cost single solution; general search will check if a 0-cost bundle exists.
            best_cost = t_cost
            best_solution = {t_idx: t_ci}
            break

    # General exact CSP search starting from each target candidate
    for t_ci in init_domains[t_idx]:
        eff_rem = min(rem_slots, best_cost - 1) if minimize_slots else rem_slots
        if eff_rem < 0:
            break
        if cands[t_idx][t_ci][2] > eff_rem:
            continue
        prop = assign_and_propagate(
            t_idx,
            t_ci,
            locked_mask,
            0,
            {},
            init_domains,
            eff_rem,
        )
        if prop is None:
            continue
        n_moved, n_must, n_chosen, n_doms, n_slots_left = prop
        spent = eff_rem - n_slots_left
        res = dfs(
            n_moved,
            n_must,
            n_chosen,
            n_doms,
            rem_slots - spent,
            spent,
        )
        if res is not None and not minimize_slots:
            return {(eco, pkgs[u]): cands[u][ci][0] for u, ci in sorted(res.items())}

    if best_solution is not None:
        return {(eco, pkgs[u]): cands[u][ci][0] for u, ci in sorted(best_solution.items())}
    return None


def find_exact_closing_bundle(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    existing_dep_upgrades: Mapping[PackageKey, str],
    target_pkg: PackageKey,
    closing_advisories: Iterable[PlanAdvisory],
    shared_slots: set[tuple[str, str, VersionKey]],
    rem_slots: int,
    *,
    require_close_all: bool = False,
    minimize_slots: bool = True,
    prefer_clean_newest: bool = True,
    preferred_versions: Optional[Mapping[PackageKey, set[VersionKey]]] = None,
    enable_propagation: bool = True,
    enable_memo: bool = True,
    stats: Optional[SolverStats] = None,
) -> Optional[dict[PackageKey, str]]:
    """Find a Rule-3-valid upgrade bundle on `dep` closing exposure(s) on `target_pkg`.

    - When `require_close_all=False`, a target version is eligible if it closes AT LEAST ONE
      advisory in `closing_advisories` (exact semantics for Rule 4 completeness!).
    - When `require_close_all=True`, a target version must close ALL advisories in `closing_advisories`.
    - Returns `{pkg_key: version_str}` disjoint from `existing_dep_upgrades`, or `None`.
    """
    if target_pkg in existing_dep_upgrades:
        return None
    running_ver = dep.packages.get(target_pkg)
    if running_ver is None:
        return None
    eco = target_pkg[0]
    run_vk = resolve_vk(ctx, eco, running_ver)
    adv_list = list(closing_advisories)
    if not adv_list:
        return None

    avail = catalog.get_available(target_pkg)
    if not avail:
        return None

    target_entries: list[ReleaseEntry] = []
    for ent in avail:
        if ent.vk <= run_vk:
            continue
        if require_close_all:
            if not is_version_affected(ent.vk, adv_list):
                target_entries.append(ent)
        else:
            for adv in adv_list:
                if not version_in_ranges(ent.vk, adv.ranges):
                    target_entries.append(ent)
                    break

    if not target_entries:
        return None

    # Deduplicate target versions ONLY when we only need existence/min-slot-cost (not specific advisory subset)
    dedup_target = len(adv_list) == 1 or require_close_all
    model = _build_eco_problem(
        ctx=ctx,
        catalog=catalog,
        dep=dep,
        eco=eco,
        existing_dep_upgrades=existing_dep_upgrades,
        target_pkg=target_pkg,
        target_allowed_entries=target_entries,
        shared_slots=shared_slots,
        prefer_clean_newest=prefer_clean_newest,
        deduplicate_non_target=True,
        deduplicate_target=dedup_target,
        preferred_versions=preferred_versions,
    )
    if model is None:
        return None

    return _solve_csp(
        model,
        rem_slots,
        minimize_slots=minimize_slots,
        enable_propagation=enable_propagation,
        enable_memo=enable_memo,
        stats=stats,
    )


def find_exact_bundle_for_target_version(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    existing_dep_upgrades: Mapping[PackageKey, str],
    target_pkg: PackageKey,
    target_entry: ReleaseEntry,
    shared_slots: set[tuple[str, str, VersionKey]],
    rem_slots: int,
    *,
    minimize_slots: bool = True,
    preferred_versions: Optional[Mapping[PackageKey, set[VersionKey]]] = None,
    stats: Optional[SolverStats] = None,
) -> Optional[dict[PackageKey, str]]:
    """Find a Rule-3-valid upgrade bundle moving `target_pkg` specifically to `target_entry`."""
    if target_pkg in existing_dep_upgrades:
        return None
    running_ver = dep.packages.get(target_pkg)
    if running_ver is None:
        return None
    eco = target_pkg[0]
    run_vk = resolve_vk(ctx, eco, running_ver)
    if target_entry.vk <= run_vk:
        return None

    # Ultra-fast O(deg) check for single-package upgrade first!
    cost = _upgrade_slot_cost(eco, target_pkg[1], target_entry.vk, shared_slots)
    if cost <= rem_slots and is_single_upgrade_valid(
        ctx, dep, existing_dep_upgrades, target_pkg, target_entry.vk, target_entry.requires
    ):
        if stats is not None:
            stats.calls += 1
            stats.fast_single_hits += 1
        return {target_pkg: target_entry.version}

    model = _build_eco_problem(
        ctx=ctx,
        catalog=catalog,
        dep=dep,
        eco=eco,
        existing_dep_upgrades=existing_dep_upgrades,
        target_pkg=target_pkg,
        target_allowed_entries=[target_entry],
        shared_slots=shared_slots,
        prefer_clean_newest=True,
        deduplicate_non_target=True,
        deduplicate_target=False,
        preferred_versions=preferred_versions,
    )
    if model is None:
        return None

    return _solve_csp(
        model,
        rem_slots,
        minimize_slots=minimize_slots,
        enable_propagation=True,
        enable_memo=True,
        stats=stats,
    )
