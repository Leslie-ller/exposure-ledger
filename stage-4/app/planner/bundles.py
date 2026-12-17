"""Exact, deterministic Rule-3/Rule-4 dependency bundle solver for Stage-3 planning.

Implements:
- Precomputed per-package non-yanked release catalog (shared across a `build_plan` call).
- O(degree) single-package Rule-3 validity fast path.
- Exact forward + backward domain propagation, forced-singleton unit propagation,
  slot lower-bound pruning, MRV branching, and failure-state memoization.
- Exact semantic bitmask deduplication & dominance pruning + hybrid feasibility-first
  iterative-deepening cost minimization, preserving 100% Rule-4 completeness with zero
  heuristic cutoffs.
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
    """Per-`build_plan` cache of non-yanked releases, clean flags, req targets, and advisories."""

    __slots__ = ("ctx", "adv_by_pkg", "avail_by_pkg", "clean_tip_by_pkg", "clean_vers_by_pkg", "req_targets_by_pkg")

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
        self.clean_vers_by_pkg: dict[PackageKey, frozenset[str]] = {}
        self.req_targets_by_pkg: dict[PackageKey, frozenset[str]] = {}

    def get_available(self, pkg_key: PackageKey) -> tuple[ReleaseEntry, ...]:
        cached = self.avail_by_pkg.get(pkg_key)
        if cached is not None:
            return cached
        rels = self.ctx.releases.get(pkg_key)
        if not rels:
            self.avail_by_pkg[pkg_key] = ()
            self.clean_tip_by_pkg[pkg_key] = None
            self.clean_vers_by_pkg[pkg_key] = frozenset()
            self.req_targets_by_pkg[pkg_key] = frozenset()
            return ()
        eco, pkg = pkg_key
        yanked = self.ctx.yanked_releases.get(pkg_key)
        advs = self.adv_by_pkg.get(pkg_key)
        req_map = self.ctx.release_requires
        vk_map = self.ctx.version_keys
        entries: list[ReleaseEntry] = []
        clean_tip: Optional[ReleaseEntry] = None
        clean_set: set[str] = set()
        req_tgts: set[str] = set()
        for ver in rels:
            if yanked is not None and ver in yanked:
                continue
            vk = vk_map.get((eco, ver))
            if vk is None:
                vk = parse_version(eco, ver)
            reqs = req_map.get((eco, pkg, vk), ())
            if reqs:
                for req in reqs:
                    req_tgts.add(req.package)
            clean = not advs or not is_version_affected(vk, advs)
            ent = ReleaseEntry(version=ver, vk=vk, requires=reqs, is_clean=clean)
            entries.append(ent)
            if clean:
                clean_tip = ent
                clean_set.add(ver)
        tup = tuple(entries)
        self.avail_by_pkg[pkg_key] = tup
        self.clean_tip_by_pkg[pkg_key] = clean_tip
        self.clean_vers_by_pkg[pkg_key] = frozenset(clean_set)
        self.req_targets_by_pkg[pkg_key] = frozenset(req_tgts)
        return tup

    def get_clean_tip(self, pkg_key: PackageKey) -> Optional[ReleaseEntry]:
        if pkg_key not in self.avail_by_pkg:
            self.get_available(pkg_key)
        return self.clean_tip_by_pkg[pkg_key]

    def is_clean(self, pkg_key: PackageKey, ver: str) -> bool:
        if pkg_key not in self.avail_by_pkg:
            self.get_available(pkg_key)
        return ver in self.clean_vers_by_pkg[pkg_key]

    def get_req_targets(self, pkg_key: PackageKey) -> frozenset[str]:
        if pkg_key not in self.avail_by_pkg:
            self.get_available(pkg_key)
        return self.req_targets_by_pkg[pkg_key]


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


def _build_eco_graph(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    eco: str,
    existing_dep_upgrades: Mapping[PackageKey, str],
) -> tuple[
    set[str],
    dict[str, VersionKey],
    dict[str, tuple[RequirementSpec, ...]],
    set[str],
    dict[str, set[str]],
]:
    """Build undirected dependency graph for `(dep, eco)` once (reusable across target packages)."""
    installed_set: set[str] = set()
    all_base_vks: dict[str, VersionKey] = {}
    all_base_reqs: dict[str, tuple[RequirementSpec, ...]] = {}
    all_locked: set[str] = set()
    vk_map = ctx.version_keys
    req_map = ctx.release_requires

    for pk, orig_ver in dep.packages.items():
        if pk[0] != eco:
            continue
        name = pk[1]
        installed_set.add(name)
        if pk in existing_dep_upgrades:
            all_locked.add(name)
            ver = existing_dep_upgrades[pk]
        else:
            ver = orig_ver
        vk = vk_map.get((eco, ver))
        if vk is None:
            vk = parse_version(eco, ver)
        all_base_vks[name] = vk
        all_base_reqs[name] = req_map.get((eco, name, vk), ())

    adj_undir: dict[str, set[str]] = {name: set() for name in installed_set}
    for name in installed_set:
        for req in all_base_reqs[name]:
            if req.package in installed_set:
                adj_undir[name].add(req.package)
                adj_undir[req.package].add(name)
        if name not in all_locked:
            tgts = catalog.get_req_targets((eco, name))
            if tgts:
                for dst in tgts:
                    if dst in installed_set:
                        adj_undir[name].add(dst)
                        adj_undir[dst].add(name)

    return (installed_set, all_base_vks, all_base_reqs, all_locked, adj_undir)


def _extract_component(
    ctx: PlanningContext,
    catalog: ReleaseCatalog,
    dep: PlanDeployment,
    eco: str,
    existing_dep_upgrades: Mapping[PackageKey, str],
    target_name: str,
    precomputed_graph: Optional[
        tuple[
            set[str],
            dict[str, VersionKey],
            dict[str, tuple[RequirementSpec, ...]],
            set[str],
            dict[str, set[str]],
        ]
    ] = None,
) -> Optional[
    tuple[
        list[str],
        dict[str, VersionKey],
        dict[str, tuple[RequirementSpec, ...]],
        set[str],
    ]
]:
    """Compute the exact undirected connected component of `target_name` in `(dep, eco)`."""
    if precomputed_graph is not None:
        installed_set, all_base_vks, all_base_reqs, all_locked, adj_undir = precomputed_graph
    else:
        installed_set, all_base_vks, all_base_reqs, all_locked, adj_undir = _build_eco_graph(
            ctx, catalog, dep, eco, existing_dep_upgrades
        )

    if target_name not in installed_set or target_name in all_locked:
        return None

    comp_set: set[str] = {target_name}
    stack = [target_name]
    while stack:
        cur = stack.pop()
        for nxt in adj_undir[cur]:
            if nxt not in comp_set:
                comp_set.add(nxt)
                stack.append(nxt)

    return (sorted(comp_set), all_base_vks, all_base_reqs, all_locked)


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
    precomputed_comp: Optional[
        tuple[list[str], dict[str, VersionKey], dict[str, tuple[RequirementSpec, ...]], set[str]]
    ] = None,
    target_closed_masks: Optional[dict[str, int]] = None,
    zero_cost_only: bool = False,
) -> Optional[dict[str, Any]]:
    """Build compact integer-indexed ecosystem CSP model restricted to target's connected component."""
    target_name = target_pkg[1]
    comp = (
        precomputed_comp
        if precomputed_comp is not None
        else _extract_component(ctx, catalog, dep, eco, existing_dep_upgrades, target_name)
    )
    if comp is None:
        return None
    pkgs, all_base_vks, all_base_reqs, all_locked = comp
    n = len(pkgs)
    pkg_to_idx = {name: i for i, name in enumerate(pkgs)}
    t_idx = pkg_to_idx[target_name]

    base_vks: list[VersionKey] = []
    base_reqs: list[tuple[tuple[int, VersionRange], ...]] = []
    base_req_on: list[dict[int, VersionRange]] = []
    locked_mask = 0

    for i, name in enumerate(pkgs):
        if name in all_locked:
            locked_mask |= 1 << i
        else:
            # A package with NO newer available non-yanked release can never move -> effectively locked!
            avail_i = catalog.get_available((eco, name))
            if not avail_i or avail_i[-1].vk <= all_base_vks[name]:
                if i == t_idx:
                    return None
                locked_mask |= 1 << i
        base_vks.append(all_base_vks[name])
        raw_reqs = all_base_reqs[name]
        idx_reqs: list[tuple[int, VersionRange]] = []
        rmap: dict[int, VersionRange] = {}
        for req in raw_reqs:
            dst_i = pkg_to_idx.get(req.package)
            if dst_i is not None:
                idx_reqs.append((dst_i, req.range))
                rmap[dst_i] = req.range
        base_reqs.append(tuple(idx_reqs))
        base_req_on.append(rmap)

    # Precompute locked constraints on every unmoved package i:
    locked_incoming: list[list[VersionRange]] = [[] for _ in range(n)]
    for j in range(n):
        if locked_mask & (1 << j):
            for dst_i, rng in base_reqs[j]:
                if not (locked_mask & (1 << dst_i)):
                    locked_incoming[dst_i].append(rng)

    # Fast rejection: check if target_pkg has any candidate surviving locked_incoming & installed deps!
    inc_lock_t = locked_incoming[t_idx]
    if inc_lock_t:
        surviving_t = [
            ent
            for ent in target_allowed_entries
            if all(version_in_range(ent.vk, rng) for rng in inc_lock_t)
        ]
        if not surviving_t:
            return None
        target_allowed_entries = surviving_t

    # Collect raw valid candidates (filtered against missing installed deps & locked pkgs)
    # Candidate tuple: (version_str, vk, cost, out_reqs_tuple, out_req_map, is_clean, pref_rank)
    raw_cands: list[list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool, int]]] = [
        [] for _ in range(n)
    ]
    # Key incoming_ranges by id(rng) to avoid repeated dataclass VersionRange.__hash__ calls
    incoming_ranges: list[dict[int, VersionRange]] = [{} for _ in range(n)]
    for j in range(n):
        for dst_i, rng in base_reqs[j]:
            incoming_ranges[dst_i][id(rng)] = rng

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
            cost = _upgrade_slot_cost(eco, name, ent.vk, shared_slots)
            if zero_cost_only and cost > 0:
                continue
            ok = True
            for rng in inc_lock:
                if not version_in_range(ent.vk, rng):
                    ok = False
                    break
            if not ok:
                continue
            idx_reqs_l: list[tuple[int, VersionRange]] = []
            rmap_c: dict[int, VersionRange] = {}
            for req in ent.requires:
                dst_i = pkg_to_idx.get(req.package)
                if dst_i is None:
                    # Either not installed on dep (so invalid!) or outside component (impossible if installed!)
                    ok = False
                    break
                if (locked_mask & (1 << dst_i)) and not version_in_range(base_vks[dst_i], req.range):
                    ok = False
                    break
                idx_reqs_l.append((dst_i, req.range))
                rmap_c[dst_i] = req.range
            if not ok:
                continue
            in_pref = 1 if (pref_set is not None and ent.vk in pref_set) else 0
            out_list.append(
                (ent.version, ent.vk, cost, tuple(idx_reqs_l), rmap_c, ent.is_clean, idx_ent + (1000000 if in_pref else 0))
            )
            for dst_i, rng in idx_reqs_l:
                incoming_ranges[dst_i][id(rng)] = rng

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

    # Exact semantic bitmask deduplication & dominance pruning (100% sound & complete).
    # For each package `i`, represent every outgoing requirement on `dst_i` by the exact
    # bitmask of `all_vks[dst_i] = [base_vks[dst_i]] + [c.vk for c in raw_cands[dst_i]]` it allows.
    all_vks_per_pkg: list[list[VersionKey]] = [
        [base_vks[j]] + [c[1] for c in raw_cands[j]] for j in range(n)
    ]
    full_mask_per_pkg: list[int] = [(1 << len(all_vks_per_pkg[j])) - 1 for j in range(n)]

    # Cache (dst_i, id(rng)) -> bitmask over all_vks_per_pkg[dst_i] (avoids VersionRange.__hash__)
    range_mask_cache: dict[tuple[int, int], int] = {}

    def _get_out_mask(dst_i: int, rng: VersionRange) -> int:
        key = (dst_i, id(rng))
        m = range_mask_cache.get(key)
        if m is not None:
            return m
        lo = rng.introduced
        hi = rng.fixed
        m_val = 0
        for b_idx, vk_val in enumerate(all_vks_per_pkg[dst_i]):
            if (lo is None or vk_val >= lo) and (hi is None or vk_val < hi):
                m_val |= 1 << b_idx
        range_mask_cache[key] = m_val
        return m_val

    cands: list[list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool]]] = [
        [] for _ in range(n)
    ]
    for i in range(n):
        rc = raw_cands[i]
        if not rc:
            continue
        if len(rc) <= 1:
            cands[i] = [(c[0], c[1], c[2], c[3], c[4], c[5]) for c in rc]
            continue

        inc_tuple = tuple(incoming_ranges[i].values())
        out_nbrs_set: set[int] = set()
        for c in rc:
            for dst_i in c[4]:
                out_nbrs_set.add(dst_i)
        out_nbrs = tuple(sorted(out_nbrs_set))
        n_out = len(out_nbrs)

        # For target package when not deduplicating target advisories indiscriminately,
        # require target's clean flag / preference compatibility (exact closed-adv check via extra key).
        target_adv_masks = target_closed_masks if (i == t_idx and target_closed_masks is not None) else None

        kept_meta: list[tuple[int, int, tuple[int, ...], int, bool]] = []
        seen_exact: set[tuple[Any, ...]] = set()
        deduped: list[tuple[str, VersionKey, int, tuple[tuple[int, VersionRange], ...], dict[int, VersionRange], bool]] = []

        for c in rc:
            ver, vk, cost, out_reqs, rmap_c, is_clean, _ = c
            inc_m = 0
            for bit_i, rng in enumerate(inc_tuple):
                lo = rng.introduced
                hi = rng.fixed
                if (lo is None or vk >= lo) and (hi is None or vk < hi):
                    inc_m |= 1 << bit_i
            if n_out == 0:
                out_m_tup: tuple[int, ...] = ()
            else:
                out_m_tup = tuple(
                    _get_out_mask(dst_i, rmap_c[dst_i]) if dst_i in rmap_c else full_mask_per_pkg[dst_i]
                    for dst_i in out_nbrs
                )
            adv_m = target_adv_masks[ver] if target_adv_masks is not None else 0
            exact_sig = (cost, inc_m, out_m_tup, adv_m, is_clean if i == t_idx else False)
            if exact_sig in seen_exact:
                continue
            seen_exact.add(exact_sig)

            # Check dominance by any already-kept (higher-preference) candidate:
            # kept dominates c iff k_cost <= cost, k_inc >= inc_m, k_out[j] >= out_m[j],
            # and (for target) k_adv >= adv_m and (k_clean >= is_clean).
            dominated = False
            for k_cost, k_inc, k_out, k_adv, k_clean in kept_meta:
                if k_cost > cost:
                    continue
                if (k_inc & inc_m) != inc_m:
                    continue
                if i == t_idx:
                    if (k_adv & adv_m) != adv_m:
                        continue
                    if is_clean and not k_clean:
                        continue
                ok_out = True
                for j in range(n_out):
                    if (k_out[j] & out_m_tup[j]) != out_m_tup[j]:
                        ok_out = False
                        break
                if ok_out:
                    dominated = True
                    break
            if dominated:
                continue

            kept_meta.append((cost, inc_m, out_m_tup, adv_m, is_clean))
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
                lo = rng.introduced
                hi = rng.fixed
                if new_moved & (1 << dst):
                    dst_vk = base_vks[dst] if (locked_mask & (1 << dst)) else cands[dst][new_chosen[dst]][1]
                    if (lo is not None and dst_vk < lo) or (hi is not None and dst_vk >= hi):
                        return None
                else:
                    bvk = base_vks[dst]
                    if (lo is not None and bvk < lo) or (hi is not None and bvk >= hi):
                        new_must |= 1 << dst
                    old_dom = new_domains[dst]
                    if enable_propagation:
                        dst_cands = cands[dst]
                        filt_d: list[int] = []
                        for dci in old_dom:
                            cvk = dst_cands[dci][1]
                            if (lo is None or cvk >= lo) and (hi is None or cvk < hi):
                                filt_d.append(dci)
                        if len(filt_d) != len(old_dom):
                            if stats is not None:
                                stats.domain_prunings += len(old_dom) - len(filt_d)
                            new_domains[dst] = tuple(filt_d)
                        if (new_must & (1 << dst)) and not filt_d:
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
                    if rng_in is not None:
                        lo = rng_in.introduced
                        hi = rng_in.fixed
                        if (lo is not None and u_vk < lo) or (hi is not None and u_vk >= hi):
                            return None
                else:
                    rng_base = base_req_on[src].get(u)
                    if rng_base is not None:
                        lo = rng_base.introduced
                        hi = rng_base.fixed
                        if (lo is not None and u_vk < lo) or (hi is not None and u_vk >= hi):
                            new_must |= 1 << src
                    if enable_propagation:
                        old_dom = new_domains[src]
                        src_cands = cands[src]
                        filt_l: list[int] = []
                        for sci in old_dom:
                            rng_c = src_cands[sci][4].get(u)
                            if rng_c is None:
                                filt_l.append(sci)
                            else:
                                lo = rng_c.introduced
                                hi = rng_c.fixed
                                if (lo is None or u_vk >= lo) and (hi is None or u_vk < hi):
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

    def dfs_exists(
        moved_mask: int,
        must_move_mask: int,
        chosen_ci: dict[int, int],
        domains: list[tuple[int, ...]],
        slots_left: int,
    ) -> Optional[dict[int, int]]:
        if must_move_mask == 0:
            return dict(chosen_ci)
        if slots_left < 0:
            return None

        state_key: Optional[tuple[tuple[int, int], ...]] = None
        if enable_memo:
            state_key = tuple(sorted(chosen_ci.items()))
            if slots_left <= failed_max_slots.get(state_key, -1):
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
                    if slots_left > failed_max_slots.get(state_key, -1):
                        failed_max_slots[state_key] = slots_left
                return None
            if dlen < best_dom_len:
                best_dom_len = dlen
                best_u = u

        assert best_u >= 0
        if stats is not None:
            stats.branch_nodes += 1

        for ci in domains[best_u]:
            c_cost = cands[best_u][ci][2]
            if c_cost > slots_left:
                continue
            prop = assign_and_propagate(
                best_u,
                ci,
                moved_mask,
                must_move_mask,
                chosen_ci,
                domains,
                slots_left,
            )
            if prop is None:
                continue
            n_moved, n_must, n_chosen, n_doms, n_slots_left = prop
            res = dfs_exists(n_moved, n_must, n_chosen, n_doms, n_slots_left)
            if res is not None:
                return res

        if enable_memo and state_key is not None:
            if slots_left > failed_max_slots.get(state_key, -1):
                failed_max_slots[state_key] = slots_left
        return None

    init_domains = [tuple(range(len(cands[i]))) for i in range(n)]

    def _run_bounded(budget: int) -> Optional[dict[int, int]]:
        if budget < 0:
            return None
        for t_ci in init_domains[t_idx]:
            if cands[t_idx][t_ci][2] > budget:
                continue
            prop = assign_and_propagate(
                t_idx,
                t_ci,
                locked_mask,
                0,
                {},
                init_domains,
                budget,
            )
            if prop is None:
                continue
            n_moved, n_must, n_chosen, n_doms, n_slots_left = prop
            res = dfs_exists(n_moved, n_must, n_chosen, n_doms, n_slots_left)
            if res is not None:
                return res
        return None

    def _to_bundle(sol: dict[int, int]) -> dict[PackageKey, str]:
        return {(eco, pkgs[u]): cands[u][ci][0] for u, ci in sorted(sol.items())}

    # Fast single-upgrade pass before general propagation/search when possible
    has_zero_cost_target = bool(init_domains[t_idx] and cands[t_idx][init_domains[t_idx][0]][2] == 0)
    single_sol: Optional[dict[int, int]] = None
    for t_ci in init_domains[t_idx]:
        t_cand = cands[t_idx][t_ci]
        t_cost = t_cand[2]
        if t_cost > rem_slots:
            continue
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
            single_sol = {t_idx: t_ci}
            break

    if single_sol is not None:
        # Check whether a 0-cost bundle exists; otherwise the 1-cost single upgrade is optimal!
        zero_sol = _run_bounded(0)
        return _to_bundle(zero_sol if zero_sol is not None else single_sol)

    # No single upgrade sufficed: any valid bundle moves >= 2 packages.
    has_any_free = False
    max_possible_cost = 0
    for c_list in cands:
        if c_list:
            max_possible_cost += 1
            if c_list[0][2] == 0:
                has_any_free = True
    min_bundle_cost = 0 if has_any_free else 2
    eff_max = min(rem_slots, max_possible_cost)
    if eff_max < min_bundle_cost:
        return None

    if not minimize_slots:
        res = _run_bounded(eff_max)
        return _to_bundle(res) if res is not None else None

    # Hybrid Feasibility-First + Iterative-Deepening Cost Minimization:
    # 1. Prove feasibility once at `eff_max` (instant exit on infeasible instances!).
    # 2. If feasible with cost > min_bundle_cost, iteratively deepen `budget = min_bundle_cost..found_cost-1`
    #    returning the very first hit (guaranteed globally minimum slot cost!).
    first_sol = _run_bounded(eff_max)
    if first_sol is None:
        return None
    found_cost = sum(cands[u][ci][2] for u, ci in first_sol.items())
    if found_cost <= min_bundle_cost:
        return _to_bundle(first_sol)

    for budget in range(min_bundle_cost, found_cost):
        better = _run_bounded(budget)
        if better is not None:
            return _to_bundle(better)
    return _to_bundle(first_sol)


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
    component_cache: Optional[dict[Any, Optional[dict[PackageKey, str]]]] = None,
    precomputed_graph: Optional[
        tuple[
            set[str],
            dict[str, VersionKey],
            dict[str, tuple[RequirementSpec, ...]],
            set[str],
            dict[str, set[str]],
        ]
    ] = None,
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
    zero_only = rem_slots == 0
    if zero_only and (eco == "plain" or not shared_slots):
        return None
    run_vk = resolve_vk(ctx, eco, running_ver)
    adv_list = list(closing_advisories)
    if not adv_list:
        return None

    avail = catalog.get_available(target_pkg)
    if not avail:
        return None

    target_name = target_pkg[1]
    target_entries: list[ReleaseEntry] = []
    target_closed_masks: Optional[dict[str, int]] = {} if (len(adv_list) > 1 and not require_close_all) else None
    for ent in avail:
        if ent.vk <= run_vk:
            continue
        if zero_only and (eco, target_name, ent.vk) not in shared_slots:
            continue
        if require_close_all:
            if not is_version_affected(ent.vk, adv_list):
                target_entries.append(ent)
        elif target_closed_masks is not None:
            cmask = 0
            for b_i, adv in enumerate(adv_list):
                if not version_in_ranges(ent.vk, adv.ranges):
                    cmask |= 1 << b_i
            if cmask:
                target_entries.append(ent)
                target_closed_masks[ent.version] = cmask
        else:
            if not version_in_ranges(ent.vk, adv_list[0].ranges):
                target_entries.append(ent)

    if not target_entries:
        return None

    comp = _extract_component(
        ctx,
        catalog,
        dep,
        eco,
        existing_dep_upgrades,
        target_name,
        precomputed_graph=precomputed_graph,
    )
    if comp is None:
        return None
    comp_pkgs, all_base_vks, _, _ = comp

    cache_key: Any = None
    if component_cache is not None and not existing_dep_upgrades and not shared_slots and preferred_versions is None:
        cache_key = (
            eco,
            target_name,
            tuple((p, all_base_vks[p]) for p in comp_pkgs),
            tuple(sorted(a.advisory_id for a in adv_list)),
            require_close_all,
            minimize_slots,
            prefer_clean_newest,
            rem_slots,
        )
        if cache_key in component_cache:
            cached = component_cache[cache_key]
            return dict(cached) if cached is not None else None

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
        precomputed_comp=comp,
        target_closed_masks=target_closed_masks,
        zero_cost_only=zero_only,
    )
    if model is None:
        if cache_key is not None and component_cache is not None:
            component_cache[cache_key] = None
        return None

    result = _solve_csp(
        model,
        rem_slots,
        minimize_slots=minimize_slots,
        enable_propagation=enable_propagation,
        enable_memo=enable_memo,
        stats=stats,
    )
    if cache_key is not None and component_cache is not None:
        component_cache[cache_key] = dict(result) if result is not None else None
    return result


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
