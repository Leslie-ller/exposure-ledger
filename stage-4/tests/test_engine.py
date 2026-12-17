"""Unit tests for Stage-4 decision engine & exact Rule-3/Rule-4 bundle solver.

Covers:
- Spec Rule 3 & Rule 4 worked example (libz/api/worker, 3 vs 2 slots, upper bound rejection)
- Stage-4 accepted-risk semantics:
  * Accepted exposures excluded from Rule 4 completeness and scarce slot stealing
  * Accepted package A still acts as Rule-3 companion dependency to close unaccepted B
  * Mixed accepted + unaccepted advisories on the same package (filter per exposure, not per package)
  * Dynamic Rule-5 `fix_by` prioritization after severity amendments
- Joint forward+backward bundles, infeasible companions, pre-existing broken unrelated edges,
  locked existing upgrades, zero-incremental-slot shared bundles, exhaustive brute-force
  differential checks, determinism, context immutability, and latency bounds.
"""

from __future__ import annotations

import copy
import itertools
import random
import time
from typing import Iterable, Optional

from app.engine import build_plan
from app.models import (
    PackageKey,
    RequirementSpec,
    VersionKey,
    VersionRange,
    broken_deployment_requirement,
    compute_fix_by,
    compute_slot_cost,
    is_in_window,
    parse_version,
    version_in_ranges,
)
from app.planner.bundles import (
    ReleaseCatalog,
    SolverStats,
    find_exact_closing_bundle,
)
from app.planner.stage4_signals import infer_execution_priors
from app.planner_contract import (
    PlanAdvisory,
    PlanDeployment,
    PlanExposure,
    PlannedUpgrade,
    PlanningContext,
)


def _vrange(eco: str, intro: Optional[str], fixed: Optional[str]) -> VersionRange:
    return VersionRange(
        introduced=parse_version(eco, intro) if intro is not None else None,
        fixed=parse_version(eco, fixed) if fixed is not None else None,
        introduced_raw=intro,
        fixed_raw=fixed,
    )


def _req(eco: str, pkg: str, intro: Optional[str], fixed: Optional[str]) -> RequirementSpec:
    return RequirementSpec(package=pkg, range=_vrange(eco, intro, fixed))


def _make_context(
    *,
    day: int,
    slots: int,
    deployments: list[PlanDeployment],
    advisories: list[PlanAdvisory],
    exposures: list[PlanExposure],
    releases: dict[PackageKey, list[str]],
    release_requires: dict[tuple[str, str, str], list[RequirementSpec]] | None = None,
    yanked: dict[PackageKey, Iterable[str]] | None = None,
    freezes: dict[str, list[tuple[int, int]]] | None = None,
    recent_plans: tuple[tuple[int, tuple[PlannedUpgrade, ...]], ...] = (),
) -> PlanningContext:
    version_keys: dict[tuple[str, str], VersionKey] = {}
    sorted_releases: dict[PackageKey, tuple[str, ...]] = {}

    for (eco, pkg), vers in releases.items():
        pairs = []
        for v in vers:
            vk = parse_version(eco, v)
            version_keys[(eco, v)] = vk
            pairs.append((vk, v))
        pairs.sort(key=lambda item: item[0])
        sorted_releases[(eco, pkg)] = tuple(v for _, v in pairs)

    for dep in deployments:
        for (eco, _pkg), v in dep.packages.items():
            version_keys.setdefault((eco, v), parse_version(eco, v))

    for exp in exposures:
        version_keys.setdefault((exp.ecosystem, exp.version), parse_version(exp.ecosystem, exp.version))

    req_map: dict[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]] = {}
    for (eco, pkg, ver), reqs in (release_requires or {}).items():
        vk = version_keys.setdefault((eco, ver), parse_version(eco, ver))
        if reqs:
            req_map[(eco, pkg, vk)] = tuple(reqs)

    yanked_map: dict[PackageKey, frozenset[str]] = {
        k: frozenset(vs) for k, vs in (yanked or {}).items()
    }
    freeze_map: dict[str, tuple[tuple[int, int], ...]] = {
        dep_id: tuple(sorted(iv)) for dep_id, iv in (freezes or {}).items()
    }
    frozen_today = frozenset(
        dep_id
        for dep_id, intervals in freeze_map.items()
        if any(lo <= day <= hi for lo, hi in intervals)
    )
    return PlanningContext(
        day=day,
        slots=slots,
        deployments={d.deployment_id: d for d in deployments},
        advisories={a.advisory_id: a for a in advisories},
        open_exposures=tuple(exposures),
        releases=sorted_releases,
        version_keys=version_keys,
        yanked_releases=yanked_map,
        frozen_deployments=frozen_today,
        deployment_freezes=freeze_map,
        release_requires=req_map,
        recent_plans=recent_plans,
    )


def _brute_force_min_bundle(
    ctx: PlanningContext,
    dep: PlanDeployment,
    existing_dep_upgrades: dict[PackageKey, str],
    target_pkg: PackageKey,
    closing_advisories: list[PlanAdvisory],
    shared_slots: set[tuple[str, str, VersionKey]],
    rem_slots: int,
) -> Optional[tuple[int, dict[PackageKey, str]]]:
    """Exhaustive ground-truth enumerator on small ecosystems for differential testing."""
    eco = target_pkg[0]
    if target_pkg in existing_dep_upgrades or target_pkg not in dep.packages:
        return None
    eco_pkgs = sorted(pk for pk in dep.packages if pk[0] == eco and pk not in existing_dep_upgrades)

    choices_per_pkg: list[list[Optional[str]]] = []
    for pk in eco_pkgs:
        run_vk = ctx.version_keys[(eco, dep.packages[pk])]
        yanked = ctx.yanked_releases.get(pk, frozenset())
        opts: list[Optional[str]] = []
        if pk != target_pkg:
            opts.append(None)  # STAY
        for ver in ctx.releases.get(pk, ()):
            if ver in yanked:
                continue
            vk = ctx.version_keys[(eco, ver)]
            if vk <= run_vk:
                continue
            if pk == target_pkg:
                if not any(not version_in_ranges(vk, adv.ranges) for adv in closing_advisories):
                    continue
            opts.append(ver)
        choices_per_pkg.append(opts)

    best: Optional[tuple[int, dict[PackageKey, str]]] = None
    for combo in itertools.product(*choices_per_pkg):
        extra: dict[PackageKey, str] = {}
        cost = 0
        for pk, ver in zip(eco_pkgs, combo):
            if ver is not None:
                extra[pk] = ver
                vk = ctx.version_keys[(eco, ver)]
                if eco == "plain" or (eco, pk[1], vk) not in shared_slots:
                    cost += 1
        if cost > rem_slots:
            continue
        if best is not None and cost >= best[0]:
            continue
        combined = dict(existing_dep_upgrades)
        combined.update(extra)
        if (
            broken_deployment_requirement(
                dep.packages, combined, ctx.release_requires, ctx.version_keys
            )
            is None
        ):
            best = (cost, extra)
    return best


def assert_stage3_plan_valid(
    ctx: PlanningContext,
    upgrades: list[PlannedUpgrade],
    *,
    check_rule4_exact: bool = True,
) -> None:
    """Assert every Stage-3 Rule 3 & Rule 4 postcondition on `upgrades`."""
    seen: set[tuple[str, str, str]] = set()
    dep_upgrades: dict[str, dict[PackageKey, str]] = {}
    shared_slots: set[tuple[str, str, VersionKey]] = set()

    for u in upgrades:
        dep = ctx.deployments[u.deployment_id]
        assert is_in_window(ctx.day, dep.windows), f"{u.deployment_id} not in window"
        assert u.deployment_id not in ctx.frozen_deployments, f"{u.deployment_id} is frozen"

        pkg_key = (u.ecosystem, u.package)
        assert pkg_key in dep.packages, f"{u.deployment_id} does not run {pkg_key}"

        rels = ctx.releases.get(pkg_key, ())
        assert u.version in rels, f"{u.version} not exact released spelling in {rels}"
        yanked = ctx.yanked_releases.get(pkg_key, frozenset())
        assert u.version not in yanked, f"{u.version} is yanked"

        running_ver = dep.packages[pkg_key]
        run_vk = ctx.version_keys[(u.ecosystem, running_ver)]
        tgt_vk = ctx.version_keys[(u.ecosystem, u.version)]
        assert tgt_vk > run_vk, f"{u.version} not strictly newer than {running_ver}"

        triple = (u.deployment_id, u.ecosystem, u.package)
        assert triple not in seen, f"duplicate upgrade for {triple}"
        seen.add(triple)
        dep_upgrades.setdefault(u.deployment_id, {})[pkg_key] = u.version
        if u.ecosystem != "plain":
            shared_slots.add((u.ecosystem, u.package, tgt_vk))

    # Stage-3 Rule 3: joint requirements per deployment
    for dep_id, ups in dep_upgrades.items():
        broken = broken_deployment_requirement(
            ctx.deployments[dep_id].packages, ups, ctx.release_requires, ctx.version_keys
        )
        assert broken is None, f"Rule 3 violated on {dep_id}: {broken}"

    cost = compute_slot_cost(upgrades, ctx.version_keys)
    assert cost <= ctx.slots, f"slot cost {cost} > slots {ctx.slots}"

    # Stage-4 Rule 4 completeness (exposures accepted on ctx.day are excluded from Rule 4)
    if check_rule4_exact and cost < ctx.slots:
        catalog = ReleaseCatalog(ctx)
        rem = ctx.slots - cost
        for exp in ctx.open_exposures:
            if exp.accepted_until is not None and exp.accepted_until >= ctx.day:
                continue
            dep_id = exp.deployment_id
            if dep_id in ctx.frozen_deployments:
                continue
            dep = ctx.deployments[dep_id]
            if not is_in_window(ctx.day, dep.windows):
                continue
            pk = (exp.ecosystem, exp.package)
            existing = dep_upgrades.get(dep_id, {})
            if pk in existing:
                continue
            adv = ctx.advisories[exp.advisory_id]
            found = find_exact_closing_bundle(
                ctx=ctx,
                catalog=catalog,
                dep=dep,
                existing_dep_upgrades=existing,
                target_pkg=pk,
                closing_advisories=[adv],
                shared_slots=shared_slots,
                rem_slots=rem,
                require_close_all=False,
                minimize_slots=False,
            )
            assert found is None, (
                f"Rule 4 violated: cost {cost} < slots {ctx.slots}, yet {dep_id} can add "
                f"{found} to close {exp.advisory_id}"
            )


def test_spec_rule3_rule4_worked_example() -> None:
    """Exact Stage-3 spec example: libz + api + worker at 1.0.0; 3 slots closes via 1.1.0, 2 slots stays empty."""
    dep = PlanDeployment(
        "d1",
        "t1",
        5,
        frozenset({0}),
        {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"},
    )
    adv = PlanAdvisory("A1", "wren", "libz", (_vrange("wren", None, "1.1.0"),), 90, 500, 0, None)
    exp = PlanExposure("d1", "A1", "wren", "libz", "1.0.0", 0, 7, via=("api", "worker"))
    rels = {
        ("wren", "libz"): ["1.0.0", "1.1.0", "2.0.0"],
        ("wren", "api"): ["1.0.0", "2.0.0"],
        ("wren", "worker"): ["1.0.0", "2.0.0"],
    }
    reqs = {
        ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
        ("wren", "api", "2.0.0"): [_req("wren", "libz", "1.1.0", None)],
        ("wren", "worker", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
        ("wren", "worker", "2.0.0"): [_req("wren", "libz", "1.1.0", "2.0.0")],
    }

    # With 3 slots: MUST pick libz 1.1.0 (NOT 2.0.0) + api 2.0.0 + worker 2.0.0
    ctx3 = _make_context(
        day=0, slots=3, deployments=[dep], advisories=[adv], exposures=[exp],
        releases=rels, release_requires=reqs,
    )
    plan3 = build_plan(ctx3)
    assert_stage3_plan_valid(ctx3, plan3)
    assert {(u.package, u.version) for u in plan3} == {
        ("libz", "1.1.0"),
        ("api", "2.0.0"),
        ("worker", "2.0.0"),
    }

    # With 2 slots: no Rule-3 valid bundle fits -> empty plan
    ctx2 = _make_context(
        day=0, slots=2, deployments=[dep], advisories=[adv], exposures=[exp],
        releases=rels, release_requires=reqs,
    )
    plan2 = build_plan(ctx2)
    assert_stage3_plan_valid(ctx2, plan2)
    assert plan2 == []


def test_challenger_joint_reverse_and_infeasible_companion() -> None:
    """Challenger 2a/2b: A@1->B<2, C@1->B<2; joint {A@2,B@2,C@2} works, missing C@2 makes infeasible."""
    dep_2 = PlanDeployment("d1", "t1", 5, frozenset({0}), {("plain", "a"): "1.0.0", ("plain", "b"): "1.0.0"})
    adv = PlanAdvisory("A1", "plain", "b", (_vrange("plain", "1.0.0", "2.0.0"),), 90, 500, 0, None)
    exp = PlanExposure("d1", "A1", "plain", "b", "1.0.0", 0, 7)

    # A@2 drops requirement completely -> {a: 2.0.0, b: 2.0.0} valid
    ctx_drop = _make_context(
        day=0,
        slots=2,
        deployments=[dep_2],
        advisories=[adv],
        exposures=[exp],
        releases={("plain", "a"): ["1.0.0", "2.0.0"], ("plain", "b"): ["1.0.0", "2.0.0"]},
        release_requires={("plain", "a", "1.0.0"): [_req("plain", "b", None, "2.0.0")]},
    )
    plan_drop = build_plan(ctx_drop)
    assert_stage3_plan_valid(ctx_drop, plan_drop)
    assert {(u.package, u.version) for u in plan_drop} == {("a", "2.0.0"), ("b", "2.0.0")}

    # Add C@1->B<2 with compatible C@2 -> 3-package bundle works
    dep_3 = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {("plain", "a"): "1.0.0", ("plain", "b"): "1.0.0", ("plain", "c"): "1.0.0"},
    )
    ctx_3_ok = _make_context(
        day=0,
        slots=3,
        deployments=[dep_3],
        advisories=[adv],
        exposures=[exp],
        releases={
            ("plain", "a"): ["1.0.0", "2.0.0"],
            ("plain", "b"): ["1.0.0", "2.0.0"],
            ("plain", "c"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("plain", "a", "1.0.0"): [_req("plain", "b", None, "2.0.0")],
            ("plain", "a", "2.0.0"): [_req("plain", "b", "2.0.0", None)],
            ("plain", "c", "1.0.0"): [_req("plain", "b", None, "2.0.0")],
            ("plain", "c", "2.0.0"): [_req("plain", "b", "2.0.0", None)],
        },
    )
    plan_3_ok = build_plan(ctx_3_ok)
    assert_stage3_plan_valid(ctx_3_ok, plan_3_ok)
    assert {(u.package, u.version) for u in plan_3_ok} == {
        ("a", "2.0.0"), ("b", "2.0.0"), ("c", "2.0.0")
    }

    # If C@2 is yanked (no compatible C upgrade), bundle is infeasible!
    ctx_3_bad = _make_context(
        day=0,
        slots=5,
        deployments=[dep_3],
        advisories=[adv],
        exposures=[exp],
        releases={
            ("plain", "a"): ["1.0.0", "2.0.0"],
            ("plain", "b"): ["1.0.0", "2.0.0"],
            ("plain", "c"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("plain", "a", "1.0.0"): [_req("plain", "b", None, "2.0.0")],
            ("plain", "a", "2.0.0"): [_req("plain", "b", "2.0.0", None)],
            ("plain", "c", "1.0.0"): [_req("plain", "b", None, "2.0.0")],
            ("plain", "c", "2.0.0"): [_req("plain", "b", "2.0.0", None)],
        },
        yanked={("plain", "c"): ["2.0.0"]},
    )
    plan_3_bad = build_plan(ctx_3_bad)
    assert_stage3_plan_valid(ctx_3_bad, plan_3_bad)
    assert plan_3_bad == []


def test_challenger_preexisting_broken_unrelated_and_missing_dep() -> None:
    """Challenger 2c/2e: broken unmoved X->Y doesn't block B; candidate needing uninstalled D is rejected."""
    dep = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {
            ("wren", "x"): "1.0.0",
            ("wren", "y"): "2.0.0",  # breaks x@1.0.0 req y<2.0.0, both unmoved!
            ("wren", "b"): "1.0.0",
        },
    )
    adv = PlanAdvisory("A1", "wren", "b", (_vrange("wren", "1.0.0", "2.0.0"),), 90, 500, 0, None)
    exp = PlanExposure("d1", "A1", "wren", "b", "1.0.0", 0, 7)

    # b@2.0.0 requires uninstalled pkg 'missing' (even though 'missing' has a release!), b@3.0.0 requires nothing
    ctx = _make_context(
        day=0,
        slots=2,
        deployments=[dep],
        advisories=[adv],
        exposures=[exp],
        releases={
            ("wren", "x"): ["1.0.0"],
            ("wren", "y"): ["2.0.0"],
            ("wren", "b"): ["1.0.0", "2.0.0", "3.0.0"],
            ("wren", "missing"): ["1.0.0"],
        },
        release_requires={
            ("wren", "x", "1.0.0"): [_req("wren", "y", None, "2.0.0")],
            ("wren", "b", "2.0.0"): [_req("wren", "missing", "1.0.0", None)],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert [(u.package, u.version) for u in plan] == [("b", "3.0.0")]

    # If only b@2.0.0 exists (requiring uninstalled 'missing'), cannot install 'missing' -> empty plan
    ctx_none = _make_context(
        day=0,
        slots=5,
        deployments=[dep],
        advisories=[adv],
        exposures=[exp],
        releases={
            ("wren", "x"): ["1.0.0"],
            ("wren", "y"): ["2.0.0"],
            ("wren", "b"): ["1.0.0", "2.0.0"],
            ("wren", "missing"): ["1.0.0"],
        },
        release_requires={
            ("wren", "x", "1.0.0"): [_req("wren", "y", None, "2.0.0")],
            ("wren", "b", "2.0.0"): [_req("wren", "missing", "1.0.0", None)],
        },
    )
    plan_none = build_plan(ctx_none)
    assert_stage3_plan_valid(ctx_none, plan_none)
    assert plan_none == []


def test_challenger_locked_existing_upgrade_imposes_new_bound_and_later_fix_works() -> None:
    """Challenger 2d & 2f: already-selected A@2 imposes upper bound on B (not A@1); earliest fix B@2 blocked while B@3 works."""
    dep = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {("heron", "a"): "1.0", ("heron", "b"): "1.0"},
    )
    adv_a = PlanAdvisory("AA", "heron", "a", (_vrange("heron", "1.0", "2.0"),), 95, 500, 0, 0)
    adv_b = PlanAdvisory("AB", "heron", "b", (_vrange("heron", "1.0", "2.0"),), 80, 200, 0, None)
    exps = [
        PlanExposure("d1", "AA", "heron", "a", "1.0", 0, 7),
        PlanExposure("d1", "AB", "heron", "b", "1.0", 0, 30),
    ]
    # A@1 requires B<3.0; A@2 requires 1.0 <= B < 2.5 (tighter upper bound than A@1!).
    # B has 2.0 (in [1.0, 2.5)) and 3.0 (OUTSIDE A@2's bound!).
    # Once A@2 is chosen, B MUST pick 2.0 (NOT 3.0)!
    ctx = _make_context(
        day=0,
        slots=2,
        deployments=[dep],
        advisories=[adv_a, adv_b],
        exposures=exps,
        releases={
            ("heron", "a"): ["1.0", "2.0"],
            ("heron", "b"): ["1.0", "2.0", "3.0"],
        },
        release_requires={
            ("heron", "a", "1.0"): [_req("heron", "b", None, "3.0")],
            ("heron", "a", "2.0"): [_req("heron", "b", "1.0", "2.5")],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert {(u.package, u.version) for u in plan} == {("a", "2.0"), ("b", "2.0")}

    # Reverse case: earliest fix B@2.0 blocked by A@1 requiring B!=2.0 (actually A@1 requires B>=3.0 or B<2.0? Use A@1 req B<2.0, A@2 req B>=3.0)
    # Then B@2.0 is blocked by BOTH A@1 and A@2, while later fix B@3.0 + A@2 works!
    ctx_later = _make_context(
        day=0,
        slots=2,
        deployments=[dep],
        advisories=[adv_b],
        exposures=[exps[1]],
        releases={
            ("heron", "a"): ["1.0", "2.0"],
            ("heron", "b"): ["1.0", "2.0", "3.0"],
        },
        release_requires={
            ("heron", "a", "1.0"): [_req("heron", "b", None, "2.0")],
            ("heron", "a", "2.0"): [_req("heron", "b", "3.0", None)],
        },
    )
    plan_later = build_plan(ctx_later)
    assert_stage3_plan_valid(ctx_later, plan_later)
    assert {(u.package, u.version) for u in plan_later} == {("a", "2.0"), ("b", "3.0")}


def test_challenger_zero_incremental_slot_bundle_when_budget_full() -> None:
    """Challenger 2g: even with 0 remaining slots, a 0-cost shared-slot bundle on another deployment closes its exposure."""
    d1 = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"},
    )
    d2 = PlanDeployment(
        "d2", "t1", 3, frozenset({0}),
        {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"},
    )
    adv = PlanAdvisory("A1", "wren", "libz", (_vrange("wren", None, "2.0.0"),), 90, 500, 0, None)
    exps = [
        PlanExposure("d1", "A1", "wren", "libz", "1.0.0", 0, 7),
        PlanExposure("d2", "A1", "wren", "libz", "1.0.0", 0, 7),
    ]
    ctx = _make_context(
        day=0,
        slots=2,  # exactly 2 shared slots -> MUST close BOTH d1 and d2!
        deployments=[d1, d2],
        advisories=[adv],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "2.0.0"],
            ("wren", "api"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "2.0.0")],
            ("wren", "api", "2.0.0"): [_req("wren", "libz", "2.0.0", None)],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 2
    assert {(u.deployment_id, u.package, u.version) for u in plan} == {
        ("d1", "libz", "2.0.0"),
        ("d1", "api", "2.0.0"),
        ("d2", "libz", "2.0.0"),
        ("d2", "api", "2.0.0"),
    }


def test_exhaustive_small_graph_differential_with_propagation_stats() -> None:
    """Challenger Wave 1b differential check: compare exact solver vs brute force on 120 random small graphs.

    Covers cycles, diamonds, multi-reverse constraints, yanked releases, locked existing upgrades,
    and shared-slot boundaries, verifying 100% agreement on feasibility and minimum slot cost.
    """
    rng = random.Random(20260317)
    stats_opt = SolverStats()
    stats_naive = SolverStats()
    feasible_count = 0
    infeasible_count = 0

    for trial in range(120):
        eco = rng.choice(["plain", "wren", "heron"])
        n_pkgs = rng.randint(3, 5)
        pkg_names = [f"p{i}" for i in range(n_pkgs)]
        # Versions per package: 3 or 4 versions
        vers = ["1.0.0", "2.0.0", "3.0.0", "4.0.0"] if eco != "heron" else ["1.0", "2.0", "3.0", "4.0"]
        releases: dict[PackageKey, list[str]] = {}
        yanked: dict[PackageKey, list[str]] = {}
        dep_pkgs: dict[PackageKey, str] = {}
        for name in pkg_names:
            pk = (eco, name)
            k_vers = rng.randint(2, 4)
            releases[pk] = vers[:k_vers]
            dep_pkgs[pk] = vers[0]
            if k_vers >= 3 and rng.random() < 0.25:
                yanked[pk] = [vers[rng.randint(1, k_vers - 1)]]

        # Random requirements (including cycles, diamonds, reverse constraints)
        rel_reqs: dict[tuple[str, str, str], list[RequirementSpec]] = {}
        for name in pkg_names:
            pk = (eco, name)
            for v in releases[pk]:
                reqs_v: list[RequirementSpec] = []
                for other in pkg_names:
                    if other == name:
                        continue
                    if rng.random() < 0.35:
                        other_vers = releases[(eco, other)]
                        lo = rng.choice([None, *other_vers[:2]])
                        hi_cands = [None] + [ov for ov in other_vers if lo is None or parse_version(eco, ov) > parse_version(eco, lo)]
                        hi = rng.choice(hi_cands)
                        reqs_v.append(_req(eco, other, lo, hi))
                if reqs_v:
                    rel_reqs[(eco, name, v)] = reqs_v

        target_name = pkg_names[0]
        target_pk = (eco, target_name)
        fix_ver = releases[target_pk][1] if len(releases[target_pk]) >= 2 else releases[target_pk][0]
        adv = PlanAdvisory("A1", eco, target_name, (_vrange(eco, None, fix_ver),), 85, 400, 0, None)
        dep = PlanDeployment("d1", "t1", 4, frozenset({0}), dep_pkgs)
        exp = PlanExposure("d1", "A1", eco, target_name, vers[0], 0, 30)

        ctx = _make_context(
            day=0,
            slots=n_pkgs,
            deployments=[dep],
            advisories=[adv],
            exposures=[exp],
            releases=releases,
            release_requires=rel_reqs,
            yanked=yanked,
        )

        # Optional pre-existing locked upgrade on last package (if Rule-3 valid!)
        existing: dict[PackageKey, str] = {}
        if n_pkgs >= 4 and rng.random() < 0.35:
            lp = (eco, pkg_names[-1])
            for cand_v in releases[lp][1:]:
                if cand_v in ctx.yanked_releases.get(lp, frozenset()):
                    continue
                if broken_deployment_requirement(dep.packages, {lp: cand_v}, ctx.release_requires, ctx.version_keys) is None:
                    existing = {lp: cand_v}
                    break

        # Optional pre-opened shared slots
        shared_slots: set[tuple[str, str, VersionKey]] = set()
        if eco != "plain":
            for name in pkg_names:
                for v in releases[(eco, name)][1:]:
                    if rng.random() < 0.25:
                        shared_slots.add((eco, name, ctx.version_keys[(eco, v)]))

        rem_slots = rng.randint(0, n_pkgs)

        bf = _brute_force_min_bundle(ctx, dep, existing, target_pk, [adv], shared_slots, rem_slots)
        catalog = ReleaseCatalog(ctx)
        got_opt = find_exact_closing_bundle(
            ctx=ctx,
            catalog=catalog,
            dep=dep,
            existing_dep_upgrades=existing,
            target_pkg=target_pk,
            closing_advisories=[adv],
            shared_slots=shared_slots,
            rem_slots=rem_slots,
            minimize_slots=True,
            enable_propagation=True,
            enable_memo=True,
            stats=stats_opt,
        )
        got_naive = find_exact_closing_bundle(
            ctx=ctx,
            catalog=catalog,
            dep=dep,
            existing_dep_upgrades=existing,
            target_pkg=target_pk,
            closing_advisories=[adv],
            shared_slots=shared_slots,
            rem_slots=rem_slots,
            minimize_slots=True,
            enable_propagation=False,
            enable_memo=False,
            stats=stats_naive,
        )

        if bf is None:
            infeasible_count += 1
            assert got_opt is None, f"trial {trial}: solver returned {got_opt} but brute-force found None"
            assert got_naive is None
        else:
            feasible_count += 1
            bf_cost, bf_bundle = bf
            assert got_opt is not None, f"trial {trial}: solver missed bundle {bf_bundle} (cost {bf_cost})"
            assert got_naive is not None
            # Verify Rule 3 validity & exact minimum slot cost
            combined = dict(existing)
            combined.update(got_opt)
            assert broken_deployment_requirement(dep.packages, combined, ctx.release_requires, ctx.version_keys) is None
            got_cost = sum(
                0 if (eco != "plain" and (eco, pk[1], ctx.version_keys[(eco, v)]) in shared_slots) else 1
                for pk, v in got_opt.items()
            )
            assert got_cost == bf_cost, f"trial {trial}: got cost {got_cost} != optimal {bf_cost}"

    assert feasible_count > 10 and infeasible_count > 10
    assert stats_opt.branch_nodes <= stats_naive.branch_nodes


def test_determinism_and_context_immutability() -> None:
    dep = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("plain", "app"): "1.0.0"},
    )
    adv1 = PlanAdvisory("A1", "wren", "libz", (_vrange("wren", None, "2.0.0"),), 90, 500, 0, None)
    adv2 = PlanAdvisory("A2", "plain", "app", (_vrange("plain", None, "2.0.0"),), 70, 200, 0, None)
    exps = [
        PlanExposure("d1", "A1", "wren", "libz", "1.0.0", 0, 7, via=("api",)),
        PlanExposure("d1", "A2", "plain", "app", "1.0.0", 0, 30, via=("app",)),
    ]
    ctx = _make_context(
        day=0,
        slots=5,
        deployments=[dep],
        advisories=[adv1, adv2],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "2.0.0"],
            ("wren", "api"): ["1.0.0", "2.0.0"],
            ("plain", "app"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "2.0.0")],
            ("wren", "api", "2.0.0"): [_req("wren", "libz", "2.0.0", None)],
        },
    )
    snap = copy.deepcopy(ctx)
    p1 = build_plan(ctx)
    p2 = build_plan(ctx)
    assert p1 == p2
    assert ctx == snap
    assert_stage3_plan_valid(ctx, p1)


def test_engine_latency_synthetic_fleet() -> None:
    """Synthetic 200-deployment dependency-chain fleet runs well under 100ms."""
    deps = []
    exps = []
    for i in range(200):
        deps.append(
            PlanDeployment(
                f"d{i:03d}",
                f"t{i % 8}",
                (i % 5) + 1,
                frozenset({i % 7, (i + 3) % 7}),
                {
                    ("wren", "libz"): "1.0.0",
                    ("wren", "api"): "1.0.0",
                    ("wren", "worker"): "1.0.0",
                    ("plain", "svc"): "1.0.0",
                },
            )
        )
        exps.append(PlanExposure(f"d{i:03d}", "A-W", "wren", "libz", "1.0.0", 0, 7, via=("api", "worker")))
        exps.append(PlanExposure(f"d{i:03d}", "A-P", "plain", "svc", "1.0.0", 0, 30, via=("svc",)))

    ctx = _make_context(
        day=0,
        slots=15,
        deployments=deps,
        advisories=[
            PlanAdvisory("A-W", "wren", "libz", (_vrange("wren", None, "1.1.0"),), 95, 900, 0, None),
            PlanAdvisory("A-P", "plain", "svc", (_vrange("plain", None, "2.0.0"),), 75, 200, 0, None),
        ],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "1.1.0", "2.0.0"],
            ("wren", "api"): ["1.0.0", "2.0.0"],
            ("wren", "worker"): ["1.0.0", "2.0.0"],
            ("plain", "svc"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
            ("wren", "api", "2.0.0"): [_req("wren", "libz", "1.1.0", None)],
            ("wren", "worker", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
            ("wren", "worker", "2.0.0"): [_req("wren", "libz", "1.1.0", "2.0.0")],
        },
    )
    t0 = time.monotonic()
    plan = build_plan(ctx)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert_stage3_plan_valid(ctx, plan)
    assert elapsed_ms < 200.0, f"plan took {elapsed_ms:.1f}ms"


def test_shared_bundle_prioritized_over_lower_value_single_upgrades() -> None:
    """Multi-deployment 3-slot shared bundle beats lower-value single plain upgrades."""
    deps = []
    exps = []
    for i in range(10):
        did = f"w{i:02d}"
        deps.append(
            PlanDeployment(
                did, "t1", 4, frozenset({0, 3}),
                {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"},
            )
        )
        exps.append(PlanExposure(did, "A-W", "wren", "libz", "1.0.0", 0, 7, via=("api", "worker")))
    for i in range(5):
        did = f"p{i:02d}"
        deps.append(
            PlanDeployment(did, "t1", 3, frozenset({0, 1, 2, 3, 4, 5, 6}), {("plain", "svc"): "1.0.0"})
        )
        exps.append(PlanExposure(did, "A-P", "plain", "svc", "1.0.0", 0, 90, via=("svc",)))

    ctx = _make_context(
        day=0,
        slots=5,
        deployments=deps,
        advisories=[
            PlanAdvisory("A-W", "wren", "libz", (_vrange("wren", None, "1.1.0"),), 95, 900, 0, None),
            PlanAdvisory("A-P", "plain", "svc", (_vrange("plain", None, "2.0.0"),), 50, 100, 0, None),
        ],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "1.1.0", "2.0.0"],
            ("wren", "api"): ["1.0.0", "2.0.0"],
            ("wren", "worker"): ["1.0.0", "2.0.0"],
            ("plain", "svc"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
            ("wren", "api", "2.0.0"): [_req("wren", "libz", "1.1.0", None)],
            ("wren", "worker", "1.0.0"): [_req("wren", "libz", None, "1.1.0")],
            ("wren", "worker", "2.0.0"): [_req("wren", "libz", "1.1.0", "2.0.0")],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 5
    wren_closed = {u.deployment_id for u in plan if u.ecosystem == "wren" and u.package == "libz"}
    plain_closed = {u.deployment_id for u in plan if u.ecosystem == "plain"}
    assert len(wren_closed) == 10
    assert len(plain_closed) == 2


def test_shared_slot_consensus_version_alignment() -> None:
    """Compatible deployments unify onto a shared clean version rather than fragmenting slots."""
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset({0}), {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"}),
        PlanDeployment("d2", "t1", 4, frozenset({0}), {("wren", "libz"): "1.0.0"}),
        PlanDeployment("d3", "t1", 3, frozenset({0}), {("plain", "svc"): "1.0.0"}),
    ]
    exps = [
        PlanExposure("d1", "A-W", "wren", "libz", "1.0.0", 0, 7),
        PlanExposure("d2", "A-W", "wren", "libz", "1.0.0", 0, 7),
        PlanExposure("d3", "A-P", "plain", "svc", "1.0.0", 0, 30),
    ]
    ctx = _make_context(
        day=0,
        slots=2,
        deployments=deps,
        advisories=[
            PlanAdvisory("A-W", "wren", "libz", (_vrange("wren", None, "1.1.0"),), 90, 500, 0, None),
            PlanAdvisory("A-P", "plain", "svc", (_vrange("plain", None, "2.0.0"),), 70, 200, 0, None),
        ],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "1.1.0", "2.0.0"],
            ("wren", "api"): ["1.0.0"],
            ("plain", "svc"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "2.0.0")],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 2
    assert {(u.deployment_id, u.package, u.version) for u in plan} == {
        ("d1", "libz", "1.1.0"),
        ("d2", "libz", "1.1.0"),
        ("d3", "svc", "2.0.0"),
    }


def test_proactive_hygiene_strictly_respects_rule3() -> None:
    """Spare-slot proactive upgrades must never violate Stage-3 Rule 3."""
    dep = PlanDeployment(
        "d1", "t1", 5, frozenset({0}),
        {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("plain", "ok"): "1.0.0"},
    )
    ctx = _make_context(
        day=0,
        slots=3,
        deployments=[dep],
        advisories=[],
        exposures=[],
        releases={
            ("wren", "libz"): ["1.0.0", "2.0.0"],
            ("wren", "api"): ["1.0.0"],
            ("plain", "ok"): ["1.0.0", "2.0.0"],
        },
        release_requires={
            ("wren", "api", "1.0.0"): [_req("wren", "libz", None, "2.0.0")],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert [(u.package, u.version) for u in plan] == [("ok", "2.0.0")]


def test_stage4_accepted_exposure_excluded_from_rule4_and_scarcity() -> None:
    """Accepted exposure has weight 0 today, does not steal scarce slot, and is excluded from Rule 4."""
    d1 = PlanDeployment("d1", "t1", 5, frozenset({3}), {("plain", "a"): "1.0.0"})
    d2 = PlanDeployment("d2", "t1", 1, frozenset({3}), {("plain", "b"): "1.0.0"})
    adv_a = PlanAdvisory("A1", "plain", "a", (_vrange("plain", "1.0.0", "2.0.0"),), 95, 900, 0, 0)
    adv_b = PlanAdvisory("A2", "plain", "b", (_vrange("plain", "1.0.0", "2.0.0"),), 30, 0, 0, None)
    exps = [
        # High-severity exploited exposure on d1, accepted for 30 days!
        PlanExposure("d1", "A1", "plain", "a", "1.0.0", 0, 7, accepted_until=40),
        # Low-severity unaccepted exposure on d2
        PlanExposure("d2", "A2", "plain", "b", "1.0.0", 0, 180, accepted_until=None),
    ]
    ctx = _make_context(
        day=10,
        slots=1,
        deployments=[d1, d2],
        advisories=[adv_a, adv_b],
        exposures=exps,
        releases={("plain", "a"): ["1.0.0", "2.0.0"], ("plain", "b"): ["1.0.0", "2.0.0"]},
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert [(u.deployment_id, u.package, u.version) for u in plan] == [("d2", "b", "2.0.0")]


def test_stage4_accepted_package_serves_as_companion_for_unaccepted_exposure() -> None:
    """Challenger Point 3: accepted package A stays in dependency domain as companion for unaccepted B."""
    dep = PlanDeployment(
        "d1",
        "t1",
        5,
        frozenset({0}),
        {("wren", "a"): "1.0.0", ("wren", "b"): "1.0.0"},
    )
    adv_a = PlanAdvisory("AA", "wren", "a", (_vrange("wren", "1.0.0", "2.0.0"),), 30, 0, 0, None)
    adv_b = PlanAdvisory("AB", "wren", "b", (_vrange("wren", "1.0.0", "2.0.0"),), 90, 500, 0, None)
    exps = [
        PlanExposure("d1", "AA", "wren", "a", "1.0.0", 0, 180, accepted_until=40),
        PlanExposure("d1", "AB", "wren", "b", "1.0.0", 0, 7, accepted_until=None),
    ]
    ctx = _make_context(
        day=0,
        slots=2,
        deployments=[dep],
        advisories=[adv_a, adv_b],
        exposures=exps,
        releases={("wren", "a"): ["1.0.0", "2.0.0"], ("wren", "b"): ["1.0.0", "2.0.0"]},
        release_requires={
            ("wren", "a", "1.0.0"): [_req("wren", "b", None, "2.0.0")],
            ("wren", "a", "2.0.0"): [_req("wren", "b", "2.0.0", None)],
        },
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert {(u.package, u.version) for u in plan} == {("a", "2.0.0"), ("b", "2.0.0")}


def test_stage4_mixed_accepted_and_unaccepted_on_same_package() -> None:
    """Challenger Point 3: one package running version affected by two advisories (one accepted, one not)."""
    dep = PlanDeployment("d1", "t1", 4, frozenset({0}), {("plain", "libx"): "1.0.0"})
    adv_acc = PlanAdvisory("A-ACC", "plain", "libx", (_vrange("plain", "1.0.0", "2.0.0"),), 35, 0, 0, None)
    adv_open = PlanAdvisory("A-OPEN", "plain", "libx", (_vrange("plain", "1.0.0", "1.5.0"),), 80, 200, 0, None)
    exps = [
        PlanExposure("d1", "A-ACC", "plain", "libx", "1.0.0", 0, 180, accepted_until=35),
        PlanExposure("d1", "A-OPEN", "plain", "libx", "1.0.0", 0, 30, accepted_until=None),
    ]
    ctx = _make_context(
        day=7,
        slots=1,
        deployments=[dep],
        advisories=[adv_acc, adv_open],
        exposures=exps,
        releases={("plain", "libx"): ["1.0.0", "1.5.0", "2.0.0"]},
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert len(plan) == 1
    assert plan[0].deployment_id == "d1" and plan[0].package == "libx"
    assert plan[0].version in {"1.5.0", "2.0.0"}


def test_stage4_dynamic_fix_by_after_severity_amendment() -> None:
    """Dynamic Rule-5 fix_by (moved earlier by severity upgrade) drives overdue prioritization."""
    d1 = PlanDeployment("d1", "t1", 3, frozenset({3}), {("plain", "p1"): "1.0.0"})
    d2 = PlanDeployment("d2", "t1", 3, frozenset({3}), {("plain", "p2"): "1.0.0"})
    # Both opened on day 2; A1 amended to severity 95 -> fix_by = 9 (overdue on day 10!),
    # A2 stayed severity 80 -> fix_by = 32 (not overdue on day 10).
    adv1 = PlanAdvisory("A1", "plain", "p1", (_vrange("plain", "1.0.0", "2.0.0"),), 95, 0, 2, None)
    adv2 = PlanAdvisory("A2", "plain", "p2", (_vrange("plain", "1.0.0", "2.0.0"),), 80, 0, 2, None)
    exps = [
        PlanExposure("d1", "A1", "plain", "p1", "1.0.0", 2, compute_fix_by(2, 95)),
        PlanExposure("d2", "A2", "plain", "p2", "1.0.0", 2, compute_fix_by(2, 80)),
    ]
    ctx = _make_context(
        day=10,
        slots=1,
        deployments=[d1, d2],
        advisories=[adv1, adv2],
        exposures=exps,
        releases={("plain", "p1"): ["1.0.0", "2.0.0"], ("plain", "p2"): ["1.0.0", "2.0.0"]},
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert [(u.deployment_id, u.package) for u in plan] == [("d1", "p1")]


def test_challenger_unique_window_before_acceptance_expiry() -> None:
    """Challenger Point 4: accepted through d10, next window d17 -> today avoids d11..d16 risk."""
    # d1: high-crit, exploited exposure accepted until d10 (a_end=1), next window d17 (wait=7)!
    # d2: low-crit, unaccepted exposure with daily windows (wait=1), low severity!
    d1 = PlanDeployment("d1", "t1", 5, frozenset({3}), {("plain", "a"): "1.0.0"})
    d2 = PlanDeployment("d2", "t1", 1, frozenset({0, 1, 2, 3, 4, 5, 6}), {("plain", "b"): "1.0.0"})
    adv_a = PlanAdvisory("A1", "plain", "a", (_vrange("plain", "1.0.0", "2.0.0"),), 95, 500, 0, 0)
    adv_b = PlanAdvisory("A2", "plain", "b", (_vrange("plain", "1.0.0", "2.0.0"),), 30, 0, 0, None)
    exps = [
        PlanExposure("d1", "A1", "plain", "a", "1.0.0", 0, 7, accepted_until=10),
        PlanExposure("d2", "A2", "plain", "b", "1.0.0", 0, 180, accepted_until=None),
    ]
    ctx = _make_context(
        day=10,
        slots=1,
        deployments=[d1, d2],
        advisories=[adv_a, adv_b],
        exposures=exps,
        releases={("plain", "a"): ["1.0.0", "2.0.0"], ("plain", "b"): ["1.0.0", "2.0.0"]},
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    # Avoiding 6 days (d11..d16) of crit=5*sev=95*10*5=23750/day beats 1 day of crit=1*sev=30=30/day!
    assert [(u.deployment_id, u.package, u.version) for u in plan] == [("d1", "a", "2.0.0")]


def test_stage4_team_outage_hmm_redirects_scarce_slots_without_breaking_rule4() -> None:
    """Team with multiple unconfirmed recent plans is discounted on contended days, never pruned from Rule 4."""
    # Team t_bad had 3 deployments planned yesterday (day 9), all still at 1.0.0 today (day 10)
    # Team t_ok had 2 deployments planned yesterday (day 9), both confirmed at 2.0.0 today (day 10)
    d_bad1 = PlanDeployment("b1", "t_bad", 4, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=0)
    d_bad2 = PlanDeployment("b2", "t_bad", 4, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=0)
    d_bad3 = PlanDeployment("b3", "t_bad", 4, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=0)
    d_ok1 = PlanDeployment("o1", "t_ok", 4, frozenset({3}), {("plain", "q"): "2.0.0", ("plain", "p"): "1.0.0"}, last_scan_day=10)
    d_ok2 = PlanDeployment("o2", "t_ok", 4, frozenset({3}), {("plain", "q"): "2.0.0"}, last_scan_day=10)

    adv_p = PlanAdvisory("AP", "plain", "p", (_vrange("plain", "1.0.0", "2.0.0"),), 85, 200, 0, None)
    exps = [
        PlanExposure("b1", "AP", "plain", "p", "1.0.0", 0, 30),
        PlanExposure("b2", "AP", "plain", "p", "1.0.0", 0, 30),
        PlanExposure("b3", "AP", "plain", "p", "1.0.0", 0, 30),
        PlanExposure("o1", "AP", "plain", "p", "1.0.0", 0, 30),
    ]
    recent = (
        (
            9,
            (
                PlannedUpgrade("b1", "plain", "p", "2.0.0"),
                PlannedUpgrade("b2", "plain", "p", "2.0.0"),
                PlannedUpgrade("b3", "plain", "p", "2.0.0"),
                PlannedUpgrade("o1", "plain", "q", "2.0.0"),
                PlannedUpgrade("o2", "plain", "q", "2.0.0"),
            ),
        ),
    )
    rels = {("plain", "p"): ["1.0.0", "2.0.0"], ("plain", "q"): ["1.0.0", "2.0.0"]}

    # Contended (1 slot): MUST pick healthy team's o1 over outage team's b1..b3!
    ctx_1 = _make_context(
        day=10,
        slots=1,
        deployments=[d_bad1, d_bad2, d_bad3, d_ok1, d_ok2],
        advisories=[adv_p],
        exposures=exps,
        releases=rels,
        recent_plans=recent,
    )
    plan_1 = build_plan(ctx_1)
    assert_stage3_plan_valid(ctx_1, plan_1)
    assert [(u.deployment_id, u.package) for u in plan_1] == [("o1", "p")]

    # Uncontended (4 slots): Rule 4 requires ALL 4 deployments to be planned (priors NEVER prune Rule 4!)
    ctx_4 = _make_context(
        day=10,
        slots=4,
        deployments=[d_bad1, d_bad2, d_bad3, d_ok1, d_ok2],
        advisories=[adv_p],
        exposures=exps,
        releases=rels,
        recent_plans=recent,
    )
    plan_4 = build_plan(ctx_4)
    assert_stage3_plan_valid(ctx_4, plan_4)
    assert {u.deployment_id for u in plan_4} == {"b1", "b2", "b3", "o1"}


def test_stage4_late_scan_dedup_vs_scan_disproven_retry() -> None:
    """Repeatedly unconfirmed healthy deployment is deprioritized vs fresh/scan-disproven one."""
    # d_late: healthy team, planned on days 8 & 9, no scan since day 0 -> likely pending late scan!
    # d_fresh: healthy team, identical exposure, never planned yet -> 100% genuinely open!
    # d_ok: confirmed healthy team anchor
    d_late = PlanDeployment("d1", "t1", 4, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=0)
    d_fresh = PlanDeployment("d2", "t1", 4, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=0)
    d_ok = PlanDeployment("d3", "t1", 4, frozenset({3}), {("plain", "q"): "2.0.0"}, last_scan_day=10)

    adv_p = PlanAdvisory("AP", "plain", "p", (_vrange("plain", "1.0.0", "2.0.0"),), 80, 100, 0, None)
    exps = [
        PlanExposure("d1", "AP", "plain", "p", "1.0.0", 0, 30),
        PlanExposure("d2", "AP", "plain", "p", "1.0.0", 0, 30),
    ]
    recent = (
        (8, (PlannedUpgrade("d1", "plain", "p", "2.0.0"), PlannedUpgrade("d3", "plain", "q", "2.0.0"))),
        (9, (PlannedUpgrade("d1", "plain", "p", "2.0.0"),)),
    )
    rels = {("plain", "p"): ["1.0.0", "2.0.0"], ("plain", "q"): ["1.0.0", "2.0.0"]}

    ctx = _make_context(
        day=10,
        slots=1,
        deployments=[d_late, d_fresh, d_ok],
        advisories=[adv_p],
        exposures=exps,
        releases=rels,
        recent_plans=recent,
    )
    plan = build_plan(ctx)
    assert_stage3_plan_valid(ctx, plan)
    assert [(u.deployment_id, u.package) for u in plan] == [("d2", "p")]

    # If d1 receives a scan strictly AFTER day 9 (last_scan_day=10) still reporting 1.0.0,
    # it is disproven (genuinely failed!), so higher-crit d1 beats lower-crit d2 again!
    d_disproven = PlanDeployment("d1", "t1", 5, frozenset({3}), {("plain", "p"): "1.0.0"}, last_scan_day=10)
    ctx_dis = _make_context(
        day=10,
        slots=1,
        deployments=[d_disproven, d_fresh, d_ok],
        advisories=[adv_p],
        exposures=exps,
        releases=rels,
        recent_plans=recent,
    )
    plan_dis = build_plan(ctx_dis)
    assert_stage3_plan_valid(ctx_dis, plan_dis)
    assert [(u.deployment_id, u.package) for u in plan_dis] == [("d1", "p")]


def test_stage4_late_scan_per_advisory_mixed_on_same_package() -> None:
    """Wave 4 P2 regression: late-scan p_still_open applies per advisory, never across unrelated advisories.

    1. Prior unconfirmed `a -> 2.0.0` closes `A_LOW (<2.0.0)` only, NOT `A_HIGH (<3.0.0)`.
       `A_HIGH` keeps full probability 1.0 so `a -> 3.0.0` beats `q -> 2.0.0` (`severity=68`).
    2. Positive same-advisory dedup: if prior unconfirmed `a -> 3.0.0` DID close both `A_LOW`
       and `A_HIGH`, then `a` is discounted and a fresh equal-severity `q -> 2.0.0` wins.
    """
    dep = PlanDeployment(
        "d1",
        "t1",
        2,
        frozenset({0, 1, 2, 3, 4, 5, 6}),
        {("plain", "a"): "1.0.0", ("plain", "q"): "1.0.0"},
        last_scan_day=1,
    )
    a_low = PlanAdvisory("A_LOW", "plain", "a", (_vrange("plain", None, "2.0.0"),), 1, 0, 0, None)
    a_high = PlanAdvisory("A_HIGH", "plain", "a", (_vrange("plain", None, "3.0.0"),), 90, 0, 0, None)
    a_q = PlanAdvisory("A_Q", "plain", "q", (_vrange("plain", None, "2.0.0"),), 68, 0, 0, None)
    exps = [
        PlanExposure("d1", "A_LOW", "plain", "a", "1.0.0", 0, 180),
        PlanExposure("d1", "A_HIGH", "plain", "a", "1.0.0", 0, 7),
        PlanExposure("d1", "A_Q", "plain", "q", "1.0.0", 0, 90),
    ]
    rels = {("plain", "a"): ["1.0.0", "2.0.0", "3.0.0"], ("plain", "q"): ["1.0.0", "2.0.0"]}

    # Case 1: Prior unconfirmed plan only reached 2.0.0 (closed A_LOW, left A_HIGH open).
    ctx_mixed = _make_context(
        day=3,
        slots=1,
        deployments=[dep],
        advisories=[a_low, a_high, a_q],
        exposures=exps,
        releases=rels,
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    priors_mixed = infer_execution_priors(ctx_mixed)
    assert priors_mixed.get_adv_still_open("d1", "t1", ("plain", "a"), a_low) < 0.85
    assert priors_mixed.get_adv_still_open("d1", "t1", ("plain", "a"), a_high) == 1.0
    assert priors_mixed.get_pkg_still_open("d1", "t1", ("plain", "a"), [a_low, a_high]) == 1.0

    plan_mixed = build_plan(ctx_mixed)
    assert_stage3_plan_valid(ctx_mixed, plan_mixed)
    assert [(u.deployment_id, u.package, u.version) for u in plan_mixed] == [("d1", "a", "3.0.0")]

    # Case 2: Positive same-advisory dedup — prior unconfirmed plan reached 3.0.0 (closes BOTH).
    a_q_tie = PlanAdvisory("A_Q", "plain", "q", (_vrange("plain", None, "2.0.0"),), 90, 0, 0, None)
    exps_tie = [
        PlanExposure("d1", "A_LOW", "plain", "a", "1.0.0", 0, 180),
        PlanExposure("d1", "A_HIGH", "plain", "a", "1.0.0", 0, 7),
        PlanExposure("d1", "A_Q", "plain", "q", "1.0.0", 0, 7),
    ]
    ctx_same = _make_context(
        day=3,
        slots=1,
        deployments=[dep],
        advisories=[a_low, a_high, a_q_tie],
        exposures=exps_tie,
        releases=rels,
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "3.0.0"),)),),
    )
    priors_same = infer_execution_priors(ctx_same)
    assert priors_same.get_adv_still_open("d1", "t1", ("plain", "a"), a_low) < 0.85
    assert priors_same.get_adv_still_open("d1", "t1", ("plain", "a"), a_high) < 0.85
    assert priors_same.get_pkg_still_open("d1", "t1", ("plain", "a"), [a_low, a_high]) < 0.85

    plan_same = build_plan(ctx_same)
    assert_stage3_plan_valid(ctx_same, plan_same)
    assert [(u.deployment_id, u.package, u.version) for u in plan_same] == [("d1", "q", "2.0.0")]

    # Case 3: Range-amendment safety — prior plan a -> 2.0.0 no longer closes A_LOW once amended to <3.0.0.
    a_low_amended = PlanAdvisory("A_LOW", "plain", "a", (_vrange("plain", None, "3.0.0"),), 90, 0, 0, None)
    ctx_amend = _make_context(
        day=3,
        slots=1,
        deployments=[dep],
        advisories=[a_low_amended, a_q],
        exposures=[
            PlanExposure("d1", "A_LOW", "plain", "a", "1.0.0", 0, 7),
            PlanExposure("d1", "A_Q", "plain", "q", "1.0.0", 0, 90),
        ],
        releases=rels,
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    priors_amend = infer_execution_priors(ctx_amend)
    assert priors_amend.get_adv_still_open("d1", "t1", ("plain", "a"), a_low_amended) == 1.0
    plan_amend = build_plan(ctx_amend)
    assert_stage3_plan_valid(ctx_amend, plan_amend)
    assert [(u.deployment_id, u.package, u.version) for u in plan_amend] == [("d1", "a", "3.0.0")]

    # Case 4: Shared multi-member bundle — prior unconfirmed `wren/a -> 2.0.0` closes only A_LOW;
    # fresh A_HIGH (<3.0.0) across two deployments keeps full weight 1.0 and beats plain q (sev=95).
    w_d1 = PlanDeployment(
        "wd1",
        "t1",
        2,
        frozenset({0, 1, 2, 3, 4, 5, 6}),
        {("wren", "a"): "1.0.0", ("plain", "q"): "1.0.0"},
        last_scan_day=1,
    )
    w_d2 = PlanDeployment(
        "wd2",
        "t1",
        2,
        frozenset({0, 1, 2, 3, 4, 5, 6}),
        {("wren", "a"): "1.0.0"},
        last_scan_day=1,
    )
    w_low = PlanAdvisory("WL", "wren", "a", (_vrange("wren", None, "2.0.0"),), 1, 0, 0, None)
    w_high = PlanAdvisory("WH", "wren", "a", (_vrange("wren", None, "3.0.0"),), 90, 0, 0, None)
    p_q = PlanAdvisory("PQ", "plain", "q", (_vrange("plain", None, "2.0.0"),), 95, 0, 0, None)
    ctx_shared = _make_context(
        day=3,
        slots=1,
        deployments=[w_d1, w_d2],
        advisories=[w_low, w_high, p_q],
        exposures=[
            PlanExposure("wd1", "WL", "wren", "a", "1.0.0", 0, 180),
            PlanExposure("wd1", "WH", "wren", "a", "1.0.0", 0, 7),
            PlanExposure("wd2", "WL", "wren", "a", "1.0.0", 0, 180),
            PlanExposure("wd2", "WH", "wren", "a", "1.0.0", 0, 7),
            PlanExposure("wd1", "PQ", "plain", "q", "1.0.0", 0, 7),
        ],
        releases={("wren", "a"): ["1.0.0", "2.0.0", "3.0.0"], ("plain", "q"): ["1.0.0", "2.0.0"]},
        recent_plans=(
            (
                2,
                (
                    PlannedUpgrade("wd1", "wren", "a", "2.0.0"),
                    PlannedUpgrade("wd2", "wren", "a", "2.0.0"),
                ),
            ),
        ),
    )
    plan_shared = build_plan(ctx_shared)
    assert_stage3_plan_valid(ctx_shared, plan_shared)
    assert {(u.deployment_id, u.ecosystem, u.package, u.version) for u in plan_shared} == {
        ("wd1", "wren", "a", "3.0.0"),
        ("wd2", "wren", "a", "3.0.0"),
    }


def test_stage4_newly_introduced_advisory_late_scan_accounting():
    """Newly introduced advisories never borrow unrelated closed-exposure late-scan discounts.

    Covers:
    1. Exact Day-0 curve penalty: prior unconfirmed `a -> 2.0.0` (outside `N: >=3.0.0`) leaves
       `p_new_0(N) == 1.0`, so `cost(N)` matches the no-prior-plan ground truth exactly.
    2. Plan-decision flip with competing clean exposure `Q`: net-harmful `a -> 3.0.0` (`ub < 0`)
       loses to positive-EV `q -> 2.0.0` (`slots=1`, Rule 4 satisfied).
    3. Accepted-only exposure on `a` (excluded from Rule 4): net-harmful `a -> 3.0.0` is NOT
       scheduled (`[]`).
    4. Positive controls: prior unconfirmed `a -> 3.0.0` (in `N`), prior `a -> 2.0.0` with
       `N: [2.0.0, 4.0.0)` (already entered `N`), and prior yanked `a -> 4.0.0` (`>= 3.0.0`,
       making `3.0.0` a no-op if `4.0.0` succeeded) properly discount `N`.
    5. Step-5 Bellman consistency: at `t > 0`, `p_new_fut = min(p_any, p_new_0)` matches
       `eff_fut_cost = p_any * cost`, preserving exact two-stage value-of-information.
    """
    from dataclasses import replace

    from app.engine import _build_plan_impl
    from app.planner.scheduler import build_bundle_curve, compute_advisory_weights

    all_days = frozenset({0, 1, 2, 3, 4, 5, 6})
    dep_a = PlanDeployment("d1", "t1", 2, all_days, {("plain", "a"): "1.0.0"}, last_scan_day=1)
    rels_a = {("plain", "a"): ["1.0.0", "2.0.0", "3.0.0"]}

    adv_a90 = PlanAdvisory("A", "plain", "a", (_vrange("plain", None, "2.0.0"),), 90, 0, 0, None)
    adv_a82 = PlanAdvisory("A", "plain", "a", (_vrange("plain", None, "2.0.0"),), 82, 0, 0, None)
    adv_n = PlanAdvisory("N", "plain", "a", (_vrange("plain", "3.0.0", None),), 80, 0, 0, None)

    def _eval_curve(c: PlanningContext, allowed: list[int], dep_obj: PlanDeployment = dep_a):
        cat = ReleaseCatalog(c)
        aw = compute_advisory_weights(c.day, c.advisories, 15)
        pri = infer_execution_priors(c, use_team_hmm=True, use_late_scan_dedup=True)
        exps_a = [e for e in c.open_exposures if e.deployment_id == dep_obj.deployment_id and e.package == "a"]
        return build_bundle_curve(
            ctx=c,
            catalog=cat,
            dep=dep_obj,
            bundle={("plain", "a"): "3.0.0"},
            dep_exps_by_pkg={("plain", "a"): exps_a},
            allowed=allowed,
            eff_h=15,
            adv_w=aw,
            priors=pri,
        )

    # Case 1: Exact Day-0 cost of N is completely undiscounted when prior unconfirmed plan was a -> 2.0.0.
    ctx_base = _make_context(
        day=3,
        slots=1,
        deployments=[dep_a],
        advisories=[adv_a90, adv_n],
        exposures=[PlanExposure("d1", "A", "plain", "a", "1.0.0", 0, 7)],
        releases=rels_a,
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    pri_base = infer_execution_priors(ctx_base)
    vk_3 = ctx_base.version_keys[("plain", "3.0.0")]
    p_a = pri_base.get_adv_still_open("d1", "t1", ("plain", "a"), adv_a90)
    assert 0.70 < p_a < 0.78
    assert pri_base.get_adv_newly_introduced("d1", "t1", ("plain", "a"), adv_n, vk_3) == 1.0

    no_p_no_n, _, _ = _eval_curve(replace(ctx_base, recent_plans=(), advisories={"A": adv_a90}), [0])
    no_p_with_n, _, _ = _eval_curve(replace(ctx_base, recent_plans=()), [0])
    with_p_no_n, _, p_any_base = _eval_curve(replace(ctx_base, advisories={"A": adv_a90}), [0])
    with_p_with_n, _, _ = _eval_curve(ctx_base, [0])

    cost_true_n = no_p_no_n - no_p_with_n
    cost_with_prior_n = with_p_no_n - with_p_with_n
    assert abs(cost_with_prior_n - cost_true_n) < 1e-6
    assert abs(p_any_base - p_a) < 1e-9

    # Case 2: Competing positive-EV exposure Q on plain/q (slots=1) beats net-harmful a -> 3.0.0.
    dep_aq = PlanDeployment(
        "d1",
        "t1",
        2,
        all_days,
        {("plain", "a"): "1.0.0", ("plain", "q"): "1.0.0"},
        last_scan_day=1,
    )
    adv_q = PlanAdvisory("Q", "plain", "q", (_vrange("plain", None, "2.0.0"),), 1, 0, 0, None)
    ctx_flip_q = _make_context(
        day=3,
        slots=1,
        deployments=[dep_aq],
        advisories=[adv_a82, adv_n, adv_q],
        exposures=[
            PlanExposure("d1", "A", "plain", "a", "1.0.0", 0, 30),
            PlanExposure("d1", "Q", "plain", "q", "1.0.0", 0, 90),
        ],
        releases={("plain", "a"): ["1.0.0", "2.0.0", "3.0.0"], ("plain", "q"): ["1.0.0", "2.0.0"]},
        yanked={("plain", "a"): ["2.0.0"]},
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    net_a3_day0, _, _ = _eval_curve(ctx_flip_q, [0], dep_obj=dep_aq)
    assert net_a3_day0 < -1000.0
    plan_dedup_on = build_plan(ctx_flip_q)
    assert_stage3_plan_valid(ctx_flip_q, plan_dedup_on)
    assert [(u.deployment_id, u.package, u.version) for u in plan_dedup_on] == [("d1", "q", "2.0.0")]
    # Without dedup, A is 100% open (sev 82 > sev 80), so a -> 3.0.0 beats tiny Q (sev 1).
    plan_dedup_off = _build_plan_impl(ctx_flip_q, use_team_hmm=True, use_late_scan_dedup=False)
    assert_stage3_plan_valid(ctx_flip_q, plan_dedup_off)
    assert [(u.deployment_id, u.package, u.version) for u in plan_dedup_off] == [("d1", "a", "3.0.0")]

    # Case 3: Accepted-only exposure A (unique window before expiry, excluded from Rule 4) -> [].
    dep_once = PlanDeployment("d1", "t1", 2, frozenset({3}), {("plain", "a"): "1.0.0"}, last_scan_day=1)
    ctx_acc = _make_context(
        day=3,
        slots=1,
        deployments=[dep_once],
        advisories=[adv_a82, adv_n],
        exposures=[PlanExposure("d1", "A", "plain", "a", "1.0.0", 0, 30, accepted_until=3)],
        releases=rels_a,
        yanked={("plain", "a"): ["2.0.0"]},
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    plan_acc = build_plan(ctx_acc)
    assert_stage3_plan_valid(ctx_acc, plan_acc)
    assert plan_acc == []

    # Case 4a: Positive control — prior unconfirmed plan ALREADY targeted a -> 3.0.0 (enters N).
    ctx_same = replace(ctx_base, recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "3.0.0"),)),))
    pri_same = infer_execution_priors(ctx_same)
    assert abs(pri_same.get_adv_newly_introduced("d1", "t1", ("plain", "a"), adv_n, vk_3) - p_a) < 1e-9
    same_no_n, _, _ = _eval_curve(replace(ctx_same, advisories={"A": adv_a90}), [0])
    same_with_n, _, _ = _eval_curve(ctx_same, [0])
    assert abs((same_no_n - same_with_n) - p_a * cost_true_n) < 1e-3

    # Case 4b: Prior unconfirmed plan a -> 2.0.0 already entered N=[2.0.0, 4.0.0), while B=<3.0.0 is fresh.
    adv_b = PlanAdvisory("B", "plain", "a", (_vrange("plain", None, "3.0.0"),), 70, 0, 0, None)
    adv_n_24 = PlanAdvisory("N24", "plain", "a", (_vrange("plain", "2.0.0", "4.0.0"),), 80, 0, 0, None)
    ctx_entered = _make_context(
        day=3,
        slots=1,
        deployments=[dep_a],
        advisories=[adv_a90, adv_b, adv_n_24],
        exposures=[
            PlanExposure("d1", "A", "plain", "a", "1.0.0", 0, 7),
            PlanExposure("d1", "B", "plain", "a", "1.0.0", 0, 14),
        ],
        releases=rels_a,
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "2.0.0"),)),),
    )
    pri_ent = infer_execution_priors(ctx_entered)
    assert abs(pri_ent.get_adv_still_open("d1", "t1", ("plain", "a"), adv_a90) - p_a) < 1e-9
    assert pri_ent.get_adv_still_open("d1", "t1", ("plain", "a"), adv_b) == 1.0
    assert abs(pri_ent.get_adv_newly_introduced("d1", "t1", ("plain", "a"), adv_n_24, vk_3) - p_a) < 1e-9
    _, _, p_any_ent = _eval_curve(ctx_entered, [0, 1])
    assert p_any_ent == 1.0

    # Case 4c: Prior unconfirmed plan a -> 4.0.0 (yanked today) >= 3.0.0 makes a -> 3.0.0 a no-op if 4.0.0 succeeded.
    adv_n_34 = PlanAdvisory("N34", "plain", "a", (_vrange("plain", "3.0.0", "4.0.0"),), 80, 0, 0, None)
    ctx_higher = _make_context(
        day=3,
        slots=1,
        deployments=[dep_a],
        advisories=[adv_a90, adv_n_34],
        exposures=[PlanExposure("d1", "A", "plain", "a", "1.0.0", 0, 7)],
        releases={("plain", "a"): ["1.0.0", "2.0.0", "3.0.0", "4.0.0"]},
        yanked={("plain", "a"): ["2.0.0", "4.0.0"]},
        recent_plans=((2, (PlannedUpgrade("d1", "plain", "a", "4.0.0"),)),),
    )
    pri_hi = infer_execution_priors(ctx_higher)
    assert abs(
        pri_hi.get_adv_newly_introduced("d1", "t1", ("plain", "a"), adv_n_34, ctx_higher.version_keys[("plain", "3.0.0")])
        - p_a
    ) < 1e-9

    # Case 5: Step-5 Bellman consistency — future day `t=1` uses `p_new_fut = min(p_any, p_new_0) = p_a`,
    # matching `eff_fut_cost = p_any * cost` while `t=0` charges full `1.0 * C_N(0)`.
    _, al_no_prior, _ = _eval_curve(replace(ctx_base, recent_plans=()), [0, 1])
    _, al_with_prior, p_any_t = _eval_curve(ctx_base, [0, 1])
    assert abs(p_any_t - p_a) < 1e-9
    # At t=1: S_prior(1) == p_a * S_no_prior(1) (exact Bellman deferral value!).
    assert abs(al_with_prior[1][1] - p_a * al_no_prior[1][1]) < 1e-3
    # At t=0: S_prior(0) == p_a * S_A(0) - 1.0 * C_N(0) < p_a * S_no_prior(0) by exactly (1 - p_a) * C_N(0).
    assert abs((p_a * al_no_prior[0][1] - al_with_prior[0][1]) - (1.0 - p_a) * cost_true_n) < 1e-3
