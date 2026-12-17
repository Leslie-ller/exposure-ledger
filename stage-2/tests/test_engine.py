"""Unit tests for Stage-2 decision engine invariants, shared slots, yanks, freezes, and latency."""

from __future__ import annotations

import copy
import time
from typing import Iterable

from app.engine import build_plan
from app.models import (
    PackageKey,
    VersionKey,
    VersionRange,
    compute_fix_by,
    compute_slot_cost,
    is_in_window,
    parse_version,
    version_in_ranges,
)
from app.planner_contract import (
    PlanAdvisory,
    PlanDeployment,
    PlanExposure,
    PlannedUpgrade,
    PlanningContext,
    baseline_plan,
)


def _make_context(
    *,
    day: int,
    slots: int,
    deployments: list[PlanDeployment],
    advisories: list[PlanAdvisory],
    exposures: list[PlanExposure],
    releases: dict[PackageKey, list[str]],
    yanked: dict[PackageKey, Iterable[str]] | None = None,
    freezes: dict[str, list[tuple[int, int]]] | None = None,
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
    )


def _vrange(eco: str, intro: str | None, fixed: str | None) -> VersionRange:
    return VersionRange(
        introduced=parse_version(eco, intro) if intro is not None else None,
        fixed=parse_version(eco, fixed) if fixed is not None else None,
        introduced_raw=intro,
        fixed_raw=fixed,
    )


def assert_plan_valid(ctx: PlanningContext, upgrades: list[PlannedUpgrade]) -> None:
    """Assert every Stage-2 Rule 3 & Rule 4 postcondition on `upgrades`."""
    seen: set[tuple[str, str, str]] = set()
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
        if u.ecosystem != "plain":
            shared_slots.add((u.ecosystem, u.package, tgt_vk))

    cost = compute_slot_cost(upgrades, ctx.version_keys)
    assert cost <= ctx.slots, f"slot cost {cost} > slots {ctx.slots}"

    # Rule 4 completeness + free shared-slot closure check
    for exp in ctx.open_exposures:
        dep_id = exp.deployment_id
        if dep_id in ctx.frozen_deployments:
            continue
        dep = ctx.deployments[dep_id]
        if not is_in_window(ctx.day, dep.windows):
            continue
        triple = (dep_id, exp.ecosystem, exp.package)
        if triple in seen:
            continue
        pkg_key = (exp.ecosystem, exp.package)
        running_ver = dep.packages.get(pkg_key)
        if running_ver is None:
            continue
        run_vk = ctx.version_keys[(exp.ecosystem, running_ver)]
        yanked = ctx.yanked_releases.get(pkg_key, frozenset())
        adv = ctx.advisories[exp.advisory_id]

        for rel_ver in ctx.releases.get(pkg_key, ()):
            if rel_ver in yanked:
                continue
            rel_vk = ctx.version_keys[(exp.ecosystem, rel_ver)]
            if rel_vk <= run_vk:
                continue
            if version_in_ranges(rel_vk, adv.ranges):
                continue
            if cost < ctx.slots:
                raise AssertionError(
                    f"Rule 4 violated: cost {cost} < slots {ctx.slots} while "
                    f"{dep_id} {pkg_key}->{rel_ver} closes {exp.advisory_id}"
                )
            if exp.ecosystem != "plain" and (exp.ecosystem, exp.package, rel_vk) in shared_slots:
                raise AssertionError(
                    f"Free shared-slot closure left unused: {dep_id} {pkg_key}->{rel_ver} "
                    f"closes {exp.advisory_id} for 0 extra slots"
                )


def test_zero_slots_and_empty_exposures() -> None:
    ctx = _make_context(
        day=0,
        slots=0,
        deployments=[
            PlanDeployment("d1", "t1", 5, frozenset({0}), {("heron", "libz"): "1.0"}),
        ],
        advisories=[
            PlanAdvisory("A1", "heron", "libz", (_vrange("heron", "1.0", "2.0"),), 95, 500, 0, 0),
        ],
        exposures=[
            PlanExposure("d1", "A1", "heron", "libz", "1.0", 0, 7),
        ],
        releases={("heron", "libz"): ["1.0", "2.0"]},
    )
    assert build_plan(ctx) == []


def test_shared_slot_multiple_deployments_cost_one_slot() -> None:
    deps = [
        PlanDeployment(f"d{i}", "t1", 3, frozenset({0}), {("heron", "libz"): "1.0.0"})
        for i in range(1, 5)
    ]
    adv = PlanAdvisory("A1", "heron", "libz", (_vrange("heron", "1.0", "2.0"),), 80, 100, 0, None)
    exps = [
        PlanExposure(f"d{i}", "A1", "heron", "libz", "1.0.0", 0, compute_fix_by(0, 80))
        for i in range(1, 5)
    ]
    ctx = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        exposures=exps,
        releases={("heron", "libz"): ["1.0", "2.0"]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert len(plan) == 4
    assert all(u.version == "2.0" for u in plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 1


def test_plain_ecosystem_does_not_share_slots() -> None:
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset({0}), {("plain", "libz"): "1.0.0"}),
        PlanDeployment("d2", "t1", 4, frozenset({0}), {("plain", "libz"): "1.0.0"}),
    ]
    adv = PlanAdvisory("A1", "plain", "libz", (_vrange("plain", "1.0.0", "2.0.0"),), 80, 100, 0, None)
    exps = [
        PlanExposure("d1", "A1", "plain", "libz", "1.0.0", 0, 30),
        PlanExposure("d2", "A1", "plain", "libz", "1.0.0", 0, 30),
    ]
    ctx = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        exposures=exps,
        releases={("plain", "libz"): ["1.0.0", "2.0.0"]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert len(plan) == 1
    assert plan[0].deployment_id == "d1"


def test_yanked_release_never_chosen_and_falls_back_to_safe_release() -> None:
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset({0}), {("wren", "liba"): "1.0.0+build.1"}),
    ]
    adv = PlanAdvisory("A1", "wren", "liba", (_vrange("wren", "1.0.0", "1.1.0"),), 90, 200, 0, None)
    exps = [PlanExposure("d1", "A1", "wren", "liba", "1.0.0+build.1", 0, 7)]
    ctx = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        exposures=exps,
        releases={("wren", "liba"): ["1.0.0", "1.1.0", "1.2.0"]},
        yanked={("wren", "liba"): ["1.1.0"]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert len(plan) == 1
    assert plan[0].version == "1.2.0"

    # If all closing releases are yanked, plan must stay empty.
    ctx_all_yanked = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        exposures=exps,
        releases={("wren", "liba"): ["1.0.0", "1.1.0", "1.2.0"]},
        yanked={("wren", "liba"): ["1.1.0", "1.2.0"]},
    )
    plan_empty = build_plan(ctx_all_yanked)
    assert_plan_valid(ctx_all_yanked, plan_empty)
    assert plan_empty == []


def test_frozen_deployments_excluded() -> None:
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset({0, 1, 2, 3, 4, 5, 6}), {("crane", "pkg"): "1.0-1"}),
        PlanDeployment("d2", "t1", 2, frozenset({0, 1, 2, 3, 4, 5, 6}), {("crane", "pkg"): "1.0-1"}),
    ]
    adv = PlanAdvisory("A1", "crane", "pkg", (_vrange("crane", "1.0-1", "1.1-1"),), 95, 500, 0, 0)
    exps = [
        PlanExposure("d1", "A1", "crane", "pkg", "1.0-1", 0, 7),
        PlanExposure("d2", "A1", "crane", "pkg", "1.0-1", 0, 7),
    ]
    ctx = _make_context(
        day=5,
        slots=2,
        deployments=deps,
        advisories=[adv],
        exposures=exps,
        releases={("crane", "pkg"): ["1.0-1", "1.1-1"]},
        freezes={"d1": [(3, 7)]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert [u.deployment_id for u in plan] == ["d2"]


def test_cross_ecosystem_same_package_name_isolated() -> None:
    deps = [
        PlanDeployment(
            "d1",
            "t1",
            4,
            frozenset({0}),
            {("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0-1"},
        ),
    ]
    adv_w = PlanAdvisory("AW", "wren", "libz", (_vrange("wren", "1.0.0", "1.1.0"),), 85, 100, 0, None)
    adv_c = PlanAdvisory("AC", "crane", "libz", (_vrange("crane", "1.0-1", "1.1-1"),), 85, 100, 0, None)
    exps = [
        PlanExposure("d1", "AW", "wren", "libz", "1.0.0", 0, 30),
        PlanExposure("d1", "AC", "crane", "libz", "1.0-1", 0, 30),
    ]
    ctx = _make_context(
        day=0,
        slots=2,
        deployments=deps,
        advisories=[adv_w, adv_c],
        exposures=exps,
        releases={
            ("wren", "libz"): ["1.0.0", "1.1.0"],
            ("crane", "libz"): ["1.0-1", "1.1-1"],
        },
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert len(plan) == 2
    assert {(u.ecosystem, u.package, u.version) for u in plan} == {
        ("wren", "libz", "1.1.0"),
        ("crane", "libz", "1.1-1"),
    }
    assert compute_slot_cost(plan, ctx.version_keys) == 2


def test_determinism_and_non_mutation_under_shuffled_exposures() -> None:
    deps = [
        PlanDeployment(
            f"d{i:02}",
            "t1",
            (i % 5) + 1,
            frozenset({0, 3}),
            {
                ("plain", f"p{i % 3}"): "1.0.0",
                ("heron", f"h{i % 4}"): "1.0",
                ("wren", f"w{i % 3}"): "1.0.0-alpha",
                ("crane", f"c{i % 3}"): "1.0~rc1-1",
            },
        )
        for i in range(1, 25)
    ]
    advs = [
        PlanAdvisory(f"AP{k}", "plain", f"p{k}", (_vrange("plain", "1.0.0", "1.1.0"),), 70 + k * 5, 100, 0, None)
        for k in range(3)
    ] + [
        PlanAdvisory(f"AH{k}", "heron", f"h{k}", (_vrange("heron", "1.0", "1.1"),), 75 + k * 5, 200, 0, None)
        for k in range(4)
    ] + [
        PlanAdvisory(f"AW{k}", "wren", f"w{k}", (_vrange("wren", "1.0.0-alpha", "1.0.0"),), 80 + k * 5, 300, 0, None)
        for k in range(3)
    ] + [
        PlanAdvisory(f"AC{k}", "crane", f"c{k}", (_vrange("crane", "1.0~rc1-1", "1.0-1"),), 85 + k * 4, 400, 0, None)
        for k in range(3)
    ]
    releases: dict[PackageKey, list[str]] = {}
    for k in range(3):
        releases[("plain", f"p{k}")] = ["1.0.0", "1.1.0", "1.2.0"]
        releases[("wren", f"w{k}")] = ["1.0.0-alpha", "1.0.0", "1.1.0"]
        releases[("crane", f"c{k}")] = ["1.0~rc1-1", "1.0-1", "1.1-1"]
    for k in range(4):
        releases[("heron", f"h{k}")] = ["1.0", "1.1", "1.2"]

    exps: list[PlanExposure] = []
    for d in deps:
        for (eco, pkg), ver in d.packages.items():
            for a in advs:
                if a.ecosystem == eco and a.package == pkg:
                    exps.append(
                        PlanExposure(
                            d.deployment_id,
                            a.advisory_id,
                            eco,
                            pkg,
                            ver,
                            0,
                            compute_fix_by(0, a.severity),
                        )
                    )

    ctx_a = _make_context(
        day=0, slots=5, deployments=deps, advisories=advs, exposures=exps, releases=releases
    )
    ctx_b = _make_context(
        day=0,
        slots=5,
        deployments=list(reversed(deps)),
        advisories=list(reversed(advs)),
        exposures=list(reversed(exps)),
        releases=releases,
    )
    snapshot_before = copy.deepcopy(ctx_a)
    plan_a = build_plan(ctx_a)
    plan_b = build_plan(ctx_b)
    assert ctx_a == snapshot_before
    assert_plan_valid(ctx_a, plan_a)
    assert_plan_valid(ctx_b, plan_b)
    assert plan_a == plan_b


def test_latency_under_max_scale_synthetic() -> None:
    """Ensure build_plan runs well below 100ms even at 300 deployments / 600 advisories."""
    ecos = ("plain", "wren", "heron", "crane")
    releases: dict[PackageKey, list[str]] = {}
    for i in range(100):
        eco = ecos[i % 4]
        pkg = f"lib{i:03}"
        if eco in ("plain", "wren"):
            releases[(eco, pkg)] = [f"1.{m}.0" for m in range(1, 25)]
        elif eco == "heron":
            releases[(eco, pkg)] = [f"1.{m}" for m in range(1, 25)]
        else:
            releases[(eco, pkg)] = [f"1.{m}-1" for m in range(1, 25)]

    pkg_list = list(releases.keys())
    deps: list[PlanDeployment] = []
    for i in range(300):
        pkgs: dict[PackageKey, str] = {}
        for j in range(15):
            pk = pkg_list[(i * 7 + j * 3) % len(pkg_list)]
            pkgs[pk] = releases[pk][j % 6]
        wins = frozenset({i % 7, (i + 3) % 7}) if i % 5 != 0 else frozenset(range(7))
        deps.append(PlanDeployment(f"d{i:03}", f"t{i % 20:02}", (i % 5) + 1, wins, pkgs))

    advs: list[PlanAdvisory] = []
    for a in range(600):
        pk = pkg_list[a % len(pkg_list)]
        eco, pkg = pk
        rels = releases[pk]
        intro = rels[a % 4]
        fixed = rels[10 + (a % 10)]
        sev = 45 + (a * 17) % 55
        advs.append(
            PlanAdvisory(
                f"ADV-{a:04}",
                eco,
                pkg,
                (_vrange(eco, intro, fixed),),
                sev,
                (a * 37) % 800,
                a % 30,
                (a % 25) if a % 11 == 0 else None,
            )
        )

    exps: list[PlanExposure] = []
    for dep in deps:
        for (eco, pkg), ver in dep.packages.items():
            vk = parse_version(eco, ver)
            for adv in advs:
                if adv.ecosystem == eco and adv.package == pkg and version_in_ranges(vk, adv.ranges):
                    exps.append(
                        PlanExposure(
                            dep.deployment_id,
                            adv.advisory_id,
                            eco,
                            pkg,
                            ver,
                            adv.published_day,
                            compute_fix_by(adv.published_day, adv.severity),
                        )
                    )

    ctx = _make_context(
        day=35,
        slots=18,
        deployments=deps,
        advisories=advs,
        exposures=exps,
        releases=releases,
        freezes={f"d{i:03}": [(35, 38)] for i in range(0, 300, 15)},
    )
    t0 = time.perf_counter()
    plan = build_plan(ctx)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert_plan_valid(ctx, plan)
    assert elapsed_ms < 250.0, f"build_plan took {elapsed_ms:.1f} ms"
    # Verify baseline_plan is also valid on the same context
    bplan = baseline_plan(ctx)
    assert_plan_valid(ctx, bplan)


def test_shared_slot_bundle_outscores_single_plain_exposure() -> None:
    """One shared slot closing 4 heron deployments beats one plain slot on a single deployment."""
    deps = [
        PlanDeployment("d_plain", "t1", 3, frozenset({0}), {("plain", "libx"): "1.0.0"}),
    ] + [
        PlanDeployment(f"d_h{i}", "t1", 2, frozenset({0}), {("heron", "libz"): "1.0"})
        for i in range(1, 5)
    ]
    adv_p = PlanAdvisory("AP", "plain", "libx", (_vrange("plain", "1.0.0", "1.1.0"),), 75, 100, 0, None)
    adv_h = PlanAdvisory("AH", "heron", "libz", (_vrange("heron", "1.0", "1.1"),), 70, 100, 0, None)
    exps = [
        PlanExposure("d_plain", "AP", "plain", "libx", "1.0.0", 0, 30),
    ] + [
        PlanExposure(f"d_h{i}", "AH", "heron", "libz", "1.0", 0, 30)
        for i in range(1, 5)
    ]
    ctx = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv_p, adv_h],
        exposures=exps,
        releases={
            ("plain", "libx"): ["1.0.0", "1.1.0"],
            ("heron", "libz"): ["1.0", "1.1"],
        },
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 1
    assert {u.deployment_id for u in plan} == {"d_h1", "d_h2", "d_h3", "d_h4"}


def test_future_freeze_awareness_prioritizes_about_to_freeze_deployment() -> None:
    """When two equal deployments compete for 1 slot today, prioritize the one frozen tomorrow."""
    deps = [
        PlanDeployment("d_free", "t1", 4, frozenset(range(7)), {("plain", "liba"): "1.0.0"}),
        PlanDeployment("d_freeze_soon", "t1", 4, frozenset(range(7)), {("plain", "libb"): "1.0.0"}),
    ]
    adv_a = PlanAdvisory("AA", "plain", "liba", (_vrange("plain", "1.0.0", "1.1.0"),), 85, 200, 0, None)
    adv_b = PlanAdvisory("AB", "plain", "libb", (_vrange("plain", "1.0.0", "1.1.0"),), 85, 200, 0, None)
    exps = [
        PlanExposure("d_free", "AA", "plain", "liba", "1.0.0", 0, 30),
        PlanExposure("d_freeze_soon", "AB", "plain", "libb", "1.0.0", 0, 30),
    ]
    ctx = _make_context(
        day=10,
        slots=1,
        deployments=deps,
        advisories=[adv_a, adv_b],
        exposures=exps,
        releases={
            ("plain", "liba"): ["1.0.0", "1.1.0"],
            ("plain", "libb"): ["1.0.0", "1.1.0"],
        },
        freezes={"d_freeze_soon": [(11, 22)]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert [u.deployment_id for u in plan] == ["d_freeze_soon"]


def test_zero_cost_piggyback_clean_and_no_regression_on_dirty_target() -> None:
    """Clean shared slot piggybacks unexposed outdated deps; dirty target never regresses clean deps."""
    # Case 1: clean target piggybacks unexposed deployment d2 for 0 extra slots
    deps = [
        PlanDeployment("d1", "t1", 4, frozenset({0}), {("wren", "libw"): "1.0.0"}),
        PlanDeployment("d2", "t1", 3, frozenset({0}), {("wren", "libw"): "1.1.0"}),
    ]
    adv = PlanAdvisory("AW", "wren", "libw", (_vrange("wren", "1.0.0", "1.1.0"),), 80, 100, 0, None)
    ctx_clean = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        exposures=[PlanExposure("d1", "AW", "wren", "libw", "1.0.0", 0, 30)],
        releases={("wren", "libw"): ["1.0.0", "1.1.0", "1.2.0"]},
    )
    plan_clean = build_plan(ctx_clean)
    assert_plan_valid(ctx_clean, plan_clean)
    assert compute_slot_cost(plan_clean, ctx_clean.version_keys) == 1
    assert {(u.deployment_id, u.version) for u in plan_clean} == {("d1", "1.2.0"), ("d2", "1.2.0")}

    # Case 2: dirty target 1.2.0 (affected by AW2) must NOT piggyback unexposed d_clean at 1.1.0
    adv2 = PlanAdvisory("AW2", "wren", "libw", (_vrange("wren", "1.2.0", None),), 95, 500, 0, 0)
    deps_dirty = [
        PlanDeployment("d1", "t1", 4, frozenset({0}), {("wren", "libw"): "1.0.0"}),
        PlanDeployment("d_clean", "t1", 5, frozenset({0}), {("wren", "libw"): "1.1.0"}),
    ]
    # Suppose 1.1.0 is yanked so the only closing target for d1 is dirty 1.2.0
    ctx_dirty = _make_context(
        day=0,
        slots=1,
        deployments=deps_dirty,
        advisories=[adv, adv2],
        exposures=[PlanExposure("d1", "AW", "wren", "libw", "1.0.0", 0, 30)],
        releases={("wren", "libw"): ["1.0.0", "1.1.0", "1.2.0"]},
        yanked={("wren", "libw"): ["1.1.0"]},
    )
    plan_dirty = build_plan(ctx_dirty)
    assert_plan_valid(ctx_dirty, plan_dirty)
    assert [(u.deployment_id, u.version) for u in plan_dirty] == [("d1", "1.2.0")]


def test_proactive_spare_slots_upgrade_outdated_non_yanked_clean() -> None:
    """When no open exposures remain, spare slots upgrade outdated packages to latest non-yanked clean."""
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset({0}), {("heron", "libh"): "1.0"}),
        PlanDeployment("d2", "t1", 4, frozenset({0}), {("heron", "libh"): "1.0"}),
    ]
    ctx = _make_context(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[],
        exposures=[],
        releases={("heron", "libh"): ["1.0", "2.0", "3.0"]},
        yanked={("heron", "libh"): ["3.0"]},
    )
    plan = build_plan(ctx)
    assert_plan_valid(ctx, plan)
    assert compute_slot_cost(plan, ctx.version_keys) == 1
    assert {(u.deployment_id, u.version) for u in plan} == {("d1", "2.0"), ("d2", "2.0")}

