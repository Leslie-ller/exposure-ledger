"""Unit, invariant, optimization-property, and latency tests for the Stage-1 engine."""

from __future__ import annotations

import copy
import time
from typing import Optional

from app.engine import build_plan
from app.models import (
    VersionRange,
    compute_fix_by,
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


def _make_ctx(
    *,
    day: int,
    slots: int,
    deployments: list[PlanDeployment],
    advisories: list[PlanAdvisory],
    releases: dict[str, list[str]],
    open_exposures: Optional[list[PlanExposure]] = None,
) -> PlanningContext:
    """Build a valid PlanningContext with sorted releases and version_tuples cache."""
    version_tuples: dict[str, tuple[int, int, int]] = {}
    sorted_releases: dict[str, tuple[str, ...]] = {}
    for pkg, vers in releases.items():
        for v in vers:
            version_tuples[v] = parse_version(v)
        sorted_releases[pkg] = tuple(sorted(set(vers), key=lambda v: version_tuples[v]))

    for dep in deployments:
        for v in dep.packages.values():
            version_tuples.setdefault(v, parse_version(v))

    dep_map = {d.deployment_id: d for d in deployments}
    adv_map = {a.advisory_id: a for a in advisories}

    if open_exposures is None:
        computed: list[PlanExposure] = []
        for dep in deployments:
            for adv in advisories:
                running = dep.packages.get(adv.package)
                if running is None:
                    continue
                if version_in_ranges(version_tuples[running], adv.ranges):
                    opened = adv.published_day
                    computed.append(
                        PlanExposure(
                            deployment_id=dep.deployment_id,
                            advisory_id=adv.advisory_id,
                            package=adv.package,
                            version=running,
                            opened_day=opened,
                            fix_by=compute_fix_by(opened, adv.severity),
                        )
                    )
        open_exposures = computed

    return PlanningContext(
        day=day,
        slots=slots,
        deployments=dep_map,
        advisories=adv_map,
        open_exposures=tuple(open_exposures),
        releases=sorted_releases,
        version_tuples=version_tuples,
    )


def assert_rules_3_and_4(ctx: PlanningContext, upgrades: list[PlannedUpgrade]) -> None:
    """Verify every Stage-1 Rule 3 and Rule 4 postcondition on a plan."""
    assert len(upgrades) <= ctx.slots, f"exceeded slots: {len(upgrades)} > {ctx.slots}"
    seen_pairs: set[tuple[str, str]] = set()

    for upg in upgrades:
        assert upg.deployment_id in ctx.deployments, f"unknown deployment {upg.deployment_id}"
        dep = ctx.deployments[upg.deployment_id]
        assert is_in_window(ctx.day, dep.windows), (
            f"deployment {upg.deployment_id} outside windows {dep.windows} on day {ctx.day}"
        )
        assert upg.package in dep.packages, (
            f"deployment {upg.deployment_id} does not run {upg.package}"
        )
        running_ver = dep.packages[upg.package]
        pkg_releases = ctx.releases.get(upg.package, ())
        assert upg.version in pkg_releases, f"version {upg.version} not released for {upg.package}"
        assert ctx.version_tuples[upg.version] > ctx.version_tuples[running_ver], (
            f"target {upg.version} not newer than running {running_ver}"
        )
        pair = (upg.deployment_id, upg.package)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)

    if len(upgrades) < ctx.slots:
        for exp in ctx.open_exposures:
            pair = (exp.deployment_id, exp.package)
            if pair in seen_pairs:
                continue
            dep = ctx.deployments[exp.deployment_id]
            if not is_in_window(ctx.day, dep.windows):
                continue
            running_ver = dep.packages.get(exp.package)
            if running_ver is None:
                continue
            running_t = ctx.version_tuples[running_ver]
            adv = ctx.advisories[exp.advisory_id]
            for rel_ver in ctx.releases.get(exp.package, ()):
                rel_t = ctx.version_tuples[rel_ver]
                if rel_t > running_t and not version_in_ranges(rel_t, adv.ranges):
                    raise AssertionError(
                        f"Rule 4 violated: unused slots ({len(upgrades)}/{ctx.slots}) "
                        f"while {pair}->{rel_ver} closes {exp.advisory_id}"
                    )


def test_empty_and_zero_slots() -> None:
    dep = PlanDeployment("d1", "t1", 5, frozenset({0, 1, 2, 3, 4, 5, 6}), {"libz": "1.0.0"})
    adv = PlanAdvisory(
        "A1",
        "libz",
        (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),),
        95,
        800,
        0,
        0,
    )
    ctx_zero = _make_ctx(
        day=0,
        slots=0,
        deployments=[dep],
        advisories=[adv],
        releases={"libz": ["1.0.0", "1.1.0"]},
    )
    assert build_plan(ctx_zero) == []

    # Already on latest release with no advisories -> empty plan
    ctx_no_exp = _make_ctx(
        day=0,
        slots=10,
        deployments=[dep],
        advisories=[],
        releases={"libz": ["1.0.0"]},
    )
    plan = build_plan(ctx_no_exp)
    assert_rules_3_and_4(ctx_no_exp, plan)
    assert plan == []


def test_window_and_unfixable_filtering() -> None:
    dep_in = PlanDeployment("d1", "t1", 3, frozenset({2}), {"liba": "1.0.0", "libb": "1.0.0"})
    dep_out = PlanDeployment("d2", "t1", 5, frozenset({0, 1}), {"liba": "1.0.0"})

    adv_a = PlanAdvisory(
        "A1",
        "liba",
        (VersionRange(None, parse_version("1.1.0")),),
        80,
        100,
        0,
        None,
    )
    adv_b = PlanAdvisory(
        "A2",
        "libb",
        (VersionRange(parse_version("1.0.0"), None),),
        100,
        900,
        0,
        0,
    )
    ctx = _make_ctx(
        day=9,  # 9 % 7 == 2
        slots=5,
        deployments=[dep_in, dep_out],
        advisories=[adv_a, adv_b],
        releases={"liba": ["1.0.0", "1.1.0"], "libb": ["1.0.0", "1.1.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert any(u.deployment_id == "d1" and u.package == "liba" and u.version == "1.1.0" for u in plan)
    assert all(u.deployment_id != "d2" for u in plan)
    # libb has no clean release (A2 covers [1.0.0, None)), so should not be upgraded
    assert all(u.package != "libb" for u in plan)


def test_multi_range_and_regression_avoidance() -> None:
    # A1 affects [1.0.0, 1.2.0); A2 affects [1.2.0, 1.4.0); 1.4.0 and 1.5.0 are clean.
    # Engine must jump to latest clean 1.5.0 instead of regressing into A2 at 1.2.0.
    dep = PlanDeployment("d1", "t1", 4, frozenset({0}), {"libx": "1.0.0"})
    adv1 = PlanAdvisory(
        "A1",
        "libx",
        (VersionRange(parse_version("1.0.0"), parse_version("1.2.0")),),
        85,
        200,
        0,
        None,
    )
    adv2 = PlanAdvisory(
        "A2",
        "libx",
        (VersionRange(parse_version("1.2.0"), parse_version("1.4.0")),),
        90,
        500,
        0,
        None,
    )
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=[dep],
        advisories=[adv1, adv2],
        releases={"libx": ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d1", "libx", "1.5.0")]


def test_multi_advisory_bundling_beats_single_higher_advisory() -> None:
    # d1/liba has 3 open exposures (sev 60 each -> combined 5*180 = 900);
    # d2/libb has 1 open exposure (sev 95 -> 5*95 = 475, same window & deadline band).
    # With 1 slot, engine must prefer d1/liba (closing all 3 exposures in 1 slot!).
    deps = [
        PlanDeployment("d1", "t1", 5, frozenset(range(7)), {"liba": "1.0.0"}),
        PlanDeployment("d2", "t1", 5, frozenset(range(7)), {"libb": "1.0.0"}),
    ]
    advs = [
        PlanAdvisory("A1", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 60, 10, 0, None),
        PlanAdvisory("A2", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.2.0")),), 60, 10, 0, None),
        PlanAdvisory("A3", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.3.0")),), 60, 10, 0, None),
        PlanAdvisory("B1", "libb", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 75, 10, 0, None),
    ]
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=deps,
        advisories=advs,
        releases={"liba": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"], "libb": ["1.0.0", "1.1.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d1", "liba", "1.3.0")]


def test_window_scarcity_and_overdue_cliff_prioritization() -> None:
    # d_daily has daily windows [0..6], crit=4, sev=80 (320/day), fix_by=30.
    # d_weekly has 1 window/week [0], crit=4, sev=90 (360/day today, jumps to 1800/day after fix_by=2!).
    # With 1 slot today (day 0), rolling-horizon dual must patch d_weekly today and defer d_daily to day 1.
    deps = [
        PlanDeployment("d_daily", "t1", 4, frozenset(range(7)), {"liba": "1.0.0"}),
        PlanDeployment("d_weekly", "t1", 4, frozenset({0}), {"libb": "1.0.0"}),
    ]
    advs = [
        PlanAdvisory("A_daily", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 85, 0, 0, None),
        PlanAdvisory("A_weekly", "libb", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 90, 0, 0, None),
    ]
    exps = [
        PlanExposure("d_daily", "A_daily", "liba", "1.0.0", opened_day=0, fix_by=30),
        PlanExposure("d_weekly", "A_weekly", "libb", "1.0.0", opened_day=0, fix_by=2),
    ]
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=deps,
        advisories=advs,
        releases={"liba": ["1.0.0", "1.1.0"], "libb": ["1.0.0", "1.1.0"]},
        open_exposures=exps,
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d_weekly", "libb", "1.1.0")]


def test_likelihood_prioritization_on_equal_current_weight() -> None:
    # Identical severity/criticality/windows/fix_by, but A_high has likelihood=900 vs A_low=1.
    deps = [
        PlanDeployment("d1", "t1", 4, frozenset({0}), {"liba": "1.0.0"}),
        PlanDeployment("d2", "t1", 4, frozenset({0}), {"libb": "1.0.0"}),
    ]
    advs = [
        PlanAdvisory("A_low", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 80, 1, 0, None),
        PlanAdvisory("A_high", "libb", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 80, 900, 0, None),
    ]
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=deps,
        advisories=advs,
        releases={"liba": ["1.0.0", "1.1.0"], "libb": ["1.0.0", "1.1.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d2", "libb", "1.1.0")]


def test_spare_slots_proactive_upgrade_preserves_rule_4() -> None:
    # d1 runs liba (exposed) and libb (outdated but clean). With 2 slots, must close liba and may
    # proactively upgrade libb to 1.2.0.
    dep = PlanDeployment("d1", "t1", 5, frozenset({0}), {"liba": "1.0.0", "libb": "1.0.0"})
    adv = PlanAdvisory("A1", "liba", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 75, 100, 0, None)
    ctx = _make_ctx(
        day=0,
        slots=2,
        deployments=[dep],
        advisories=[adv],
        releases={"liba": ["1.0.0", "1.1.0"], "libb": ["1.0.0", "1.1.0", "1.2.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert PlannedUpgrade("d1", "liba", "1.1.0") in plan
    assert PlannedUpgrade("d1", "libb", "1.2.0") in plan


def test_determinism_and_non_mutation() -> None:
    deployments = [
        PlanDeployment(
            f"d{i:02d}",
            "t1",
            (i % 5) + 1,
            frozenset({0, 3}) if i % 2 else frozenset(range(7)),
            {"lib1": "1.0.0", "lib2": "1.0.0"},
        )
        for i in range(12)
    ]
    advisories = [
        PlanAdvisory("A1", "lib1", (VersionRange(parse_version("1.0.0"), parse_version("1.2.0")),), 75, 300, 0, None),
        PlanAdvisory("A2", "lib2", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 92, 600, 0, 0),
        PlanAdvisory("A3", "lib1", (VersionRange(parse_version("1.0.0"), parse_version("1.3.0")),), 55, 100, 1, None),
    ]
    ctx1 = _make_ctx(
        day=7,
        slots=5,
        deployments=deployments,
        advisories=advisories,
        releases={"lib1": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"], "lib2": ["1.0.0", "1.1.0"]},
    )
    # Reverse open_exposures, deployments, and advisories insertion orders
    ctx2 = PlanningContext(
        day=ctx1.day,
        slots=ctx1.slots,
        deployments=dict(reversed(list(ctx1.deployments.items()))),
        advisories=dict(reversed(list(ctx1.advisories.items()))),
        open_exposures=tuple(reversed(ctx1.open_exposures)),
        releases=ctx1.releases,
        version_tuples=ctx1.version_tuples,
    )
    before_packages = copy.deepcopy({k: d.packages for k, d in ctx1.deployments.items()})
    plan1 = build_plan(ctx1)
    plan2 = build_plan(ctx2)
    assert plan1 == plan2
    assert_rules_3_and_4(ctx1, plan1)
    assert {k: d.packages for k, d in ctx1.deployments.items()} == before_packages


def test_matches_baseline_contract_on_tie_order() -> None:
    deps = [
        PlanDeployment("d2", "t1", 3, frozenset({0}), {"liba": "1.0.0"}),
        PlanDeployment("d1", "t1", 3, frozenset({0}), {"liba": "1.0.0"}),
    ]
    adv = PlanAdvisory(
        "A1",
        "liba",
        (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),),
        70,
        50,
        0,
        None,
    )
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=deps,
        advisories=[adv],
        releases={"liba": ["1.0.0", "1.1.0"]},
    )
    assert_rules_3_and_4(ctx, baseline_plan(ctx))
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d1", "liba", "1.1.0")]


def test_scale_latency_under_budget() -> None:
    """300 deployments x 30 packages, 600 advisories must plan well under 400 ms at slots=50 and slots=500."""
    num_pkgs = 100
    releases: dict[str, list[str]] = {
        f"lib{p:03d}": [f"1.{v}.0" for v in range(15)]
        for p in range(num_pkgs)
    }
    deployments = [
        PlanDeployment(
            deployment_id=f"d{d:03d}",
            team_id=f"t{d % 20:02d}",
            criticality=(d % 5) + 1,
            windows=frozenset({d % 7, (d + 3) % 7}) if d % 3 else frozenset(range(7)),
            packages={f"lib{(d * 7 + k) % num_pkgs:03d}": f"1.{k % 5}.0" for k in range(30)},
        )
        for d in range(300)
    ]
    advisories = [
        PlanAdvisory(
            advisory_id=f"ADV-{a:04d}",
            package=f"lib{a % num_pkgs:03d}",
            ranges=(VersionRange(parse_version("1.0.0"), parse_version(f"1.{(a % 10) + 2}.0")),),
            severity=20 + (a % 80),
            likelihood=(a * 37) % 1001,
            published_day=a % 60,
            exploited_day=(a % 60) + 2 if a % 11 == 0 else None,
        )
        for a in range(600)
    ]
    for slots in (50, 500):
        ctx = _make_ctx(
            day=70,
            slots=slots,
            deployments=deployments,
            advisories=advisories,
            releases=releases,
        )
        t0 = time.monotonic()
        plan = build_plan(ctx)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert_rules_3_and_4(ctx, plan)
        assert len(plan) == slots
        assert elapsed_ms < 400.0, f"build_plan(slots={slots}) took {elapsed_ms:.1f} ms (>= 400 ms)"


def test_partial_close_and_regression_net_value_selection() -> None:
    """When no clean release exists, pick highest net-value newer release and preserve Rule 4."""
    # libp releases: 1.0.0, 1.1.0, 1.2.0, 1.3.0
    # A1 (sev 70): [1.0.0, 1.1.0) -> currently open on d1
    # A2 (sev 95, exploited): [1.1.0, 1.2.0) -> severe regression on 1.1.0
    # A3 (sev 25): [1.2.0, None) -> mild regression on 1.2.0 and 1.3.0 (no clean release exists)
    # Engine must choose 1.3.0 (newest release with mild A3 regression, avoiding severe A2 at 1.1.0).
    dep = PlanDeployment("d1", "t1", 5, frozenset({0}), {"libp": "1.0.0"})
    advs = [
        PlanAdvisory("A1", "libp", (VersionRange(parse_version("1.0.0"), parse_version("1.1.0")),), 70, 100, 0, None),
        PlanAdvisory("A2", "libp", (VersionRange(parse_version("1.1.0"), parse_version("1.2.0")),), 95, 900, 0, 0),
        PlanAdvisory("A3", "libp", (VersionRange(parse_version("1.2.0"), None),), 25, 10, 0, None),
    ]
    ctx = _make_ctx(
        day=0,
        slots=1,
        deployments=[dep],
        advisories=advs,
        releases={"libp": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]},
    )
    plan = build_plan(ctx)
    assert_rules_3_and_4(ctx, plan)
    assert plan == [PlannedUpgrade("d1", "libp", "1.3.0")]


def test_determinism_mixed_clean_and_partial_permutations() -> None:
    """Permuting deployments, advisories, and open_exposures yields bit-for-bit identical plans."""
    deployments = [
        PlanDeployment(
            f"d{i:02d}",
            f"t{i % 3}",
            (i % 5) + 1,
            frozenset({0, 3}) if i % 2 else frozenset(range(7)),
            {"clean_pkg": f"1.{i % 3}.0", "part_pkg": "1.0.0", "spare_pkg": "1.0.0"},
        )
        for i in range(18)
    ]
    advisories = [
        PlanAdvisory("C1", "clean_pkg", (VersionRange((1, 0, 0), (1, 3, 0)),), 75, 400, 0, None),
        PlanAdvisory("C2", "clean_pkg", (VersionRange((1, 0, 0), (1, 4, 0)),), 92, 600, 1, 2),
        PlanAdvisory("P1", "part_pkg", (VersionRange((1, 0, 0), (1, 2, 0)),), 85, 300, 0, None),
        PlanAdvisory("P2", "part_pkg", (VersionRange((1, 0, 0), (1, 1, 0)),), 60, 200, 0, None),
        PlanAdvisory("P3", "part_pkg", (VersionRange((1, 2, 0), None),), 30, 50, 0, None),
        PlanAdvisory("P4", "part_pkg", (VersionRange((1, 1, 0), (1, 2, 0)),), 95, 800, 0, 0),
    ]
    releases = {
        "clean_pkg": ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"],
        "part_pkg": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"],
        "spare_pkg": ["1.0.0", "1.1.0", "1.2.0"],
    }

    for slots in (4, 12, 50):
        ctx_base = _make_ctx(
            day=7,
            slots=slots,
            deployments=deployments,
            advisories=advisories,
            releases=releases,
        )
        plan_base = build_plan(ctx_base)
        assert_rules_3_and_4(ctx_base, plan_base)

        # Reverse orderings and rotate open_exposures
        exps_list = list(ctx_base.open_exposures)
        ctx_perm = PlanningContext(
            day=ctx_base.day,
            slots=ctx_base.slots,
            deployments=dict(reversed(list(ctx_base.deployments.items()))),
            advisories=dict(reversed(list(ctx_base.advisories.items()))),
            open_exposures=tuple(exps_list[len(exps_list) // 3 :] + list(reversed(exps_list[: len(exps_list) // 3]))),
            releases=ctx_base.releases,
            version_tuples=ctx_base.version_tuples,
        )
        plan_perm = build_plan(ctx_perm)
        assert plan_perm == plan_base


def test_extreme_stage1_scale_latency_and_determinism() -> None:
    """Max Stage-1 scale (300 deps, 100 pkgs, 3000 releases, 600 advs) stays well under 200 ms."""
    num_pkgs = 100
    releases: dict[str, list[str]] = {
        f"lib{p:03d}": [f"1.{v}.0" for v in range(30)]
        for p in range(num_pkgs)
    }
    deployments = [
        PlanDeployment(
            deployment_id=f"d{d:03d}",
            team_id=f"t{d % 20:02d}",
            criticality=(d % 5) + 1,
            windows=frozenset({d % 7, (d + 3) % 7}) if d % 3 else frozenset(range(7)),
            packages={f"lib{(d * 7 + k) % num_pkgs:03d}": f"1.{k % 5}.0" for k in range(30)},
        )
        for d in range(300)
    ]
    advisories = [
        PlanAdvisory(
            advisory_id=f"ADV-{a:04d}",
            package=f"lib{a % num_pkgs:03d}",
            ranges=(
                VersionRange(
                    parse_version("1.0.0"),
                    None if a % 47 == 0 else parse_version(f"1.{(a % 20) + 2}.0"),
                ),
            ),
            severity=20 + (a % 80),
            likelihood=(a * 37) % 1001,
            published_day=a % 60,
            exploited_day=(a % 60) + 2 if a % 11 == 0 else None,
        )
        for a in range(600)
    ]
    base_ctx = _make_ctx(
        day=70,
        slots=36,
        deployments=deployments,
        advisories=advisories,
        releases=releases,
    )
    for slots in (36, 100, 1000):
        ctx = PlanningContext(
            day=base_ctx.day,
            slots=slots,
            deployments=base_ctx.deployments,
            advisories=base_ctx.advisories,
            open_exposures=base_ctx.open_exposures,
            releases=base_ctx.releases,
            version_tuples=base_ctx.version_tuples,
        )
        t0 = time.monotonic()
        plan = build_plan(ctx)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert_rules_3_and_4(ctx, plan)
        assert len(plan) == slots
        assert elapsed_ms < 200.0, f"build_plan(max-scale, slots={slots}) took {elapsed_ms:.1f} ms"

        ctx_rev = PlanningContext(
            day=ctx.day,
            slots=ctx.slots,
            deployments=dict(reversed(list(ctx.deployments.items()))),
            advisories=dict(reversed(list(ctx.advisories.items()))),
            open_exposures=tuple(reversed(ctx.open_exposures)),
            releases=ctx.releases,
            version_tuples=ctx.version_tuples,
        )
        assert build_plan(ctx_rev) == plan
