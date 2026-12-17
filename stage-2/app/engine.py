"""Stage-2 baseline patch planning decision engine ("A starting policy" + §14).

Exports `build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]`, adhering
strictly to Stage-2 Rules 3 & 4, shared-slot accounting, yanked releases,
deployment freezes, determinism, and non-mutation of `ctx`.
"""

from __future__ import annotations

from app.planner_contract import PlannedUpgrade, PlanningContext, baseline_plan


def build_plan(ctx: PlanningContext) -> list[PlannedUpgrade]:
    """Build a deterministic Stage-2 patch plan using the specification's starting policy."""
    return baseline_plan(ctx)
