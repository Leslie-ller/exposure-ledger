"""Stage-4 Bayesian execution-reliability and pending late-scan inference.

All inferred probabilities are strictly positive scoring priors (> 0) used only to rank
competing upgrades on contended days; they never suppress Rule-4 witnesses or treat an
unconfirmed upgrade as closed without scan evidence.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from app.models import PackageKey, VersionKey, parse_version, version_in_ranges
from app.planner_contract import PlanAdvisory, PlanningContext

LATE_SCAN_WINDOW = 14
HMM_LOOKBACK_DAYS = 10

# Principled Stage-4 priors (non-brittle, strictly positive)
DEFAULT_P_FAIL = 0.10
DEFAULT_P_LATE_SCAN = 0.08
DEFAULT_P_ENTER_OUTAGE = 0.015
DEFAULT_P_RECOVER_OUTAGE = 0.25
DEFAULT_OUTAGE_CONF_EPS = 0.02
DEFAULT_OUTAGE_DEADZONE = 0.15
DEFAULT_MIN_TEAM_EXEC = 0.08
DEFAULT_MIN_STILL_OPEN = 0.03


def _resolve_vk(ctx: PlanningContext, eco: str, ver: str) -> VersionKey:
    vk = ctx.version_keys.get((eco, ver))
    if vk is None:
        return parse_version(eco, ver)
    return vk


@dataclass(slots=True)
class ExecutionPriors:
    """Inferred Stage-4 Day-0 execution and pending-late-scan priors."""

    day: int
    team_exec_prob: dict[str, float]
    team_outage_by_day: dict[str, dict[int, float]]
    # (dep_id, pk) -> list of (p_day, target_vk) for unconfirmed recent plans
    unconfirmed_pkg_plans: dict[tuple[str, PackageKey], list[tuple[int, VersionKey]]]
    # (dep_id, pk) -> True if a scan strictly after the last unconfirmed plan disproved it
    pkg_disproven_by_scan: set[tuple[str, PackageKey]]
    # dep_id -> True if deployment has at least one active unconfirmed package plan
    unconfirmed_deps: set[str]
    use_team_hmm: bool = True
    use_late_scan_dedup: bool = True

    def get_team_exec(self, team_id: str) -> float:
        if not self.use_team_hmm:
            return 1.0
        return self.team_exec_prob.get(team_id, 1.0)

    def has_unconfirmed_dep(self, dep_id: str) -> bool:
        return self.use_late_scan_dedup and dep_id in self.unconfirmed_deps

    def has_unconfirmed_pkg(self, dep_id: str, pk: PackageKey) -> bool:
        if not self.use_late_scan_dedup:
            return False
        key = (dep_id, pk)
        return key not in self.pkg_disproven_by_scan and key in self.unconfirmed_pkg_plans

    def _posterior_from_days(self, team_id: str, relevant_days: list[int]) -> float:
        outage_hist = self.team_outage_by_day.get(team_id)
        p_all_fail = 1.0
        p_late_sum = 0.0
        day = self.day

        for p_day in relevant_days:
            lag = day - p_day
            if lag <= 0 or lag >= LATE_SCAN_WINDOW:
                continue
            p_out_d = outage_hist.get(p_day, 0.03) if outage_hist else 0.03
            # Effective failure probability on p_day conditioned on team's outage posterior
            q_fail = p_out_d + (1.0 - p_out_d) * DEFAULT_P_FAIL
            still_delayed = (LATE_SCAN_WINDOW - lag) / float(LATE_SCAN_WINDOW)
            p_late_sum += p_all_fail * (1.0 - q_fail) * DEFAULT_P_LATE_SCAN * still_delayed
            p_all_fail *= q_fail

        denom = p_all_fail + p_late_sum
        if denom <= 0.0:
            return 1.0
        prob = p_all_fail / denom
        return prob if prob >= DEFAULT_MIN_STILL_OPEN else DEFAULT_MIN_STILL_OPEN

    def get_adv_still_open(
        self,
        dep_id: str,
        team_id: str,
        pk: PackageKey,
        adv: PlanAdvisory,
    ) -> float:
        """Return Bayesian posterior P(this specific exposure still genuinely open) in [min, 1.0]."""
        if not self.use_late_scan_dedup:
            return 1.0
        key = (dep_id, pk)
        if key in self.pkg_disproven_by_scan:
            return 1.0
        attempts = self.unconfirmed_pkg_plans.get(key)
        if not attempts:
            return 1.0

        # Filter strictly to prior unconfirmed attempts whose target version actually closes `adv`
        # (safe under range amendments and mixed advisories on the same package!).
        adv_ranges = adv.ranges
        relevant_days: list[int] = []
        for p_day, tgt_vk in attempts:
            if not version_in_ranges(tgt_vk, adv_ranges):
                relevant_days.append(p_day)

        if not relevant_days:
            return 1.0

        return self._posterior_from_days(team_id, relevant_days)

    def get_adv_newly_introduced(
        self,
        dep_id: str,
        team_id: str,
        pk: PackageKey,
        adv: PlanAdvisory,
        tgt_vk: VersionKey,
    ) -> float:
        """Return Bayesian posterior P(upgrading `(dep_id, pk)` to `tgt_vk` newly introduces `adv`).

        A prior unconfirmed attempt `(p_day, prev_vk)` prevents `tgt_vk` from newly introducing
        `adv` only if executing `prev_vk` would already expose `dep_id` to `adv`
        (`version_in_ranges(prev_vk, adv.ranges)`) or already move `dep_id` to at least `tgt_vk`
        (`prev_vk >= tgt_vk`, making today's upgrade to `tgt_vk` a no-op).
        """
        if not self.use_late_scan_dedup:
            return 1.0
        key = (dep_id, pk)
        if key in self.pkg_disproven_by_scan:
            return 1.0
        attempts = self.unconfirmed_pkg_plans.get(key)
        if not attempts:
            return 1.0

        adv_ranges = adv.ranges
        relevant_days: list[int] = []
        for p_day, prev_vk in attempts:
            if prev_vk >= tgt_vk or version_in_ranges(prev_vk, adv_ranges):
                relevant_days.append(p_day)

        if not relevant_days:
            return 1.0

        return self._posterior_from_days(team_id, relevant_days)

    def get_pkg_still_open(
        self,
        dep_id: str,
        team_id: str,
        pk: PackageKey,
        closing_advs: list[PlanAdvisory],
    ) -> float:
        """Return P(at least one advisory in `closing_advs` on `pk` is still genuinely open)."""
        if not self.use_late_scan_dedup or not closing_advs:
            return 1.0
        key = (dep_id, pk)
        if key in self.pkg_disproven_by_scan or key not in self.unconfirmed_pkg_plans:
            return 1.0

        p_open = 0.0
        for adv in closing_advs:
            po = self.get_adv_still_open(dep_id, team_id, pk, adv)
            if po > p_open:
                p_open = po
                if p_open >= 0.9999:
                    return 1.0
        return p_open

    def get_bundle_still_open(
        self,
        dep_id: str,
        team_id: str,
        bundle: dict[PackageKey, str],
        dep_exps_by_pkg: dict[PackageKey, list],
        advisories: dict[str, PlanAdvisory],
        version_keys: dict[tuple[str, str], VersionKey] | None = None,
    ) -> float:
        """Return P(bundle closes at least one genuinely still-open exposure) in [min, 1.0]."""
        if not self.use_late_scan_dedup or dep_id not in self.unconfirmed_deps:
            return 1.0
        p_open = 0.0
        found_closed = False
        for pk, tgt_ver in bundle.items():
            exps = dep_exps_by_pkg.get(pk)
            if not exps:
                continue
            eco = pk[0]
            tgt_vk = (
                version_keys.get((eco, tgt_ver))
                if version_keys is not None
                else None
            )
            if tgt_vk is None:
                tgt_vk = parse_version(eco, tgt_ver)
            for exp in exps:
                adv = advisories[exp.advisory_id]
                if not version_in_ranges(tgt_vk, adv.ranges):
                    found_closed = True
                    po = self.get_adv_still_open(dep_id, team_id, pk, adv)
                    if po > p_open:
                        p_open = po
                        if p_open >= 0.9999:
                            return 1.0
        return p_open if found_closed else 1.0

    def get_bundle_day0_prob(
        self,
        dep_id: str,
        team_id: str,
        bundle: dict[PackageKey, str],
        dep_exps_by_pkg: dict[PackageKey, list],
        advisories: dict[str, PlanAdvisory],
    ) -> float:
        """Combined positive Day-0 effective probability `p_exec(team) * p_still_open(bundle)`."""
        return self.get_team_exec(team_id) * self.get_bundle_still_open(
            dep_id, team_id, bundle, dep_exps_by_pkg, advisories
        )


def infer_execution_priors(
    ctx: PlanningContext,
    *,
    use_team_hmm: bool = True,
    use_late_scan_dedup: bool = True,
) -> ExecutionPriors:
    """Infer per-team HMM execution probabilities and per-package pending-late-scan posteriors."""
    day = ctx.day
    if (not use_team_hmm and not use_late_scan_dedup) or not ctx.recent_plans or day <= 0:
        return ExecutionPriors(
            day=day,
            team_exec_prob={},
            team_outage_by_day={},
            unconfirmed_pkg_plans={},
            pkg_disproven_by_scan=set(),
            unconfirmed_deps=set(),
            use_team_hmm=use_team_hmm,
            use_late_scan_dedup=use_late_scan_dedup,
        )

    deployments = ctx.deployments
    min_pkg_day = day - LATE_SCAN_WINDOW
    min_hmm_day = max(0, day - HMM_LOOKBACK_DAYS)

    # Track per-(team, p_day): per-deployment status (1=confirmed, 2=def_fail, 4=unconf)
    team_day_deps: dict[str, dict[int, list[tuple[str, int]]]] = {}

    unconfirmed_pkg_plans: dict[tuple[str, PackageKey], list[tuple[int, VersionKey]]] = {}
    pkg_disproven_by_scan: set[tuple[str, PackageKey]] = set()

    # Iterate plans chronologically (ctx.recent_plans is ascending by day)
    for p_day, upgrades in ctx.recent_plans:
        if p_day >= day or p_day <= min_pkg_day:
            continue
        if not upgrades:
            continue

        # Aggregate per deployment on this plan day
        dep_status: dict[str, int] = {}  # dep_id -> bitmask: 1=confirmed, 2=def_fail, 4=unconf
        for u in upgrades:
            dep_id = u.deployment_id
            dep = deployments.get(dep_id)
            if dep is None:
                continue
            pk: PackageKey = (u.ecosystem, u.package)
            cur_ver = dep.packages.get(pk)
            if cur_ver is None:
                dep_status[dep_id] = dep_status.get(dep_id, 0) | 1
                continue
            cur_vk = _resolve_vk(ctx, u.ecosystem, cur_ver)
            tgt_vk = _resolve_vk(ctx, u.ecosystem, u.version)
            if cur_vk >= tgt_vk:
                dep_status[dep_id] = dep_status.get(dep_id, 0) | 1
            else:
                scan_after = dep.last_scan_day is not None and dep.last_scan_day > p_day
                if scan_after:
                    dep_status[dep_id] = dep_status.get(dep_id, 0) | 2
                    pkg_disproven_by_scan.add((dep_id, pk))
                else:
                    dep_status[dep_id] = dep_status.get(dep_id, 0) | 4
                    key = (dep_id, pk)
                    pkg_disproven_by_scan.discard(key)
                    unconfirmed_pkg_plans.setdefault(key, []).append((p_day, tgt_vk))

        if p_day < min_hmm_day:
            continue

        for dep_id, bits in dep_status.items():
            team_id = deployments[dep_id].team_id
            team_day_deps.setdefault(team_id, {}).setdefault(p_day, []).append((dep_id, bits))

    # Run forward 2-state HMM per team chronologically so probe retries during an active
    # outage count as fresh evidence, while isolated pending late scans on healthy teams do not.
    team_exec_prob: dict[str, float] = {}
    team_outage_by_day: dict[str, dict[int, float]] = {}

    if use_team_hmm or use_late_scan_dedup:
        p_fail = DEFAULT_P_FAIL
        p_late = DEFAULT_P_LATE_SCAN
        p_enter = DEFAULT_P_ENTER_OUTAGE
        p_recover = DEFAULT_P_RECOVER_OUTAGE
        c_u = DEFAULT_OUTAGE_CONF_EPS
        q_u = 1.0 - c_u

        for team_id, by_day in team_day_deps.items():
            first_day = min(by_day)
            p_out = 0.015  # conservative healthy prior
            day_post: dict[int, float] = {}
            dep_pending_p_out: dict[str, float] = {}

            for d in range(first_day, day):
                entries = by_day.get(d)
                if entries is not None:
                    n_conf = 0
                    n_def_fail = 0
                    n_unconf = 0
                    for dep_id, bits in entries:
                        if bits & 1:
                            n_conf += 1
                            dep_pending_p_out.pop(dep_id, None)
                        elif bits & 2:
                            n_def_fail += 1
                            dep_pending_p_out.pop(dep_id, None)
                        else:
                            prev_po = dep_pending_p_out.get(dep_id)
                            # Count if first pending attempt OR prior attempt occurred while team
                            # was likely in outage (so prior attempt failed rather than late-scanned).
                            if prev_po is None or prev_po >= 0.45:
                                n_unconf += 1
                                dep_pending_p_out[dep_id] = -1.0  # mark to update after Bayes step
                    if n_conf or n_def_fail or n_unconf:
                        lag = day - d
                        still_del = max(0.0, (LATE_SCAN_WINDOW - lag) / float(LATE_SCAN_WINDOW))
                        q_h_unconf = p_fail + (1.0 - p_fail) * p_late * still_del
                        q_h_conf = max(1e-6, 1.0 - q_h_unconf)

                        log_lh = (
                            n_conf * math.log(q_h_conf)
                            + n_def_fail * math.log(p_fail)
                            + n_unconf * math.log(q_h_unconf)
                        )
                        log_lu = (
                            n_conf * math.log(c_u)
                            + (n_def_fail + n_unconf) * math.log(q_u)
                        )
                        max_l = log_lh if log_lh > log_lu else log_lu
                        lh = math.exp(log_lh - max_l)
                        lu = math.exp(log_lu - max_l)
                        num = p_out * lu
                        den = num + (1.0 - p_out) * lh
                        if den > 0.0:
                            p_out = num / den
                    for dep_id, prev_v in list(dep_pending_p_out.items()):
                        if prev_v < 0.0:
                            dep_pending_p_out[dep_id] = p_out
                day_post[d] = p_out
                # Markov transition to d + 1
                p_out = p_out * (1.0 - p_recover) + (1.0 - p_out) * p_enter

            team_outage_by_day[team_id] = day_post
            if p_out < DEFAULT_OUTAGE_DEADZONE:
                team_exec_prob[team_id] = 1.0
            else:
                team_exec_prob[team_id] = max(DEFAULT_MIN_TEAM_EXEC, min(1.0, 1.0 - p_out))

    unconfirmed_deps = {
        dep_id
        for (dep_id, pk) in unconfirmed_pkg_plans
        if (dep_id, pk) not in pkg_disproven_by_scan
    }

    return ExecutionPriors(
        day=day,
        team_exec_prob=team_exec_prob,
        team_outage_by_day=team_outage_by_day,
        unconfirmed_pkg_plans=unconfirmed_pkg_plans,
        pkg_disproven_by_scan=pkg_disproven_by_scan,
        unconfirmed_deps=unconfirmed_deps,
        use_team_hmm=use_team_hmm,
        use_late_scan_dedup=use_late_scan_dedup,
    )
