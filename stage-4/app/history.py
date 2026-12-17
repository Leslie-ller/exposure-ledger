"""Moment-ordered `(day, seq)` temporal timeline engine and `(as_of, known)` query engine for Stage 4."""

from __future__ import annotations

import bisect
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional

from app.models import (
    AcceptanceRecord,
    AdvisoryRecord,
    AdvisoryRevision,
    DeploymentRecord,
    ExposureRecord,
    PackageKey,
    RequirementSpec,
    ScanEvent,
    VersionKey,
    VersionRange,
    compute_fix_by,
    compute_via_map,
    compute_weight,
    parse_version,
    version_in_ranges,
)

_MAX_KNOWN_DEP_CACHE = 2048
_MAX_SUMMARY_KNOWN_CACHE = 4096


def accepted_until_at(
    acceptances_by_pair: Mapping[tuple[str, str], Sequence[AcceptanceRecord]],
    dep_id: str,
    adv_id: str,
    day: int,
    *,
    cutoff: Optional[int] = None,
) -> Optional[int]:
    """Return the highest `until` among acceptances of `(dep_id, adv_id)` covering `day` (and `seq <= cutoff`), or None."""
    accs = acceptances_by_pair.get((dep_id, adv_id))
    if not accs:
        return None
    best: Optional[int] = None
    for acc in accs:
        if cutoff is not None and acc.seq > cutoff:
            continue
        if acc.from_day <= day <= acc.until_day:
            if best is None or acc.until_day > best:
                best = acc.until_day
    return best


@dataclass(slots=True)
class DeploymentScanSnapshot:
    """End-of-day scan state for a deployment with lazily or eagerly cached `via_map`."""

    last_scan_day: int
    packages: dict[PackageKey, str]
    via_map: Optional[dict[PackageKey, tuple[str, ...]]] = None

    def get_via_map(
        self,
        release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> dict[PackageKey, tuple[str, ...]]:
        if self.via_map is None:
            self.via_map = compute_via_map(self.packages, release_requires, version_keys)
        return self.via_map


@dataclass(slots=True)
class ExposureInterval:
    """Half-open temporal interval [opened_day, closed_day) for a (deployment, advisory) exposure.

    Note: Stage-4 Rule 5 computes `fix_by` dynamically from `opened_day` and the advisory's
    severity on the day read, so `fix_by` is never statically frozen on an interval.
    """

    opened_day: int
    closed_day: Optional[int]
    version_spans: list[tuple[int, str]]  # chronologically ordered (effective_day, version_str)

    def clone(self) -> ExposureInterval:
        return ExposureInterval(
            opened_day=self.opened_day,
            closed_day=self.closed_day,
            version_spans=list(self.version_spans),
        )

    def is_open_at(self, day: int) -> bool:
        return self.opened_day <= day and (self.closed_day is None or day < self.closed_day)

    def version_at(self, day: int) -> str:
        spans = self.version_spans
        if len(spans) == 1:
            return spans[0][1]
        for i in range(len(spans) - 1, -1, -1):
            if spans[i][0] <= day:
                return spans[i][1]
        return spans[0][1]


def _clone_scan_history_for_dep(
    entry: tuple[list[int], list[DeploymentScanSnapshot]],
) -> tuple[list[int], list[DeploymentScanSnapshot]]:
    eff_days, snaps = entry
    return (
        list(eff_days),
        [
            DeploymentScanSnapshot(
                last_scan_day=s.last_scan_day,
                packages=s.packages,
                via_map=s.via_map,
            )
            for s in snaps
        ],
    )


def _clone_dep_intervals(
    dep_map: Mapping[str, list[ExposureInterval]],
) -> dict[str, list[ExposureInterval]]:
    return {
        adv_id: [iv.clone() for iv in ivs]
        for adv_id, ivs in dep_map.items()
        if ivs
    }


class TemporalHistory:
    """Moment-ordered `(day, seq)` timeline index supporting `as_of`, `known`, amendments, withdrawals, and late scans."""

    __slots__ = (
        "min_as_of_day",
        "min_scan_day",
        "min_known_day",
        "settings_history",
        "scan_history",
        "exposure_intervals",
        "scan_log",
        "late_scans",
        "ran_packages",
        "adv_revisions",
        "adv_rev_days",
        "adv_withdrawn",
        "advance_days",
        "advance_cutoffs",
        "base_scan_history",
        "base_exposure_intervals",
        "base_packages",
        "base_last_scan_day",
        "_sorted_adv_ids_cache",
        "summary_cache",
        "summary_known_cache",
        "_known_dep_cache",
    )

    def __init__(
        self,
        *,
        min_as_of_day: int = 0,
        min_scan_day: int = 0,
        min_known_day: int = 0,
        settings_history: Optional[
            dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]]
        ] = None,
        scan_history: Optional[
            dict[str, tuple[list[int], list[DeploymentScanSnapshot]]]
        ] = None,
        exposure_intervals: Optional[dict[str, dict[str, list[ExposureInterval]]]] = None,
        scan_log: Optional[dict[str, list[ScanEvent]]] = None,
        late_scans: Optional[dict[str, list[tuple[int, int]]]] = None,
        ran_packages: Optional[dict[str, set[PackageKey]]] = None,
        adv_revisions: Optional[dict[str, list[AdvisoryRevision]]] = None,
        adv_withdrawn: Optional[dict[str, tuple[int, int]]] = None,
        advance_days: Optional[list[int]] = None,
        advance_cutoffs: Optional[list[int]] = None,
        base_scan_history: Optional[
            dict[str, tuple[list[int], list[DeploymentScanSnapshot]]]
        ] = None,
        base_exposure_intervals: Optional[dict[str, dict[str, list[ExposureInterval]]]] = None,
        base_packages: Optional[dict[str, dict[PackageKey, str]]] = None,
        base_last_scan_day: Optional[dict[str, Optional[int]]] = None,
    ) -> None:
        self.min_as_of_day: int = min_as_of_day
        self.min_scan_day: int = min_scan_day
        self.min_known_day: int = min_known_day
        self.settings_history: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = (
            settings_history if settings_history is not None else {}
        )
        self.scan_history: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = (
            scan_history if scan_history is not None else {}
        )
        self.exposure_intervals: dict[str, dict[str, list[ExposureInterval]]] = (
            exposure_intervals if exposure_intervals is not None else {}
        )
        self.scan_log: dict[str, list[ScanEvent]] = scan_log if scan_log is not None else {}
        self.late_scans: dict[str, list[tuple[int, int]]] = (
            late_scans if late_scans is not None else {}
        )
        self.ran_packages: dict[str, set[PackageKey]] = (
            ran_packages if ran_packages is not None else {}
        )
        self.adv_revisions: dict[str, list[AdvisoryRevision]] = (
            adv_revisions if adv_revisions is not None else {}
        )
        self.adv_rev_days: dict[str, list[int]] = {
            adv_id: [rev.day for rev in revs]
            for adv_id, revs in self.adv_revisions.items()
        }
        self.adv_withdrawn: dict[str, tuple[int, int]] = (
            adv_withdrawn if adv_withdrawn is not None else {}
        )
        self.advance_days: list[int] = advance_days if advance_days is not None else []
        self.advance_cutoffs: list[int] = advance_cutoffs if advance_cutoffs is not None else []
        self.base_scan_history = base_scan_history
        self.base_exposure_intervals = base_exposure_intervals
        self.base_packages = base_packages
        self.base_last_scan_day = base_last_scan_day

        self._sorted_adv_ids_cache: dict[str, Optional[list[str]]] = {}
        self.summary_cache: dict[int, dict[str, Any]] = {}
        self.summary_known_cache: OrderedDict[tuple[int, int], dict[str, Any]] = OrderedDict()
        self._known_dep_cache: OrderedDict[
            tuple[str, int],
            tuple[tuple[list[int], list[DeploymentScanSnapshot]], dict[str, list[ExposureInterval]]],
        ] = OrderedDict()

    @classmethod
    def empty(cls) -> TemporalHistory:
        return cls(min_as_of_day=0, min_scan_day=0, min_known_day=0)

    @classmethod
    def for_reset(cls, deployments: Mapping[str, DeploymentRecord]) -> TemporalHistory:
        settings: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = {}
        scans: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = {}
        exp_ivs: dict[str, dict[str, list[ExposureInterval]]] = {}
        scan_log: dict[str, list[ScanEvent]] = {}
        late_scans: dict[str, list[tuple[int, int]]] = {}
        ran_pkgs: dict[str, set[PackageKey]] = {}
        for dep_id, dep in deployments.items():
            settings[dep_id] = ([0], [(dep.criticality, dep.windows)])
            scans[dep_id] = ([], [])
            exp_ivs[dep_id] = {}
            scan_log[dep_id] = []
            late_scans[dep_id] = []
            ran_pkgs[dep_id] = set()
        return cls(
            min_as_of_day=0,
            min_scan_day=0,
            min_known_day=0,
            settings_history=settings,
            scan_history=scans,
            exposure_intervals=exp_ivs,
            scan_log=scan_log,
            late_scans=late_scans,
            ran_packages=ran_pkgs,
        )

    @classmethod
    def for_stage3_import(
        cls,
        *,
        highest_accepted_day: int,
        min_as_of_day: int,
        deployments: Mapping[str, DeploymentRecord],
        advisories: Mapping[str, AdvisoryRecord],
        settings_history: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]],
        scan_history: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]],
        exposure_intervals: dict[str, dict[str, list[ExposureInterval]]],
    ) -> TemporalHistory:
        """Initialize Stage-4 history from a Stage-3 export with scan/known floor at highest_accepted_day."""
        adv_revs: dict[str, list[AdvisoryRevision]] = {
            adv_id: [
                AdvisoryRevision(
                    day=adv.published_day,
                    seq=0,
                    ranges=adv.ranges,
                    severity=adv.severity,
                )
            ]
            for adv_id, adv in advisories.items()
        }
        base_scans = {
            dep_id: _clone_scan_history_for_dep(scan_history[dep_id])
            for dep_id in deployments
        }
        base_ivs = {
            dep_id: _clone_dep_intervals(exposure_intervals.get(dep_id, {}))
            for dep_id in deployments
        }
        base_pkgs = {dep_id: dict(dep.packages) for dep_id, dep in deployments.items()}
        base_last = {dep_id: dep.last_scan_day for dep_id, dep in deployments.items()}
        ran_pkgs = {dep_id: set(dep.packages.keys()) for dep_id, dep in deployments.items()}
        return cls(
            min_as_of_day=min_as_of_day,
            min_scan_day=highest_accepted_day,
            min_known_day=highest_accepted_day,
            settings_history=settings_history,
            scan_history=scan_history,
            exposure_intervals=exposure_intervals,
            scan_log={dep_id: [] for dep_id in deployments},
            late_scans={dep_id: [] for dep_id in deployments},
            ran_packages=ran_pkgs,
            adv_revisions=adv_revs,
            adv_withdrawn={},
            advance_days=[],
            advance_cutoffs=[],
            base_scan_history=base_scans,
            base_exposure_intervals=base_ivs,
            base_packages=base_pkgs,
            base_last_scan_day=base_last,
        )

    @classmethod
    def for_legacy_import(
        cls,
        highest_accepted_day: int,
        deployments: Mapping[str, DeploymentRecord],
        advisories: Mapping[str, AdvisoryRecord],
        exposures: Mapping[tuple[str, str], ExposureRecord],
    ) -> TemporalHistory:
        """Initialize history from a Stage-1 or Stage-2 snapshot with floor at highest_accepted_day."""
        settings: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = {}
        scans: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = {}
        exp_ivs: dict[str, dict[str, list[ExposureInterval]]] = {}
        for dep_id, dep in deployments.items():
            settings[dep_id] = ([highest_accepted_day], [(dep.criticality, dep.windows)])
            if dep.last_scan_day is not None:
                scans[dep_id] = (
                    [highest_accepted_day],
                    [
                        DeploymentScanSnapshot(
                            last_scan_day=dep.last_scan_day,
                            packages=dict(dep.packages),
                            via_map=dict(dep.via_map) if dep.via_map else None,
                        )
                    ],
                )
            else:
                scans[dep_id] = ([], [])
            exp_ivs[dep_id] = {}

        for exp in exposures.values():
            exp_ivs.setdefault(exp.deployment_id, {})[exp.advisory_id] = [
                ExposureInterval(
                    opened_day=exp.opened_day,
                    closed_day=None,
                    version_spans=[(exp.opened_day, exp.version)],
                )
            ]

        return cls.for_stage3_import(
            highest_accepted_day=highest_accepted_day,
            min_as_of_day=highest_accepted_day,
            deployments=deployments,
            advisories=advisories,
            settings_history=settings,
            scan_history=scans,
            exposure_intervals=exp_ivs,
        )

    # ------------------------------------------------------------------
    # Day advance (`known` sequence cutoffs) & Advisory revisions
    # ------------------------------------------------------------------

    def record_day_advance(self, new_highest_day: int, cutoff_seq: int) -> None:
        """Record that `highest_accepted_day` advanced to `new_highest_day` at `seq = cutoff_seq + 1`."""
        self.advance_days.append(new_highest_day)
        self.advance_cutoffs.append(cutoff_seq)

    def cutoff_for_known(self, known: int, highest_accepted_day: int) -> Optional[int]:
        """Return cutoff seq for end of day `known`, or None when `known >= highest_accepted_day`."""
        if known >= highest_accepted_day:
            return None
        idx = bisect.bisect_right(self.advance_days, known)
        if idx >= len(self.advance_cutoffs):
            return None
        return self.advance_cutoffs[idx]

    def record_advisory_revision(
        self,
        adv_id: str,
        day: int,
        seq: int,
        ranges: tuple[VersionRange, ...],
        severity: int,
    ) -> None:
        rev = AdvisoryRevision(day=day, seq=seq, ranges=ranges, severity=severity)
        self.adv_revisions.setdefault(adv_id, []).append(rev)
        self.adv_rev_days.setdefault(adv_id, []).append(day)
        self.summary_cache.pop(day, None)

    def record_advisory_withdrawal(self, adv_id: str, day: int, seq: int) -> None:
        self.adv_withdrawn[adv_id] = (day, seq)
        self.summary_cache.pop(day, None)

    def severity_on(self, adv_id: str, day: int) -> int:
        """Return advisory's severity at the end of `day` (Stage-4 Rule 5)."""
        revs = self.adv_revisions[adv_id]
        if len(revs) == 1:
            return revs[0].severity
        days = self.adv_rev_days[adv_id]
        idx = bisect.bisect_right(days, day) - 1
        if idx < 0:
            return revs[0].severity
        return revs[idx].severity

    # ------------------------------------------------------------------
    # Incremental mutation recorders (fast path for monotonic requests)
    # ------------------------------------------------------------------

    def record_settings_change(
        self,
        dep_id: str,
        day: int,
        criticality: int,
        windows: tuple[int, ...],
    ) -> None:
        days, vals = self.settings_history[dep_id]
        if days and days[-1] == day:
            vals[-1] = (criticality, windows)
        else:
            days.append(day)
            vals.append((criticality, windows))
        self.summary_cache.pop(day, None)

    def append_monotonic_scan(
        self,
        dep_id: str,
        day: int,
        seq: int,
        packages: dict[PackageKey, str],
        via_map: Optional[dict[PackageKey, tuple[str, ...]]] = None,
    ) -> None:
        """Record a non-late scan (`day >= highest_accepted_day`) in O(1)."""
        eff_days, snaps = self.scan_history[dep_id]
        same_day = bool(eff_days) and eff_days[-1] == day
        prev_snap: Optional[DeploymentScanSnapshot] = None
        if same_day:
            if len(snaps) >= 2:
                prev_snap = snaps[-2]
        elif snaps:
            prev_snap = snaps[-1]

        if prev_snap is not None and prev_snap.packages == packages:
            pkgs_ref = prev_snap.packages
            via_ref = via_map if via_map is not None else prev_snap.via_map
        else:
            pkgs_ref = dict(packages)
            via_ref = via_map

        snap = DeploymentScanSnapshot(
            last_scan_day=day,
            packages=pkgs_ref,
            via_map=via_ref,
        )
        if same_day:
            snaps[-1] = snap
        else:
            eff_days.append(day)
            snaps.append(snap)

        self.scan_log.setdefault(dep_id, []).append(
            ScanEvent(day=day, seq=seq, packages=pkgs_ref)
        )
        if pkgs_ref:
            self.ran_packages.setdefault(dep_id, set()).update(pkgs_ref.keys())
        self.summary_cache.pop(day, None)

    def insert_late_scan(
        self,
        dep_id: str,
        day: int,
        seq: int,
        packages: dict[PackageKey, str],
    ) -> None:
        """Insert a late scan into `scan_log[dep_id]` in `(day, seq)` order and mark `late_scans`."""
        log = self.scan_log.setdefault(dep_id, [])
        pkgs_ref = dict(packages)
        ev = ScanEvent(day=day, seq=seq, packages=pkgs_ref)
        # Insert in sorted (day, seq) order (usually near the tail)
        pos = len(log)
        while pos > 0 and (log[pos - 1].day, log[pos - 1].seq) > (day, seq):
            pos -= 1
        log.insert(pos, ev)
        self.late_scans.setdefault(dep_id, []).append((day, seq))
        if pkgs_ref:
            self.ran_packages.setdefault(dep_id, set()).update(pkgs_ref.keys())
        self.invalidate_summary_from(day)

    def record_exposure_open(
        self,
        dep_id: str,
        adv_id: str,
        opened_day: int,
        version: str,
    ) -> None:
        dep_map = self.exposure_intervals.setdefault(dep_id, {})
        ivs = dep_map.get(adv_id)
        interval = ExposureInterval(
            opened_day=opened_day,
            closed_day=None,
            version_spans=[(opened_day, version)],
        )
        if ivs is None:
            dep_map[adv_id] = [interval]
            self._sorted_adv_ids_cache[dep_id] = None
        else:
            ivs.append(interval)
        self.summary_cache.pop(opened_day, None)

    def record_exposure_version_update(
        self,
        dep_id: str,
        adv_id: str,
        day: int,
        new_version: str,
    ) -> None:
        iv = self.exposure_intervals[dep_id][adv_id][-1]
        if iv.version_spans[-1][0] == day:
            iv.version_spans[-1] = (day, new_version)
        else:
            iv.version_spans.append((day, new_version))
        self.summary_cache.pop(day, None)

    def record_exposure_close(
        self,
        dep_id: str,
        adv_id: str,
        day: int,
    ) -> None:
        dep_map = self.exposure_intervals[dep_id]
        ivs = dep_map[adv_id]
        iv = ivs[-1]
        if iv.opened_day == day:
            ivs.pop()
            if not ivs:
                del dep_map[adv_id]
                self._sorted_adv_ids_cache[dep_id] = None
        else:
            iv.closed_day = day
        self.summary_cache.pop(day, None)

    def invalidate_summary_day(self, day: int) -> None:
        self.summary_cache.pop(day, None)

    def invalidate_summary_from(self, min_day: int) -> None:
        if not self.summary_cache:
            return
        to_del = [d for d in self.summary_cache if d >= min_day]
        for d in to_del:
            del self.summary_cache[d]

    # ------------------------------------------------------------------
    # Moment-by-moment deployment replay (for late scans & `known` slices)
    # ------------------------------------------------------------------

    def _replay_deployment(
        self,
        dep_id: str,
        *,
        pkg_to_advisories: Mapping[PackageKey, Sequence[AdvisoryRecord]],
        version_keys: Mapping[tuple[str, str], VersionKey],
        max_seq: Optional[int] = None,
    ) -> tuple[
        dict[PackageKey, str],
        Optional[int],
        tuple[list[int], list[DeploymentScanSnapshot]],
        dict[str, list[ExposureInterval]],
        dict[str, tuple[int, str]],
    ]:
        """Replay all `(day, seq)` moments for `dep_id` (optionally filtered to `seq <= max_seq`).

        Returns:
            (cur_pkgs, last_scan_day, (eff_days, snaps), dep_intervals, active_open)
            where `active_open` maps `adv_id -> (opened_day, running_version)`.
        """
        if self.base_scan_history is not None:
            eff_days, snaps = _clone_scan_history_for_dep(self.base_scan_history[dep_id])
            dep_intervals = _clone_dep_intervals(
                self.base_exposure_intervals[dep_id]
                if self.base_exposure_intervals is not None
                else {}
            )
            cur_pkgs: dict[PackageKey, str] = (
                dict(self.base_packages[dep_id]) if self.base_packages is not None else {}
            )
            last_scan_day: Optional[int] = (
                self.base_last_scan_day[dep_id] if self.base_last_scan_day is not None else None
            )
        else:
            eff_days = []
            snaps = []
            dep_intervals = {}
            cur_pkgs = {}
            last_scan_day = None

        active: dict[str, ExposureInterval] = {}
        for adv_id, ivs in dep_intervals.items():
            if ivs and ivs[-1].closed_day is None:
                active[adv_id] = ivs[-1]

        all_scans = self.scan_log.get(dep_id, ())
        if max_seq is None:
            scans = all_scans
            ran_pkgs: set[PackageKey] = self.ran_packages.get(dep_id, set())
        else:
            scans = [s for s in all_scans if s.seq <= max_seq]
            ran_pkgs = set(cur_pkgs.keys())
            for s in scans:
                ran_pkgs.update(s.packages.keys())

        # Gather relevant advisories touching any package ever scanned on dep_id
        relevant_advs: dict[str, AdvisoryRecord] = {}
        for pk in ran_pkgs:
            advs = pkg_to_advisories.get(pk)
            if not advs:
                continue
            for adv in advs:
                relevant_advs[adv.advisory_id] = adv

        # Active advisory ranges at the start of replay (pre-import seq == 0 advisories)
        adv_state: dict[str, Optional[tuple[VersionRange, ...]]] = {}
        events: list[tuple[int, int, int, Any]] = []
        # Event kinds: 0 = scan, 1 = adv_rev, 2 = adv_withdraw (seq is unique for seq >= 1)

        for scan in scans:
            events.append((scan.day, scan.seq, 0, scan))

        for adv_id, adv in relevant_advs.items():
            revs = self.adv_revisions.get(adv_id, ())
            for rev in revs:
                if rev.seq == 0:
                    adv_state[adv_id] = rev.ranges
                elif max_seq is None or rev.seq <= max_seq:
                    events.append((rev.day, rev.seq, 1, (adv, rev.ranges)))
            w = self.adv_withdrawn.get(adv_id)
            if w is not None and (max_seq is None or w[1] <= max_seq):
                events.append((w[0], w[1], 2, adv_id))

        events.sort(key=lambda item: (item[0], item[1]))

        def _resolve_vk_local(eco: str, ver: str) -> VersionKey:
            vk = version_keys.get((eco, ver))
            if vk is None:
                return parse_version(eco, ver)
            return vk

        def _close_active(adv_id: str, day: int) -> None:
            iv = active.pop(adv_id, None)
            if iv is None:
                return
            if iv.opened_day == day:
                ivs = dep_intervals[adv_id]
                ivs.pop()
                if not ivs:
                    del dep_intervals[adv_id]
            else:
                iv.closed_day = day

        for day, _seq, kind, payload in events:
            if kind == 0:
                scan_ev: ScanEvent = payload
                new_pkgs = scan_ev.packages
                cur_pkgs = new_pkgs
                last_scan_day = day if last_scan_day is None or day > last_scan_day else last_scan_day

                same_day = bool(eff_days) and eff_days[-1] == day
                prev_snap: Optional[DeploymentScanSnapshot] = None
                if same_day:
                    if len(snaps) >= 2:
                        prev_snap = snaps[-2]
                elif snaps:
                    prev_snap = snaps[-1]

                if prev_snap is not None and (
                    prev_snap.packages is new_pkgs or prev_snap.packages == new_pkgs
                ):
                    pkgs_ref = prev_snap.packages
                    via_ref = prev_snap.via_map
                else:
                    pkgs_ref = new_pkgs
                    via_ref = None

                snap = DeploymentScanSnapshot(
                    last_scan_day=day,
                    packages=pkgs_ref,
                    via_map=via_ref,
                )
                if same_day:
                    snaps[-1] = snap
                else:
                    eff_days.append(day)
                    snaps.append(snap)

                matched: set[str] = set()
                for pk, ver_str in new_pkgs.items():
                    advs = pkg_to_advisories.get(pk)
                    if not advs:
                        continue
                    vk = _resolve_vk_local(pk[0], ver_str)
                    for adv in advs:
                        ranges = adv_state.get(adv.advisory_id)
                        if ranges is None:
                            continue
                        if version_in_ranges(vk, ranges):
                            matched.add(adv.advisory_id)
                            iv = active.get(adv.advisory_id)
                            if iv is None:
                                new_iv = ExposureInterval(
                                    opened_day=day,
                                    closed_day=None,
                                    version_spans=[(day, ver_str)],
                                )
                                dep_intervals.setdefault(adv.advisory_id, []).append(new_iv)
                                active[adv.advisory_id] = new_iv
                            else:
                                if iv.version_spans[-1][1] != ver_str:
                                    if iv.version_spans[-1][0] == day:
                                        iv.version_spans[-1] = (day, ver_str)
                                    else:
                                        iv.version_spans.append((day, ver_str))

                if active:
                    for adv_id in list(active):
                        if adv_id not in matched:
                            _close_active(adv_id, day)

            elif kind == 1:
                adv_rec, ranges = payload
                adv_id = adv_rec.advisory_id
                adv_state[adv_id] = ranges
                pk = (adv_rec.ecosystem, adv_rec.package)
                ver_str = cur_pkgs.get(pk)
                is_matched = False
                if ver_str is not None:
                    vk = _resolve_vk_local(adv_rec.ecosystem, ver_str)
                    is_matched = version_in_ranges(vk, ranges)
                iv = active.get(adv_id)
                if is_matched and iv is None:
                    assert ver_str is not None
                    new_iv = ExposureInterval(
                        opened_day=day,
                        closed_day=None,
                        version_spans=[(day, ver_str)],
                    )
                    dep_intervals.setdefault(adv_id, []).append(new_iv)
                    active[adv_id] = new_iv
                elif not is_matched and iv is not None:
                    _close_active(adv_id, day)

            else:
                adv_id = payload
                adv_state[adv_id] = None
                if adv_id in active:
                    _close_active(adv_id, day)

        active_open: dict[str, tuple[int, str]] = {
            adv_id: (iv.opened_day, iv.version_spans[-1][1])
            for adv_id, iv in active.items()
        }
        return (dict(cur_pkgs), last_scan_day, (eff_days, snaps), dep_intervals, active_open)

    def rebuild_deployment(
        self,
        dep_id: str,
        *,
        pkg_to_advisories: Mapping[PackageKey, Sequence[AdvisoryRecord]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> tuple[dict[PackageKey, str], Optional[int], dict[str, tuple[int, str]]]:
        """Rebuild live `scan_history[dep_id]` and `exposure_intervals[dep_id]` after a late scan."""
        cur_pkgs, last_scan_day, scan_hist, dep_intervals, active_open = self._replay_deployment(
            dep_id,
            pkg_to_advisories=pkg_to_advisories,
            version_keys=version_keys,
            max_seq=None,
        )
        self.scan_history[dep_id] = scan_hist
        self.exposure_intervals[dep_id] = dep_intervals
        self._sorted_adv_ids_cache[dep_id] = None
        return (cur_pkgs, last_scan_day, active_open)

    def _has_late_scan_affecting(self, dep_id: str, as_of: int, cutoff: int) -> bool:
        ls = self.late_scans.get(dep_id)
        if not ls:
            return False
        for sd, ss in ls:
            if sd <= as_of and ss > cutoff:
                return True
        return False

    def _get_dep_slice_at_cutoff(
        self,
        dep_id: str,
        cutoff: int,
        *,
        pkg_to_advisories: Mapping[PackageKey, Sequence[AdvisoryRecord]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> tuple[tuple[list[int], list[DeploymentScanSnapshot]], dict[str, list[ExposureInterval]]]:
        cache_key = (dep_id, cutoff)
        cached = self._known_dep_cache.get(cache_key)
        if cached is not None:
            self._known_dep_cache.move_to_end(cache_key)
            return cached

        _, _, scan_hist, dep_intervals, _ = self._replay_deployment(
            dep_id,
            pkg_to_advisories=pkg_to_advisories,
            version_keys=version_keys,
            max_seq=cutoff,
        )
        result = (scan_hist, dep_intervals)
        self._known_dep_cache[cache_key] = result
        if len(self._known_dep_cache) > _MAX_KNOWN_DEP_CACHE:
            self._known_dep_cache.popitem(last=False)
        return result

    # ------------------------------------------------------------------
    # Historical projections (`as_of = day`, optional `known`)
    # ------------------------------------------------------------------

    def settings_at(self, dep_id: str, day: int) -> tuple[int, tuple[int, ...]]:
        days, vals = self.settings_history[dep_id]
        idx = bisect.bisect_right(days, day) - 1
        return vals[idx]

    @staticmethod
    def _scan_at_in(
        scan_hist: tuple[list[int], list[DeploymentScanSnapshot]],
        day: int,
    ) -> Optional[DeploymentScanSnapshot]:
        eff_days, snaps = scan_hist
        idx = bisect.bisect_right(eff_days, day) - 1
        if idx < 0:
            return None
        return snaps[idx]

    def scan_at(self, dep_id: str, day: int) -> Optional[DeploymentScanSnapshot]:
        return self._scan_at_in(self.scan_history[dep_id], day)

    def deployment_api_dict_at(self, dep: DeploymentRecord, day: int) -> dict[str, object]:
        crit, windows = self.settings_at(dep.deployment_id, day)
        snap = self.scan_at(dep.deployment_id, day)
        if snap is None:
            packages_out: list[dict[str, str]] = []
            last_scan_day: Optional[int] = None
        else:
            packages_out = [
                {"ecosystem": eco, "package": pkg, "version": snap.packages[(eco, pkg)]}
                for eco, pkg in sorted(snap.packages)
            ]
            last_scan_day = snap.last_scan_day
        return {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": crit,
            "windows": list(windows),
            "packages": packages_out,
            "last_scan_day": last_scan_day,
        }

    def _sorted_adv_ids(self, dep_id: str) -> list[str]:
        cached = self._sorted_adv_ids_cache.get(dep_id)
        if cached is None:
            dep_map = self.exposure_intervals.get(dep_id)
            cached = sorted(dep_map) if dep_map else []
            self._sorted_adv_ids_cache[dep_id] = cached
        return cached

    @staticmethod
    def _find_open_interval(ivs: list[ExposureInterval], day: int) -> Optional[ExposureInterval]:
        if len(ivs) == 1:
            iv = ivs[0]
            return iv if iv.is_open_at(day) else None
        for iv in ivs:
            if iv.opened_day > day:
                break
            if iv.closed_day is None or day < iv.closed_day:
                return iv
        return None

    def exposures_at(
        self,
        *,
        day: int,
        known: Optional[int],
        highest_accepted_day: int,
        dep_ids: Sequence[str],
        start_idx: int,
        after: Optional[tuple[str, str]],
        eco_filter: Optional[str],
        limit: int,
        advisories: Mapping[str, AdvisoryRecord],
        pkg_to_advisories: Mapping[PackageKey, Sequence[AdvisoryRecord]],
        acceptances_by_pair: Mapping[tuple[str, str], Sequence[AcceptanceRecord]],
        release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> dict[str, Any]:
        cutoff: Optional[int] = (
            self.cutoff_for_known(known, highest_accepted_day)
            if known is not None
            else None
        )
        after_dep = after[0] if after is not None else None
        after_adv = after[1] if after is not None else None

        results: list[dict[str, Any]] = []
        has_more = False

        for dep_id in dep_ids[start_idx:]:
            if cutoff is not None and self._has_late_scan_affecting(dep_id, day, cutoff):
                scan_hist, dep_map = self._get_dep_slice_at_cutoff(
                    dep_id,
                    cutoff,
                    pkg_to_advisories=pkg_to_advisories,
                    version_keys=version_keys,
                )
                if not dep_map:
                    continue
                adv_ids = sorted(dep_map)
            else:
                dep_map = self.exposure_intervals.get(dep_id, {})
                if not dep_map:
                    continue
                scan_hist = self.scan_history[dep_id]
                adv_ids = self._sorted_adv_ids(dep_id)

            via_map: Optional[dict[PackageKey, tuple[str, ...]]] = None
            adv_start = 0
            if after_dep is not None and dep_id == after_dep:
                assert after_adv is not None
                adv_start = bisect.bisect_right(adv_ids, after_adv)

            for adv_id in adv_ids[adv_start:]:
                adv = advisories[adv_id]
                if eco_filter is not None and adv.ecosystem != eco_filter:
                    continue
                iv = self._find_open_interval(dep_map[adv_id], day)
                if iv is None:
                    continue
                if len(results) == limit:
                    has_more = True
                    break
                if via_map is None:
                    snap = self._scan_at_in(scan_hist, day)
                    via_map = (
                        snap.get_via_map(release_requires, version_keys)
                        if snap is not None
                        else {}
                    )
                pkg_key = (adv.ecosystem, adv.package)
                sev = self.severity_on(adv_id, day)
                fix_by = compute_fix_by(iv.opened_day, sev)
                acc_until = accepted_until_at(
                    acceptances_by_pair, dep_id, adv_id, day, cutoff=cutoff
                )
                is_exploited = (
                    adv.exploited_day is not None
                    and adv.exploited_day <= day
                    and (cutoff is None or (adv.exploited_seq is not None and adv.exploited_seq <= cutoff))
                )
                results.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": iv.version_at(day),
                        "via": list(via_map.get(pkg_key, ())),
                        "opened_day": iv.opened_day,
                        "fix_by": fix_by,
                        "exploited": is_exploited,
                        "overdue": day > fix_by and acc_until is None,
                        "accepted_until": acc_until,
                    }
                )
            if has_more:
                break

        return {"exposures": results, "has_more": has_more}

    def summary_at(
        self,
        *,
        day: int,
        known: Optional[int],
        highest_accepted_day: int,
        advisories: Mapping[str, AdvisoryRecord],
        pkg_to_advisories: Mapping[PackageKey, Sequence[AdvisoryRecord]],
        acceptances_by_pair: Mapping[tuple[str, str], Sequence[AcceptanceRecord]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> dict[str, Any]:
        cutoff: Optional[int] = (
            self.cutoff_for_known(known, highest_accepted_day)
            if known is not None
            else None
        )
        if cutoff is not None:
            assert known is not None
            ck = (day, known)
            cached = self.summary_known_cache.get(ck)
            if cached is not None:
                self.summary_known_cache.move_to_end(ck)
                return dict(cached)
        elif day < highest_accepted_day:
            cached = self.summary_cache.get(day)
            if cached is not None:
                return dict(cached)

        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0

        for dep_id in self.settings_history:
            if cutoff is not None and self._has_late_scan_affecting(dep_id, day, cutoff):
                _, dep_map = self._get_dep_slice_at_cutoff(
                    dep_id,
                    cutoff,
                    pkg_to_advisories=pkg_to_advisories,
                    version_keys=version_keys,
                )
            else:
                dep_map = self.exposure_intervals.get(dep_id, {})

            if not dep_map:
                continue
            crit: Optional[int] = None
            for adv_id, ivs in dep_map.items():
                iv = self._find_open_interval(ivs, day)
                if iv is None:
                    continue
                if crit is None:
                    crit = self.settings_at(dep_id, day)[0]
                adv = advisories[adv_id]
                sev = self.severity_on(adv_id, day)
                fix_by = compute_fix_by(iv.opened_day, sev)
                acc_until = accepted_until_at(
                    acceptances_by_pair, dep_id, adv_id, day, cutoff=cutoff
                )
                is_exploited = (
                    adv.exploited_day is not None
                    and adv.exploited_day <= day
                    and (cutoff is None or (adv.exploited_seq is not None and adv.exploited_seq <= cutoff))
                )
                open_exposures += 1
                if is_exploited:
                    exploited_open += 1
                if acc_until is None:
                    if day > fix_by:
                        overdue += 1
                    risk += compute_weight(
                        criticality=crit,
                        severity=sev,
                        exploited_day=adv.exploited_day if is_exploited else None,
                        fix_by=fix_by,
                        day=day,
                    )

        result = {
            "day": day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }
        if cutoff is not None:
            assert known is not None
            ck = (day, known)
            self.summary_known_cache[ck] = dict(result)
            if len(self.summary_known_cache) > _MAX_SUMMARY_KNOWN_CACHE:
                self.summary_known_cache.popitem(last=False)
        elif day < highest_accepted_day:
            self.summary_cache[day] = dict(result)
        return result

    # ------------------------------------------------------------------
    # Export serialization for Stage-4 snapshots
    # ------------------------------------------------------------------

    @staticmethod
    def _serialize_scan_history(
        scan_hist: Mapping[str, tuple[list[int], list[DeploymentScanSnapshot]]],
    ) -> dict[str, list[list[Any]]]:
        scans_out: dict[str, list[list[Any]]] = {}
        for dep_id in sorted(scan_hist):
            eff_days, snaps = scan_hist[dep_id]
            entries: list[list[Any]] = []
            prev_pkgs: Optional[dict[PackageKey, str]] = None
            for i in range(len(eff_days)):
                snap = snaps[i]
                if prev_pkgs is not None and (
                    snap.packages is prev_pkgs or snap.packages == prev_pkgs
                ):
                    entries.append([eff_days[i], snap.last_scan_day, None])
                else:
                    pkgs_list = [
                        [eco, pkg, snap.packages[(eco, pkg)]]
                        for eco, pkg in sorted(snap.packages)
                    ]
                    entries.append([eff_days[i], snap.last_scan_day, pkgs_list])
                    prev_pkgs = snap.packages
            scans_out[dep_id] = entries
        return scans_out

    @staticmethod
    def _serialize_exposure_intervals(
        exp_ivs: Mapping[str, Mapping[str, list[ExposureInterval]]],
    ) -> list[list[Any]]:
        intervals_out: list[list[Any]] = []
        for dep_id in sorted(exp_ivs):
            dep_map = exp_ivs[dep_id]
            for adv_id in sorted(dep_map):
                ivs = dep_map[adv_id]
                if not ivs:
                    continue
                intervals_out.append(
                    [
                        dep_id,
                        adv_id,
                        [
                            [
                                iv.opened_day,
                                iv.closed_day,
                                [[d, v] for d, v in iv.version_spans],
                            ]
                            for iv in ivs
                        ],
                    ]
                )
        return intervals_out

    def to_export_dict(self) -> dict[str, Any]:
        settings_out: dict[str, list[list[Any]]] = {}
        for dep_id in sorted(self.settings_history):
            days, vals = self.settings_history[dep_id]
            settings_out[dep_id] = [
                [days[i], vals[i][0], list(vals[i][1])] for i in range(len(days))
            ]

        scan_log_out: dict[str, list[list[Any]]] = {}
        for dep_id in sorted(self.scan_log):
            entries: list[list[Any]] = []
            prev_pkgs: Optional[dict[PackageKey, str]] = None
            for ev in self.scan_log[dep_id]:
                if prev_pkgs is not None and (
                    ev.packages is prev_pkgs or ev.packages == prev_pkgs
                ):
                    entries.append([ev.day, ev.seq, None])
                else:
                    pkgs_list = [
                        [eco, pkg, ev.packages[(eco, pkg)]]
                        for eco, pkg in sorted(ev.packages)
                    ]
                    entries.append([ev.day, ev.seq, pkgs_list])
                    prev_pkgs = ev.packages
            scan_log_out[dep_id] = entries

        late_scans_out: dict[str, list[list[int]]] = {
            dep_id: [[d, s] for d, s in self.late_scans[dep_id]]
            for dep_id in sorted(self.late_scans)
            if self.late_scans[dep_id]
        }

        adv_revs_out: dict[str, list[list[Any]]] = {}
        for adv_id in sorted(self.adv_revisions):
            adv_revs_out[adv_id] = [
                [rev.day, rev.seq, [r.to_dict() for r in rev.ranges], rev.severity]
                for rev in self.adv_revisions[adv_id]
            ]

        adv_withdrawn_out: dict[str, list[int]] = {
            adv_id: [self.adv_withdrawn[adv_id][0], self.adv_withdrawn[adv_id][1]]
            for adv_id in sorted(self.adv_withdrawn)
        }

        known_advances_out: list[list[int]] = [
            [self.advance_days[i], self.advance_cutoffs[i]]
            for i in range(len(self.advance_days))
        ]

        base_out: Optional[dict[str, Any]] = None
        if self.base_scan_history is not None:
            assert self.base_exposure_intervals is not None
            assert self.base_packages is not None
            assert self.base_last_scan_day is not None
            base_out = {
                "scans": self._serialize_scan_history(self.base_scan_history),
                "exposure_intervals": self._serialize_exposure_intervals(
                    self.base_exposure_intervals
                ),
                "packages": {
                    dep_id: [
                        [eco, pkg, self.base_packages[dep_id][(eco, pkg)]]
                        for eco, pkg in sorted(self.base_packages[dep_id])
                    ]
                    for dep_id in sorted(self.base_packages)
                },
                "last_scan_day": {
                    dep_id: self.base_last_scan_day[dep_id]
                    for dep_id in sorted(self.base_last_scan_day)
                },
            }

        return {
            "settings": settings_out,
            "scans": self._serialize_scan_history(self.scan_history),
            "exposure_intervals": self._serialize_exposure_intervals(self.exposure_intervals),
            "scan_log": scan_log_out,
            "late_scans": late_scans_out,
            "adv_revisions": adv_revs_out,
            "adv_withdrawn": adv_withdrawn_out,
            "known_advances": known_advances_out,
            "base": base_out,
        }
