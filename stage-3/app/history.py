"""Temporal snapshot store and `as_of` query engine for Stage-3 historical reads."""

from __future__ import annotations

import bisect
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional

from app.models import (
    AdvisoryRecord,
    DeploymentRecord,
    ExposureRecord,
    PackageKey,
    RequirementSpec,
    VersionKey,
    compute_via_map,
    compute_weight,
)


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
    """Half-open temporal interval [opened_day, closed_day) for a (deployment, advisory) exposure."""

    opened_day: int
    fix_by: int
    closed_day: Optional[int]
    version_spans: list[tuple[int, str]]  # chronologically ordered (effective_day, version_str)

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


class TemporalHistory:
    """Monotonic-day historical index supporting O(log N) / O(K) `as_of` projections."""

    __slots__ = (
        "min_as_of_day",
        "settings_history",
        "scan_history",
        "exposure_intervals",
        "_sorted_adv_ids_cache",
        "summary_cache",
    )

    def __init__(
        self,
        *,
        min_as_of_day: int = 0,
        settings_history: Optional[
            dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]]
        ] = None,
        scan_history: Optional[
            dict[str, tuple[list[int], list[DeploymentScanSnapshot]]]
        ] = None,
        exposure_intervals: Optional[dict[str, dict[str, list[ExposureInterval]]]] = None,
    ) -> None:
        self.min_as_of_day: int = min_as_of_day
        self.settings_history: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = (
            settings_history if settings_history is not None else {}
        )
        self.scan_history: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = (
            scan_history if scan_history is not None else {}
        )
        self.exposure_intervals: dict[str, dict[str, list[ExposureInterval]]] = (
            exposure_intervals if exposure_intervals is not None else {}
        )
        self._sorted_adv_ids_cache: dict[str, Optional[list[str]]] = {}
        self.summary_cache: dict[int, dict[str, Any]] = {}

    @classmethod
    def empty(cls) -> TemporalHistory:
        return cls(min_as_of_day=0)

    @classmethod
    def for_reset(cls, deployments: Mapping[str, DeploymentRecord]) -> TemporalHistory:
        settings: dict[str, tuple[list[int], list[tuple[int, tuple[int, ...]]]]] = {}
        scans: dict[str, tuple[list[int], list[DeploymentScanSnapshot]]] = {}
        exp_ivs: dict[str, dict[str, list[ExposureInterval]]] = {}
        for dep_id, dep in deployments.items():
            settings[dep_id] = ([0], [(dep.criticality, dep.windows)])
            scans[dep_id] = ([], [])
            exp_ivs[dep_id] = {}
        return cls(
            min_as_of_day=0,
            settings_history=settings,
            scan_history=scans,
            exposure_intervals=exp_ivs,
        )

    @classmethod
    def for_legacy_import(
        cls,
        highest_accepted_day: int,
        deployments: Mapping[str, DeploymentRecord],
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
                    fix_by=exp.fix_by,
                    closed_day=None,
                    version_spans=[(exp.opened_day, exp.version)],
                )
            ]

        return cls(
            min_as_of_day=highest_accepted_day,
            settings_history=settings,
            scan_history=scans,
            exposure_intervals=exp_ivs,
        )

    # ------------------------------------------------------------------
    # Incremental mutation recorders (all monotonic in `day`)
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

    def record_scan(
        self,
        dep_id: str,
        day: int,
        packages: dict[PackageKey, str],
        via_map: Optional[dict[PackageKey, tuple[str, ...]]] = None,
    ) -> None:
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
        self.summary_cache.pop(day, None)

    def record_exposure_open(
        self,
        dep_id: str,
        adv_id: str,
        opened_day: int,
        fix_by: int,
        version: str,
    ) -> None:
        dep_map = self.exposure_intervals.setdefault(dep_id, {})
        ivs = dep_map.get(adv_id)
        interval = ExposureInterval(
            opened_day=opened_day,
            fix_by=fix_by,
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
            # Opened and closed on the same day -> never open at end of any day.
            ivs.pop()
            if not ivs:
                del dep_map[adv_id]
                self._sorted_adv_ids_cache[dep_id] = None
        else:
            iv.closed_day = day
        self.summary_cache.pop(day, None)

    def invalidate_summary_day(self, day: int) -> None:
        self.summary_cache.pop(day, None)

    # ------------------------------------------------------------------
    # Historical projections (`as_of = day`)
    # ------------------------------------------------------------------

    def settings_at(self, dep_id: str, day: int) -> tuple[int, tuple[int, ...]]:
        days, vals = self.settings_history[dep_id]
        idx = bisect.bisect_right(days, day) - 1
        return vals[idx]

    def scan_at(self, dep_id: str, day: int) -> Optional[DeploymentScanSnapshot]:
        eff_days, snaps = self.scan_history[dep_id]
        idx = bisect.bisect_right(eff_days, day) - 1
        if idx < 0:
            return None
        return snaps[idx]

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
        dep_ids: Sequence[str],
        start_idx: int,
        after: Optional[tuple[str, str]],
        eco_filter: Optional[str],
        limit: int,
        advisories: Mapping[str, AdvisoryRecord],
        release_requires: Mapping[tuple[str, str, VersionKey], tuple[RequirementSpec, ...]],
        version_keys: Mapping[tuple[str, str], VersionKey],
    ) -> dict[str, Any]:
        after_dep = after[0] if after is not None else None
        after_adv = after[1] if after is not None else None

        results: list[dict[str, Any]] = []
        has_more = False

        for dep_id in dep_ids[start_idx:]:
            dep_map = self.exposure_intervals.get(dep_id)
            if not dep_map:
                continue
            via_map: Optional[dict[PackageKey, tuple[str, ...]]] = None
            adv_ids = self._sorted_adv_ids(dep_id)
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
                    snap = self.scan_at(dep_id, day)
                    via_map = (
                        snap.get_via_map(release_requires, version_keys)
                        if snap is not None
                        else {}
                    )
                pkg_key = (adv.ecosystem, adv.package)
                results.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": iv.version_at(day),
                        "via": list(via_map.get(pkg_key, ())),
                        "opened_day": iv.opened_day,
                        "fix_by": iv.fix_by,
                        "exploited": adv.exploited_day is not None and adv.exploited_day <= day,
                        "overdue": day > iv.fix_by,
                    }
                )
            if has_more:
                break

        return {"exposures": results, "has_more": has_more}

    def summary_at(
        self,
        *,
        day: int,
        highest_accepted_day: int,
        advisories: Mapping[str, AdvisoryRecord],
    ) -> dict[str, Any]:
        if day < highest_accepted_day:
            cached = self.summary_cache.get(day)
            if cached is not None:
                return dict(cached)

        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0

        for dep_id, dep_map in self.exposure_intervals.items():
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
                open_exposures += 1
                if day > iv.fix_by:
                    overdue += 1
                if adv.exploited_day is not None and adv.exploited_day <= day:
                    exploited_open += 1
                risk += compute_weight(
                    criticality=crit,
                    severity=adv.severity,
                    exploited_day=adv.exploited_day,
                    fix_by=iv.fix_by,
                    day=day,
                )

        result = {
            "day": day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }
        if day < highest_accepted_day:
            self.summary_cache[day] = dict(result)
        return result

    # ------------------------------------------------------------------
    # Export serialization for Stage-3 snapshots
    # ------------------------------------------------------------------

    def to_export_dict(self) -> dict[str, Any]:
        settings_out: dict[str, list[list[Any]]] = {}
        for dep_id in sorted(self.settings_history):
            days, vals = self.settings_history[dep_id]
            settings_out[dep_id] = [
                [days[i], vals[i][0], list(vals[i][1])] for i in range(len(days))
            ]

        scans_out: dict[str, list[list[Any]]] = {}
        for dep_id in sorted(self.scan_history):
            eff_days, snaps = self.scan_history[dep_id]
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

        intervals_out: list[list[Any]] = []
        for dep_id in sorted(self.exposure_intervals):
            dep_map = self.exposure_intervals[dep_id]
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
                                iv.fix_by,
                                iv.closed_day,
                                [[d, v] for d, v in iv.version_spans],
                            ]
                            for iv in ivs
                        ],
                    ]
                )

        return {
            "settings": settings_out,
            "scans": scans_out,
            "exposure_intervals": intervals_out,
        }
