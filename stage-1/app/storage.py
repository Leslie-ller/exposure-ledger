"""SQLite WAL persistence, crash-safe atomic commits, and state export/import (§2, §13)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from app.models import (
    AdvisoryRecord,
    DeploymentRecord,
    ExposureRecord,
    IdempotencyRecord,
    PlanRecord,
    VersionRange,
    parse_version,
)
from app.validation import (
    canonical_json,
    require_exact_keys,
    require_non_empty_token,
    require_strict_int,
    require_valid_id,
    require_valid_package,
    require_valid_version,
    require_windows,
    validation_error,
)

EXPORT_FORMAT = "exposure-stage1-state-v1"
EXPORT_VERSION = 1
_DIGEST_PREFIX = "exposure-stage1-state-v1:"


@dataclass(slots=True)
class LoadedSnapshot:
    highest_accepted_day: int
    teams: set[str]
    active_tokens: dict[str, str]  # caller_id -> token
    used_tokens: set[str]
    deployments: dict[str, DeploymentRecord]
    releases: dict[tuple[str, str], int]  # (package, version) -> day
    advisories: dict[str, AdvisoryRecord]
    exposures: dict[tuple[str, str], ExposureRecord]  # (deployment_id, advisory_id) -> Exposure
    plans: dict[int, PlanRecord]
    idempotency: dict[tuple[str, str], IdempotencyRecord]  # (caller_id, key) -> record


def compute_export_checksum(state_payload: dict[str, Any]) -> str:
    raw = (_DIGEST_PREFIX + canonical_json(state_payload)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_export_state_payload(snapshot: LoadedSnapshot) -> dict[str, Any]:
    return {
        "highest_accepted_day": snapshot.highest_accepted_day,
        "teams": sorted(snapshot.teams),
        "active_tokens": {k: snapshot.active_tokens[k] for k in sorted(snapshot.active_tokens)},
        "used_tokens": sorted(snapshot.used_tokens),
        "deployments": [
            snapshot.deployments[dep_id].to_api_dict()
            for dep_id in sorted(snapshot.deployments)
        ],
        "releases": [
            {"package": pkg, "version": ver, "day": snapshot.releases[(pkg, ver)]}
            for pkg, ver in sorted(snapshot.releases)
        ],
        "advisories": [
            snapshot.advisories[adv_id].to_api_dict()
            for adv_id in sorted(snapshot.advisories)
        ],
        "exposures": [
            {
                "deployment_id": exp.deployment_id,
                "advisory_id": exp.advisory_id,
                "package": exp.package,
                "version": exp.version,
                "opened_day": exp.opened_day,
                "fix_by": exp.fix_by,
            }
            for key in sorted(snapshot.exposures)
            for exp in (snapshot.exposures[key],)
        ],
        "plans": [
            snapshot.plans[day].to_api_dict()
            for day in sorted(snapshot.plans)
        ],
        "idempotency": [
            {
                "caller_id": rec.caller_id,
                "key": rec.key,
                "method": rec.method,
                "path": rec.path,
                "body_canonical": rec.body_canonical,
                "status_code": rec.status_code,
                "response_json": rec.response_json,
            }
            for key in sorted(snapshot.idempotency)
            for rec in (snapshot.idempotency[key],)
        ],
    }


def build_export_document(snapshot: LoadedSnapshot) -> dict[str, Any]:
    """Serialize full service state into a deterministic, checksummed export document."""
    state_payload = _build_export_state_payload(snapshot)
    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "checksum": compute_export_checksum(state_payload),
        "state": state_payload,
    }


def build_export_json(snapshot: LoadedSnapshot) -> str:
    """Serialize full service state directly to JSON with a single encoding pass."""
    state_payload = _build_export_state_payload(snapshot)
    state_json = canonical_json(state_payload)
    checksum = hashlib.sha256((_DIGEST_PREFIX + state_json).encode("utf-8")).hexdigest()
    return (
        f'{{"format":{json.dumps(EXPORT_FORMAT)},'
        f'"version":{EXPORT_VERSION},'
        f'"checksum":{json.dumps(checksum)},'
        f'"state":{state_json}}}'
    )


def parse_and_validate_import(doc: dict[str, Any]) -> LoadedSnapshot:
    """Validate an import document and return a LoadedSnapshot, or raise 422."""
    require_exact_keys(doc, {"format", "version", "checksum", "state"}, context="import")
    if doc["format"] != EXPORT_FORMAT:
        raise validation_error("unrecognized export format")
    if not isinstance(doc["version"], int) or isinstance(doc["version"], bool) or doc["version"] != EXPORT_VERSION:
        raise validation_error("unsupported export version")
    checksum = doc["checksum"]
    state = doc["state"]
    if not isinstance(checksum, str) or not isinstance(state, dict):
        raise validation_error("invalid import envelope")

    expected = compute_export_checksum(state)
    if not hmac.compare_digest(checksum, expected):
        raise validation_error("import checksum mismatch")

    require_exact_keys(
        state,
        {
            "highest_accepted_day",
            "teams",
            "active_tokens",
            "used_tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        },
        context="import.state",
    )

    highest_day = require_strict_int(state["highest_accepted_day"], "highest_accepted_day", min_val=0)

    raw_teams = state["teams"]
    if not isinstance(raw_teams, list):
        raise validation_error("teams must be a list")
    teams: set[str] = set()
    for t in raw_teams:
        tid = require_valid_id(t, "team_id")
        if tid in teams:
            raise validation_error(f"duplicate team_id in import: {tid}")
        teams.add(tid)

    raw_used = state["used_tokens"]
    if not isinstance(raw_used, list):
        raise validation_error("used_tokens must be a list")
    used_tokens: set[str] = set()
    for tok in raw_used:
        valid_tok = require_non_empty_token(tok, "used_token")
        if valid_tok in used_tokens:
            raise validation_error("duplicate token in used_tokens")
        used_tokens.add(valid_tok)

    raw_active = state["active_tokens"]
    if not isinstance(raw_active, dict):
        raise validation_error("active_tokens must be an object")
    active_tokens: dict[str, str] = {}
    seen_active_toks: set[str] = set()
    allowed_callers = {"feed", "scanner", "ops"} | {f"team:{t}" for t in teams}
    for caller_id, tok in raw_active.items():
        if not isinstance(caller_id, str) or caller_id not in allowed_callers:
            raise validation_error(f"invalid caller_id in active_tokens: {caller_id!r}")
        valid_tok = require_non_empty_token(tok, f"active_tokens[{caller_id}]")
        if valid_tok in seen_active_toks:
            raise validation_error("duplicate active token in import")
        if valid_tok not in used_tokens:
            raise validation_error("active token missing from used_tokens")
        seen_active_toks.add(valid_tok)
        active_tokens[caller_id] = valid_tok
    if active_tokens and set(active_tokens.keys()) != allowed_callers:
        raise validation_error("active_tokens must cover all callers")

    # Releases
    raw_releases = state["releases"]
    if not isinstance(raw_releases, list):
        raise validation_error("releases must be a list")
    releases: dict[tuple[str, str], int] = {}
    for idx, item in enumerate(raw_releases):
        if not isinstance(item, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(item, {"package", "version", "day"}, context=f"releases[{idx}]")
        pkg = require_valid_package(item["package"], f"releases[{idx}].package")
        ver = require_valid_version(item["version"], f"releases[{idx}].version")
        day = require_strict_int(item["day"], f"releases[{idx}].day", min_val=0)
        if (pkg, ver) in releases:
            raise validation_error(f"duplicate release in import: {pkg}@{ver}")
        releases[(pkg, ver)] = day

    # Deployments
    raw_deps = state["deployments"]
    if not isinstance(raw_deps, list):
        raise validation_error("deployments must be a list")
    deployments: dict[str, DeploymentRecord] = {}
    for idx, item in enumerate(raw_deps):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            context=f"deployments[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        team_id = require_valid_id(item["team_id"], f"deployments[{idx}].team_id")
        if dep_id in deployments or team_id not in teams:
            raise validation_error(f"invalid deployment in import: {dep_id}")
        crit = require_strict_int(item["criticality"], f"deployments[{idx}].criticality", min_val=1, max_val=5)
        windows = require_windows(item["windows"], f"deployments[{idx}].windows")
        last_scan_day = item["last_scan_day"]
        if last_scan_day is not None:
            last_scan_day = require_strict_int(last_scan_day, f"deployments[{idx}].last_scan_day", min_val=0)
        raw_pkgs = item["packages"]
        if not isinstance(raw_pkgs, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        pkgs: dict[str, str] = {}
        for p_idx, p_item in enumerate(raw_pkgs):
            if not isinstance(p_item, dict):
                raise validation_error(f"deployments[{idx}].packages[{p_idx}] must be an object")
            require_exact_keys(p_item, {"package", "version"}, context=f"deployments[{idx}].packages[{p_idx}]")
            pkg = require_valid_package(p_item["package"], "package")
            ver = require_valid_version(p_item["version"], "version")
            if pkg in pkgs or (pkg, ver) not in releases:
                raise validation_error(f"invalid package in deployment {dep_id}: {pkg}@{ver}")
            pkgs[pkg] = ver
        deployments[dep_id] = DeploymentRecord(
            deployment_id=dep_id,
            team_id=team_id,
            criticality=crit,
            windows=windows,
            windows_set=frozenset(windows),
            packages=pkgs,
            last_scan_day=last_scan_day,
        )

    # Advisories
    raw_advs = state["advisories"]
    if not isinstance(raw_advs, list):
        raise validation_error("advisories must be a list")
    advisories: dict[str, AdvisoryRecord] = {}
    for idx, item in enumerate(raw_advs):
        if not isinstance(item, dict):
            raise validation_error(f"advisories[{idx}] must be an object")
        require_exact_keys(
            item,
            {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            context=f"advisories[{idx}]",
        )
        adv_id = require_valid_id(item["advisory_id"], f"advisories[{idx}].advisory_id")
        if adv_id in advisories:
            raise validation_error(f"duplicate advisory in import: {adv_id}")
        pkg = require_valid_package(item["package"], f"advisories[{idx}].package")
        sev = require_strict_int(item["severity"], f"advisories[{idx}].severity", min_val=0, max_val=100)
        lik = require_strict_int(item["likelihood"], f"advisories[{idx}].likelihood", min_val=0, max_val=1000)
        pub_day = require_strict_int(item["published_day"], f"advisories[{idx}].published_day", min_val=0)
        exp_day = item["exploited_day"]
        if exp_day is not None:
            exp_day = require_strict_int(exp_day, f"advisories[{idx}].exploited_day", min_val=0)
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise validation_error(f"invalid ranges in advisory {adv_id}")
        ranges: list[VersionRange] = []
        for r_idx, r_item in enumerate(raw_ranges):
            if not isinstance(r_item, dict):
                raise validation_error("range must be an object")
            require_exact_keys(r_item, {"introduced", "fixed"}, context=f"advisories[{idx}].ranges[{r_idx}]")
            intro_t = parse_version(require_valid_version(r_item["introduced"], "introduced")) if r_item["introduced"] is not None else None
            fixed_t = parse_version(require_valid_version(r_item["fixed"], "fixed")) if r_item["fixed"] is not None else None
            if intro_t is not None and fixed_t is not None and intro_t >= fixed_t:
                raise validation_error("invalid range bounds in import")
            ranges.append(VersionRange(introduced=intro_t, fixed=fixed_t))
        advisories[adv_id] = AdvisoryRecord(
            advisory_id=adv_id,
            package=pkg,
            ranges=tuple(ranges),
            severity=sev,
            likelihood=lik,
            published_day=pub_day,
            exploited_day=exp_day,
        )

    # Exposures
    raw_exps = state["exposures"]
    if not isinstance(raw_exps, list):
        raise validation_error("exposures must be a list")
    exposures: dict[tuple[str, str], ExposureRecord] = {}
    for idx, item in enumerate(raw_exps):
        if not isinstance(item, dict):
            raise validation_error(f"exposures[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
            context=f"exposures[{idx}]",
        )
        dep_id = require_valid_id(item["deployment_id"], "deployment_id")
        adv_id = require_valid_id(item["advisory_id"], "advisory_id")
        if dep_id not in deployments or adv_id not in advisories or (dep_id, adv_id) in exposures:
            raise validation_error("invalid exposure reference in import")
        pkg = require_valid_package(item["package"], "package")
        ver = require_valid_version(item["version"], "version")
        opened_day = require_strict_int(item["opened_day"], "opened_day", min_val=0)
        fix_by = require_strict_int(item["fix_by"], "fix_by", min_val=0)
        exposures[(dep_id, adv_id)] = ExposureRecord(
            deployment_id=dep_id,
            advisory_id=adv_id,
            package=pkg,
            version=ver,
            opened_day=opened_day,
            fix_by=fix_by,
        )

    # Plans
    raw_plans = state["plans"]
    if not isinstance(raw_plans, list):
        raise validation_error("plans must be a list")
    plans: dict[int, PlanRecord] = {}
    for idx, item in enumerate(raw_plans):
        if not isinstance(item, dict):
            raise validation_error(f"plans[{idx}] must be an object")
        require_exact_keys(item, {"day", "slots", "upgrades"}, context=f"plans[{idx}]")
        day = require_strict_int(item["day"], "day", min_val=0)
        slots = require_strict_int(item["slots"], "slots", min_val=0, max_val=1000)
        if day in plans:
            raise validation_error(f"duplicate plan day in import: {day}")
        raw_upgrades = item["upgrades"]
        if not isinstance(raw_upgrades, list):
            raise validation_error("upgrades must be a list")
        upgrades: list[dict[str, str]] = []
        for u_idx, u_item in enumerate(raw_upgrades):
            if not isinstance(u_item, dict):
                raise validation_error("upgrade must be an object")
            require_exact_keys(u_item, {"deployment_id", "package", "version"}, context=f"plans[{idx}].upgrades[{u_idx}]")
            u_dep = require_valid_id(u_item["deployment_id"], "deployment_id")
            u_pkg = require_valid_package(u_item["package"], "package")
            u_ver = require_valid_version(u_item["version"], "version")
            upgrades.append({"deployment_id": u_dep, "package": u_pkg, "version": u_ver})
        plans[day] = PlanRecord(day=day, slots=slots, upgrades=tuple(upgrades))

    # Idempotency
    raw_idem = state["idempotency"]
    if not isinstance(raw_idem, list):
        raise validation_error("idempotency must be a list")
    idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
    for idx, item in enumerate(raw_idem):
        if not isinstance(item, dict):
            raise validation_error(f"idempotency[{idx}] must be an object")
        require_exact_keys(
            item,
            {"caller_id", "key", "method", "path", "body_canonical", "status_code", "response_json"},
            context=f"idempotency[{idx}]",
        )
        caller_id = item["caller_id"]
        key = item["key"]
        method = item["method"]
        path = item["path"]
        body_canonical = item["body_canonical"]
        response_json = item["response_json"]
        if not all(isinstance(v, str) for v in (caller_id, key, method, path, body_canonical, response_json)):
            raise validation_error("invalid idempotency field types in import")
        status_code = require_strict_int(item["status_code"], "status_code", min_val=100, max_val=599)
        if not (1 <= len(key) <= 200) or (caller_id, key) in idempotency:
            raise validation_error("invalid or duplicate idempotency key in import")
        idempotency[(caller_id, key)] = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method=method,
            path=path,
            body_canonical=body_canonical,
            status_code=status_code,
            response_json=response_json,
        )

    return LoadedSnapshot(
        highest_accepted_day=highest_day,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        advisories=advisories,
        exposures=exposures,
        plans=plans,
        idempotency=idempotency,
    )


class Storage:
    """Authoritative SQLite WAL store for crash-safe atomic persistence."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path)) if db_path != ":memory:" else ""
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(
            db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._configure()
        self._init_schema()
        self.checkpoint_truncate()

    def _configure(self) -> None:
        sync_mode = os.environ.get("EXPOSURE_SQLITE_SYNC", "NORMAL").upper()
        if sync_mode not in ("OFF", "NORMAL", "FULL", "EXTRA"):
            sync_mode = "NORMAL"
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute(f"PRAGMA synchronous = {sync_mode};")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA cache_size = -32768;")
        self._conn.execute("PRAGMA wal_autocheckpoint = 1000;")
        self._conn.execute("PRAGMA journal_size_limit = 0;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")

    def checkpoint_truncate(self) -> tuple[int, int, int]:
        """Flush WAL frames into the main database and truncate the WAL file."""
        row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        if row is None:
            return (0, 0, 0)
        return (int(row[0]), int(row[1]), int(row[2]))

    def _init_schema(self) -> None:
        ddl_statements = (
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS active_tokens (
                caller_id TEXT PRIMARY KEY,
                token TEXT NOT NULL UNIQUE
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                last_scan_day INTEGER
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS deployment_packages (
                deployment_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                PRIMARY KEY (deployment_id, package)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL
            )
            """,
        )
        with self.transaction() as conn:
            for stmt in ddl_statements:
                conn.execute(stmt)
            conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('highest_accepted_day', '0')"
            )

    def close(self) -> None:
        try:
            self.checkpoint_truncate()
        except sqlite3.Error:
            pass
        self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def load_snapshot(self) -> LoadedSnapshot:
        """Load full persisted state into memory on startup."""
        cur = self._conn.cursor()

        row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_accepted_day'"
        ).fetchone()
        highest_day = int(row[0]) if row is not None else 0

        teams = {r[0] for r in cur.execute("SELECT team_id FROM teams").fetchall()}
        active_tokens = {
            r[0]: r[1]
            for r in cur.execute("SELECT caller_id, token FROM active_tokens").fetchall()
        }
        used_tokens = {r[0] for r in cur.execute("SELECT token FROM used_tokens").fetchall()}

        deployments: dict[str, DeploymentRecord] = {}
        for dep_id, team_id, crit, windows_json, last_scan_day in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day FROM deployments"
        ).fetchall():
            windows = tuple(sorted(json.loads(windows_json)))
            deployments[dep_id] = DeploymentRecord(
                deployment_id=dep_id,
                team_id=team_id,
                criticality=crit,
                windows=windows,
                windows_set=frozenset(windows),
                packages={},
                last_scan_day=last_scan_day,
            )

        for dep_id, pkg, ver in cur.execute(
            "SELECT deployment_id, package, version FROM deployment_packages"
        ).fetchall():
            if dep_id in deployments:
                deployments[dep_id].packages[pkg] = ver

        releases = {
            (pkg, ver): day
            for pkg, ver, day in cur.execute(
                "SELECT package, version, day FROM releases"
            ).fetchall()
        }

        advisories: dict[str, AdvisoryRecord] = {}
        for adv_id, pkg, ranges_json, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ).fetchall():
            raw_ranges = json.loads(ranges_json)
            ranges = tuple(
                VersionRange(
                    introduced=parse_version(r["introduced"]) if r["introduced"] is not None else None,
                    fixed=parse_version(r["fixed"]) if r["fixed"] is not None else None,
                )
                for r in raw_ranges
            )
            advisories[adv_id] = AdvisoryRecord(
                advisory_id=adv_id,
                package=pkg,
                ranges=ranges,
                severity=sev,
                likelihood=lik,
                published_day=pub_day,
                exploited_day=exp_day,
            )

        exposures: dict[tuple[str, str], ExposureRecord] = {}
        for dep_id, adv_id, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
        ).fetchall():
            exposures[(dep_id, adv_id)] = ExposureRecord(
                deployment_id=dep_id,
                advisory_id=adv_id,
                package=pkg,
                version=ver,
                opened_day=opened_day,
                fix_by=fix_by,
            )

        plans: dict[int, PlanRecord] = {}
        for day, slots, upgrades_json in cur.execute(
            "SELECT day, slots, upgrades_json FROM plans"
        ).fetchall():
            plans[day] = PlanRecord(
                day=day,
                slots=slots,
                upgrades=tuple(json.loads(upgrades_json)),
            )

        idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        for caller_id, key, method, path, body_canonical, status_code, response_json in cur.execute(
            "SELECT caller_id, key, method, path, body_canonical, status_code, response_json FROM idempotency"
        ).fetchall():
            idempotency[(caller_id, key)] = IdempotencyRecord(
                caller_id=caller_id,
                key=key,
                method=method,
                path=path,
                body_canonical=body_canonical,
                status_code=status_code,
                response_json=response_json,
            )

        return LoadedSnapshot(
            highest_accepted_day=highest_day,
            teams=teams,
            active_tokens=active_tokens,
            used_tokens=used_tokens,
            deployments=deployments,
            releases=releases,
            advisories=advisories,
            exposures=exposures,
            plans=plans,
            idempotency=idempotency,
        )

    def replace_all(self, snapshot: LoadedSnapshot) -> None:
        """Atomically wipe and replace all persisted tables from a LoadedSnapshot."""
        with self.transaction() as conn:
            for table in (
                "idempotency",
                "plans",
                "exposures",
                "advisories",
                "releases",
                "deployment_packages",
                "deployments",
                "used_tokens",
                "active_tokens",
                "teams",
            ):
                conn.execute(f"DELETE FROM {table}")

            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_accepted_day', ?)",
                (str(snapshot.highest_accepted_day),),
            )
            if snapshot.teams:
                conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(t,) for t in snapshot.teams],
                )
            if snapshot.active_tokens:
                conn.executemany(
                    "INSERT INTO active_tokens (caller_id, token) VALUES (?, ?)",
                    list(snapshot.active_tokens.items()),
                )
            if snapshot.used_tokens:
                conn.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(tok,) for tok in snapshot.used_tokens],
                )
            if snapshot.deployments:
                conn.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            d.deployment_id,
                            d.team_id,
                            d.criticality,
                            json.dumps(list(d.windows)),
                            d.last_scan_day,
                        )
                        for d in snapshot.deployments.values()
                    ],
                )
                pkg_rows = [
                    (d.deployment_id, pkg, ver)
                    for d in snapshot.deployments.values()
                    for pkg, ver in d.packages.items()
                ]
                if pkg_rows:
                    conn.executemany(
                        "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                        pkg_rows,
                    )
            if snapshot.releases:
                conn.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    [(pkg, ver, day) for (pkg, ver), day in snapshot.releases.items()],
                )
            if snapshot.advisories:
                conn.executemany(
                    "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            a.advisory_id,
                            a.package,
                            json.dumps([r.to_dict() for r in a.ranges]),
                            a.severity,
                            a.likelihood,
                            a.published_day,
                            a.exploited_day,
                        )
                        for a in snapshot.advisories.values()
                    ],
                )
            if snapshot.exposures:
                conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            e.deployment_id,
                            e.advisory_id,
                            e.package,
                            e.version,
                            e.opened_day,
                            e.fix_by,
                        )
                        for e in snapshot.exposures.values()
                    ],
                )
            if snapshot.plans:
                conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [
                        (p.day, p.slots, json.dumps(list(p.upgrades)))
                        for p in snapshot.plans.values()
                    ],
                )
            if snapshot.idempotency:
                conn.executemany(
                    "INSERT INTO idempotency (caller_id, key, method, path, body_canonical, status_code, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            rec.caller_id,
                            rec.key,
                            rec.method,
                            rec.path,
                            rec.body_canonical,
                            rec.status_code,
                            rec.response_json,
                        )
                        for rec in snapshot.idempotency.values()
                    ],
                )

        # Checkpoint and truncate the WAL cleanly within the reset/import budget so
        # consecutive quarters never inherit uncheckpointed WAL growth or large freelists.
        self.checkpoint_truncate()
        page_count = int(self._conn.execute("PRAGMA page_count;").fetchone()[0])
        freelist_count = int(self._conn.execute("PRAGMA freelist_count;").fetchone()[0])
        live_pages = max(1, page_count - freelist_count)
        if freelist_count > 256 and freelist_count >= live_pages:
            self._conn.execute("VACUUM;")
            self.checkpoint_truncate()

    @staticmethod
    def write_highest_day(conn: sqlite3.Connection, day: int) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_accepted_day', ?)",
            (str(day),),
        )

    @staticmethod
    def write_idempotency(conn: sqlite3.Connection, rec: IdempotencyRecord) -> None:
        conn.execute(
            "INSERT INTO idempotency (caller_id, key, method, path, body_canonical, status_code, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                rec.caller_id,
                rec.key,
                rec.method,
                rec.path,
                rec.body_canonical,
                rec.status_code,
                rec.response_json,
            ),
        )
