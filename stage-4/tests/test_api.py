"""Stage-4 API, amendments, withdrawals, late exploits, late scans, known reads, acceptances, Stage-3 upgrade, and persistence tests."""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.models import (
    VersionRange,
    compute_slot_cost,
    parse_version,
    same_version,
    version_in_ranges,
)
from app.server import create_app
from app.validation import canonical_json

DEFAULT_RESET = {
    "teams": [
        {"team_id": "t1", "token": "tok-t1"},
        {"team_id": "t2", "token": "tok-t2"},
    ],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
    ],
    "feed_token": "tok-feed",
    "scanner_token": "tok-scanner",
    "ops_token": "tok-ops",
}


def auth(token: str, key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    return headers


@pytest.fixture()
def db_path(tmp_path: Path) -> str:
    return str(tmp_path / "exposure.db")


@pytest.fixture()
def client(db_path: str) -> TestClient:
    app = create_app(db_path=db_path)
    with TestClient(app) as c:
        r = c.post("/_test/reset", json=DEFAULT_RESET)
        assert r.status_code == 204
        yield c


def test_health_and_uninitialized_auth(tmp_path: Path) -> None:
    app = create_app(db_path=str(tmp_path / "fresh.db"))
    with TestClient(app) as c:
        assert c.get("/health").status_code == 200
        r = c.get("/summary", headers=auth("tok-ops"))
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "unauthenticated"
        r404 = c.get("/no-such-route")
        assert r404.status_code == 404
        assert r404.json()["error"]["code"] == "not_found"


# ---------------------------------------------------------------------------
# Ecosystem version parsing, ordering, equivalence, and validation tests
# ---------------------------------------------------------------------------


def test_plain_versions() -> None:
    assert parse_version("plain", "0.0.0") == (0, 0, 0)
    assert parse_version("plain", "1.10.0") > parse_version("plain", "1.9.0")
    assert parse_version("plain", "999999999.0.1") == (999999999, 0, 1)

    for bad in [
        "",
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "1.0",
        "1.0.0.0",
        "1000000000.0.0",
        "1.0.0-rc1",
        "1.0.0+exp",
        "1.0.0\n",
        "-1.0.0",
    ]:
        with pytest.raises(ValueError):
            parse_version("plain", bad)

    r1 = VersionRange(
        introduced=parse_version("plain", "1.0.0"),
        fixed=parse_version("plain", "1.2.0"),
        introduced_raw="1.0.0",
        fixed_raw="1.2.0",
    )
    assert not version_in_ranges(parse_version("plain", "0.9.9"), [r1])
    assert version_in_ranges(parse_version("plain", "1.0.0"), [r1])
    assert version_in_ranges(parse_version("plain", "1.1.9"), [r1])
    assert not version_in_ranges(parse_version("plain", "1.2.0"), [r1])


def test_wren_versions_ordering_and_equivalence() -> None:
    # Spec rule 3: numeric identifier is NEWER than alphanumeric identifier!
    ordered = [
        "0.9.0",
        "1.0.0--",
        "1.0.0-A",
        "1.0.0-Z",
        "1.0.0-a",
        "1.0.0-alpha",
        "1.0.0-alpha.beta",
        "1.0.0-alpha.0",
        "1.0.0-alpha.1",
        "1.0.0-alpha.2",
        "1.0.0-alpha.10",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0-0",
        "1.0.0-1",
        "1.0.0-2",
        "1.0.0-10",
        "1.0.0",
        "1.4.0-rc.2+exp.7",
        "1.4.0+exp.7",
    ]
    keys = [parse_version("wren", v) for v in ordered]
    for i in range(len(keys) - 1):
        assert keys[i] < keys[i + 1], f"expected {ordered[i]} < {ordered[i + 1]}"

    # Build metadata ignored -> same version
    assert same_version("wren", "1.4.0", "1.4.0+exp.7")
    assert same_version("wren", "1.4.0+001", "1.4.0+202612170001")
    assert same_version("wren", "1.4.0-rc.2+a", "1.4.0-rc.2+b-1")
    assert parse_version("wren", "1.0.0-01a") < parse_version("wren", "1.0.0-0")

    # Max 64 chars allowed, 65 rejected
    v64 = "1.0.0+" + ("a" * 58)
    assert len(v64) == 64
    assert same_version("wren", v64, "1.0.0")
    v65 = "1.0.0+" + ("a" * 59)
    assert len(v65) == 65
    with pytest.raises(ValueError):
        parse_version("wren", v65)

    for bad in [
        "1.0",
        "01.0.0",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-01",
        "1.0.0-a.01",
        "1.0.0-1000000000",
        "1.0.0-.a",
        "1.0.0-a.",
        "1.0.0-a..b",
        "1.0.0+a+b",
        "1.0.0-a+",
        "1.0.0-a_b",
        "1.0.0+a_b",
        "1.0.0\n",
    ]:
        with pytest.raises(ValueError):
            parse_version("wren", bad)


def test_heron_versions_ordering_and_equivalence() -> None:
    ordered = [
        "0.1",
        "1.0.dev0",
        "1.0.dev1",
        "1.0a0",
        "1.0a2",
        "1.0a10",
        "1.0b0",
        "1.0rc0",
        "1.0rc1",
        "1.0",
        "1.0.post0",
        "1.0.post3",
        "1.0.0.0.1",
        "1.4.2",
        "2.0",
        "1!0.1.dev0",
        "1!0.3",
        "2!0",
    ]
    keys = [parse_version("heron", v) for v in ordered]
    for i in range(len(keys) - 1):
        assert keys[i] < keys[i + 1], f"expected {ordered[i]} < {ordered[i + 1]}"

    # Trailing zeros and epoch 0 are equivalent
    assert same_version("heron", "2", "2.0")
    assert same_version("heron", "2.0", "2.0.0")
    assert same_version("heron", "2.0", "0!2.0.0.0.0")
    assert same_version("heron", "2.0rc1", "0!2.0.0rc1")
    assert same_version("heron", "2.0.post3", "2.0.0.post3")

    for bad in [
        "",
        "01!1.0",
        "1.01",
        "1.2.3.4.5.6",  # > 5 release components
        "2.0a",
        "2.0a01",
        "2.0.a1",
        "2.0.rc1",
        "2.0post1",
        "2.0dev0",
        "2.0rc1.post1",
        "2.0.post1.dev0",
        "2.0A1",
        "1000000000!1.0",
        "1.1000000000",
        "1.0.post1000000000",
        "1!2!3",
        "1.0\n",
        "999999999!999999999.999999999.999999999.999999999.999999999.post9",  # > 64 chars
    ]:
        with pytest.raises(ValueError):
            parse_version("heron", bad)


def test_crane_versions_ordering_and_equivalence() -> None:
    ordered = [
        "0.9~",
        "0.9~rc1",
        "0.9~rc2",
        "0.9",
        "1.0~~",
        "1.0~",
        "1.0~a",
        "1.0-~1",
        "1.0-0~1",
        "1.0",
        "1.0-0a",
        "1.0-1",
        "1.0-2",
        "1.0-10",
        "1.0-a",
        "1.0A",
        "1.0Z",
        "1.0a~",
        "1.0a0~",
        "1.0a",
        "1.0a1",
        "1.0z",
        "1.0.0",
        "1.0.1",
        "1.0+",
        "1.2",
        "1.2-3",
        "1.10+dfsg.1",
        "2:0.9~rc1-1",
    ]
    keys = [parse_version("crane", v) for v in ordered]
    for i in range(len(keys) - 1):
        assert keys[i] < keys[i + 1], f"expected {ordered[i]} < {ordered[i + 1]}"

    # Equivalence: leading zeros in digit runs, epoch 0, revision 0, empty digit run = 0
    assert same_version("crane", "1.0.", "1.0.0")
    assert same_version("crane", "1.2", "0:1.2")
    assert same_version("crane", "1.2", "1.2-0")
    assert same_version("crane", "1.2", "0:01.002-00")
    assert same_version("crane", "1.0a", "1.0a0")
    assert same_version("crane", "1.0a", "1.0a00")
    assert same_version("crane", "1.000000001", "1.1")

    for bad in [
        "",
        "a1",           # upstream must start with digit
        "~1",           # upstream must start with digit
        "01:1.0",       # epoch cannot have leading zero
        "1000000000:1", # epoch > 9 digits
        "1.0000000001", # 10-digit run in upstream
        "1.2-0000000000",  # 10-digit run in revision
        "1.2-",         # empty revision
        "1:2:3",        # ':' not allowed in upstream
        "1.2-3-4",      # '-' not allowed in revision
        "1.2_3",        # '_' not allowed
        "1." + ("a" * 63),  # length 65 > 64
        "1.0\n",
    ]:
        with pytest.raises(ValueError):
            parse_version("crane", bad)


# ---------------------------------------------------------------------------
# Strict Stage-1 + Stage-2 API contracts
# ---------------------------------------------------------------------------


def test_ecosystems_isolation_sorting_and_canonical_idempotency(client: TestClient) -> None:
    # Default ecosystem is 'plain', returned explicitly in response
    r_plain = client.post(
        "/releases",
        headers=auth("tok-feed", "rel-plain"),
        json={"package": "libz", "version": "1.0.0", "day": 0},
    )
    assert r_plain.status_code == 201
    assert r_plain.json() == {
        "release": {
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "day": 0,
            "requires": [],
        }
    }

    # Same Idempotency-Key with explicit "ecosystem": "plain" is a DIFFERENT raw JSON body -> 409!
    r_reuse = client.post(
        "/releases",
        headers=auth("tok-feed", "rel-plain"),
        json={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0},
    )
    assert r_reuse.status_code == 409
    assert r_reuse.json()["error"]["code"] == "idempotency_key_reuse"

    # Invalid ecosystem values -> 422
    for bad_eco in ["", "PLAIN", "npm", None, 123]:
        assert client.post(
            "/releases",
            headers=auth("tok-feed", f"bad-eco-{bad_eco}"),
            json={"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
        ).status_code == 422

    # Release same package name 'libz' across heron, crane, wren
    for eco, ver in [("heron", "2.0"), ("crane", "1.2-1"), ("wren", "1.0.0-rc.1+build.9")]:
        r = client.post(
            "/releases",
            headers=auth("tok-feed", f"rel-{eco}"),
            json={"ecosystem": eco, "package": "libz", "version": ver, "day": 1},
        )
        assert r.status_code == 201
        assert r.json()["release"] == {
            "ecosystem": eco,
            "package": "libz",
            "version": ver,
            "day": 1,
            "requires": [],
        }

    # Equivalent spelling duplicate release -> 409 already_released
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "rel-heron-dup"),
        json={"ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 1},
    ).json()["error"]["code"] == "already_released"
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "rel-wren-dup"),
        json={"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1+other", "day": 1},
    ).json()["error"]["code"] == "already_released"
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "rel-crane-dup"),
        json={"ecosystem": "crane", "package": "libz", "version": "0:01.02-01", "day": 1},
    ).json()["error"]["code"] == "already_released"

    # Scan with all 4 ecosystems for 'libz' using equivalent spellings!
    scan = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-multi"),
        json={
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1+scan.5"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "0:1.02-1"},
            ],
        },
    )
    assert scan.status_code == 200
    # Ordered by ecosystem name, then package name: crane < heron < plain < wren
    # Keeps exact scan spelling!
    assert scan.json()["deployment"]["packages"] == [
        {"ecosystem": "crane", "package": "libz", "version": "0:1.02-1"},
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1+scan.5"},
    ]

    # Duplicate (ecosystem, package) in scan (omitted plain + explicit plain) -> 422
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-dup-eco"),
        json={
            "day": 2,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
        },
    ).status_code == 422

    # Advisory in heron keeps raw range strings and ONLY opens exposure on heron libz!
    adv = client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-heron"),
        json={
            "advisory_id": "A-HERON",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "0!1.0", "fixed": "2.1.0"}],
            "severity": 80,
            "likelihood": 300,
            "day": 3,
        },
    )
    assert adv.status_code == 201
    assert adv.json()["advisory"]["ecosystem"] == "heron"
    assert adv.json()["advisory"]["ranges"] == [{"introduced": "0!1.0", "fixed": "2.1.0"}]

    # Advisory with equivalent introduced == fixed -> 422
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-eq-bounds"),
        json={
            "advisory_id": "A-EQ",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 3,
        },
    ).status_code == 422

    # Advisory in crane
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-crane"),
        json={
            "advisory_id": "A-CRANE",
            "ecosystem": "crane",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "1.3"}],
            "severity": 60,
            "likelihood": 200,
            "day": 3,
        },
    ).status_code == 201

    # GET /exposures with ?ecosystem= filter & pagination
    all_exps = client.get("/exposures", headers=auth("tok-ops")).json()
    assert [(e["advisory_id"], e["ecosystem"], e["version"]) for e in all_exps["exposures"]] == [
        ("A-CRANE", "crane", "0:1.02-1"),
        ("A-HERON", "heron", "2.0.0"),
    ]
    heron_exps = client.get("/exposures?ecosystem=heron&limit=1", headers=auth("tok-ops")).json()
    assert len(heron_exps["exposures"]) == 1
    assert heron_exps["exposures"][0]["advisory_id"] == "A-HERON"
    assert heron_exps["has_more"] is False  # A-CRANE must not falsely trigger has_more!

    crane_exps = client.get("/exposures?ecosystem=crane&limit=1", headers=auth("tok-ops")).json()
    assert len(crane_exps["exposures"]) == 1
    assert crane_exps["exposures"][0]["advisory_id"] == "A-CRANE"
    assert crane_exps["has_more"] is False  # A-HERON must not falsely trigger has_more!

    assert client.get("/exposures?ecosystem=wren", headers=auth("tok-ops")).json() == {
        "exposures": [],
        "has_more": False,
    }
    assert client.get("/exposures?ecosystem=bad", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?ecosystem=", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?ecosystem=heron&ecosystem=crane", headers=auth("tok-ops")).status_code == 422


def test_yanks_behavior_and_planning_exclusion(client: TestClient) -> None:
    # Release heron libz 1.0, 2.0, 2.1
    for ver in ("1.0", "2.0", "2.1"):
        assert client.post(
            "/releases",
            headers=auth("tok-feed", f"rel-{ver}"),
            json={"ecosystem": "heron", "package": "libz", "version": ver, "day": 0},
        ).status_code == 201

    # Auth/role checks
    assert client.post("/yanks", json={"package": "libz", "version": "1.0.0", "day": 1}).status_code == 401
    assert client.post(
        "/yanks",
        headers=auth("tok-ops", "y-ops"),
        json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
    ).status_code == 403

    # Unknown release -> 409 unknown_release
    r_unk = client.post(
        "/yanks",
        headers=auth("tok-feed", "y-unk"),
        json={"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 1},
    )
    assert r_unk.status_code == 409
    assert r_unk.json()["error"]["code"] == "unknown_release"

    # Yank 2.0 using equivalent spelling "2.0.0" -> 200 with released spelling "2.0"
    r_yank = client.post(
        "/yanks",
        headers=auth("tok-feed", "y-20"),
        json={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
    )
    assert r_yank.status_code == 200
    assert r_yank.json() == {
        "yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}
    }

    # Replay same key & body -> 200 identical
    assert client.post(
        "/yanks",
        headers=auth("tok-feed", "y-20"),
        json={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
    ).json() == r_yank.json()

    # Already yanked with different spelling -> 409 already_yanked
    r_dup = client.post(
        "/yanks",
        headers=auth("tok-feed", "y-20-dup"),
        json={"ecosystem": "heron", "package": "libz", "version": "0!2.0", "day": 2},
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["error"]["code"] == "already_yanked"

    # Re-releasing a yanked version is still 409 already_released
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "rel-20-again"),
        json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2},
    ).json()["error"]["code"] == "already_released"

    # Scan may still report the yanked release (and non-yanked 1.0)
    assert client.post(
        "/deployments/d2/scans",
        headers=auth("tok-scanner", "sc-yanked"),
        json={"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}]},
    ).status_code == 200
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-d1"),
        json={"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
    ).status_code == 200

    # Advisory closed by >= 2.0
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-1"),
        json={
            "advisory_id": "A1",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
            "severity": 90,
            "likelihood": 500,
            "day": 2,
        },
    ).status_code == 201

    # Day 3 (d1 in window [0,3]): plan MUST skip yanked 2.0 and upgrade to 2.1!
    p = client.post(
        "/plans",
        headers=auth("tok-ops", "p-d3"),
        json={"day": 3, "slots": 1},
    )
    assert p.status_code == 201
    assert p.json()["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}
    ]

    # Yank 2.1 as well -> day 7 (d1 in window) has no non-yanked closing release -> empty upgrades
    assert client.post(
        "/yanks",
        headers=auth("tok-feed", "y-21"),
        json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 4},
    ).status_code == 200
    p7 = client.post(
        "/plans",
        headers=auth("tok-ops", "p-d7"),
        json={"day": 7, "slots": 5},
    )
    assert p7.status_code == 201
    assert p7.json()["plan"]["upgrades"] == []


def test_freezes_validation_auth_and_planning(client: TestClient) -> None:
    # Seed release, advisory, and scan on d1 (windows [0, 3])
    for ver in ("1.0.0", "2.0.0"):
        assert client.post(
            "/releases",
            headers=auth("tok-feed", f"rel-{ver}"),
            json={"package": "libz", "version": ver, "day": 0},
        ).status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-1"),
        json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-1"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 95,
            "likelihood": 500,
            "day": 1,
        },
    ).status_code == 201

    # Auth & role checks
    assert client.post(
        "/freezes",
        json={"deployment_id": "d1", "from": 2, "until": 5, "day": 1},
    ).status_code == 401
    assert client.post(
        "/freezes",
        headers=auth("tok-feed", "fr-feed"),
        json={"deployment_id": "d1", "from": 2, "until": 5, "day": 1},
    ).status_code == 403
    assert client.post(
        "/freezes",
        headers=auth("tok-scanner", "fr-scan"),
        json={"deployment_id": "d1", "from": 2, "until": 5, "day": 1},
    ).status_code == 403

    # Validation checks: from < day, until < from, bools, unknown fields
    for idx, bad in enumerate([
        {"deployment_id": "d1", "from": 0, "until": 5, "day": 1},
        {"deployment_id": "d1", "from": 5, "until": 4, "day": 1},
        {"deployment_id": "d1", "from": True, "until": 5, "day": 1},
        {"deployment_id": "d1", "from": 2, "until": 5, "day": 1, "extra": 1},
    ]):
        assert client.post(
            "/freezes",
            headers=auth("tok-t1", f"fr-bad-{idx}"),
            json=bad,
        ).status_code == 422

    # Team t2 cannot freeze t1's deployment -> 404 not_found (and unknown deployment -> 404)
    r_other = client.post(
        "/freezes",
        headers=auth("tok-t2", "fr-other"),
        json={"deployment_id": "d1", "from": 3, "until": 7, "day": 2},
    )
    assert r_other.status_code == 404
    assert r_other.json()["error"]["code"] == "not_found"

    r_unk = client.post(
        "/freezes",
        headers=auth("tok-ops", "fr-unk"),
        json={"deployment_id": "no-such", "from": 3, "until": 7, "day": 2},
    )
    assert r_unk.status_code == 404

    # Team t1 freezes own deployment d1 for [3, 7] on day 2
    r_fr = client.post(
        "/freezes",
        headers=auth("tok-t1", "fr-d1"),
        json={"deployment_id": "d1", "from": 3, "until": 7, "day": 2},
    )
    assert r_fr.status_code == 201
    assert r_fr.json() == {
        "freeze": {"deployment_id": "d1", "from": 3, "until": 7, "day": 2}
    }

    # Stale time beats 404 on body deployment_id
    r_stale = client.post(
        "/freezes",
        headers=auth("tok-ops", "fr-stale"),
        json={"deployment_id": "no-such", "from": 3, "until": 7, "day": 1},
    )
    assert r_stale.status_code == 409
    assert r_stale.json()["error"]["code"] == "stale_time"

    # Day 3 (start of freeze, d1 in window): frozen -> NO upgrade
    p3 = client.post("/plans", headers=auth("tok-ops", "p3"), json={"day": 3, "slots": 5})
    assert p3.status_code == 201
    assert p3.json()["plan"]["upgrades"] == []

    # Day 7 (end of freeze, d1 in window): still frozen -> NO upgrade
    p7 = client.post("/plans", headers=auth("tok-ops", "p7"), json={"day": 7, "slots": 5})
    assert p7.status_code == 201
    assert p7.json()["plan"]["upgrades"] == []

    # Day 10 (after freeze, 10 % 7 == 3 in d1 window): NOT frozen -> upgrades d1!
    p10 = client.post("/plans", headers=auth("tok-ops", "p10"), json={"day": 10, "slots": 5})
    assert p10.status_code == 201
    assert p10.json()["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}
    ]

    # Ops can also freeze any team's deployment (1-day freeze from == until == day)
    r_ops_fr = client.post(
        "/freezes",
        headers=auth("tok-ops", "fr-ops-d1"),
        json={"deployment_id": "d1", "from": 14, "until": 14, "day": 14},
    )
    assert r_ops_fr.status_code == 201
    p14 = client.post("/plans", headers=auth("tok-ops", "p14"), json={"day": 14, "slots": 5})
    assert p14.json()["plan"]["upgrades"] == []


def test_shared_slots_and_starting_policy_walk(tmp_path: Path) -> None:
    """Verify shared slot accounting and full-list walk for free closures."""
    app = create_app(db_path=str(tmp_path / "slots.db"))
    reset_body = {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d4", "team_id": "t1", "criticality": 2, "windows": [0]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=reset_body).status_code == 204
        # Releases: heron libz 1.0, 1.5, 2.0; plain foo 1.0.0, 2.0.0
        for eco, pkg, ver in [
            ("heron", "libz", "1.0"),
            ("heron", "libz", "1.5"),
            ("heron", "libz", "2.0"),
            ("plain", "foo", "1.0.0"),
            ("plain", "foo", "2.0.0"),
        ]:
            assert c.post(
                "/releases",
                headers=auth("tok-feed", f"r-{eco}-{pkg}-{ver}"),
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
            ).status_code == 201

        # d1 (crit 5) runs heron libz 1.0 (needs >= 2.0)
        # d2 (crit 4) runs plain foo 1.0.0 (needs >= 2.0.0, cannot share slot)
        # d3 (crit 3) runs heron libz 1.0 (closed by 1.5 OR 2.0! When slots=1, MUST pick 2.0 to share slot!)
        # d4 (crit 2) runs heron libz 1.0 (closed by 2.0 -> shares slot!)
        for dep_id, pkgs in [
            ("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]),
            ("d2", [{"ecosystem": "plain", "package": "foo", "version": "1.0.0"}]),
            ("d3", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]),
            ("d4", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]),
        ]:
            assert c.post(
                f"/deployments/{dep_id}/scans",
                headers=auth("tok-scanner", f"sc-{dep_id}"),
                json={"day": 0, "packages": pkgs},
            ).status_code == 200

        # A-H1: affects heron libz < 2.0 (sev 90) -> opens on d1, d3, d4 (d1 has highest weight!)
        # A-P1: affects plain foo < 2.0.0 (sev 85) -> opens on d2 (weight 4*85=340, > d3/d4 if lower)
        # A-H2: affects heron libz < 1.5 (sev 95) on d3/d4? Let's make A-H1 only < 2.0 and A-H2 only < 1.5
        assert c.post(
            "/advisories",
            headers=auth("tok-feed", "adv-h1"),
            json={
                "advisory_id": "A-H1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 90,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201
        assert c.post(
            "/advisories",
            headers=auth("tok-feed", "adv-p1"),
            json={
                "advisory_id": "A-P1",
                "ecosystem": "plain",
                "package": "foo",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201

        # With slots=1 on day 0:
        # d1 weight = 5*90=450 -> picks heron libz 2.0 (uses slot 1)
        # d2 weight = 4*95=380 -> plain foo needs 2nd slot -> passed over
        # d3 weight = 3*90=270 -> heron libz 2.0 shares slot 1 -> INCLUDED!
        # d4 weight = 2*90=180 -> heron libz 2.0 shares slot 1 -> INCLUDED!
        p = c.post("/plans", headers=auth("tok-ops", "p-slots-1"), json={"day": 0, "slots": 1})
        assert p.status_code == 201
        upgrades = p.json()["plan"]["upgrades"]
        assert compute_slot_cost(upgrades) == 1
        assert {(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in upgrades} == {
            ("d1", "heron", "libz", "2.0"),
            ("d3", "heron", "libz", "2.0"),
            ("d4", "heron", "libz", "2.0"),
        }


def test_stage1_export_import_upgrade_and_verbatim_idempotency(tmp_path: Path) -> None:
    """Import a Stage-1 export document into Stage-2 and verify seamless continuation."""
    # Construct an authentic Stage-1 export document matching exposure-stage1-state-v1
    stage1_release_resp = json.dumps(
        {"release": {"package": "libz", "version": "1.0.0", "day": 1}},
        separators=(",", ":"),
    )
    stage1_release_body = canonical_json({"package": "libz", "version": "1.0.0", "day": 1})

    s1_state: dict[str, Any] = {
        "highest_accepted_day": 5,
        "teams": ["t1"],
        "active_tokens": {
            "feed": "s1-feed",
            "ops": "s1-ops",
            "scanner": "s1-scanner",
            "team:t1": "s1-t1",
        },
        "used_tokens": ["s1-feed", "s1-ops", "s1-scanner", "s1-t1"],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 4,
                "windows": [0, 3],
                "packages": [{"package": "libz", "version": "1.0.0"}],
                "last_scan_day": 2,
            }
        ],
        "releases": [
            {"package": "libz", "version": "1.0.0", "day": 1},
            {"package": "libz", "version": "1.2.0", "day": 3},
        ],
        "advisories": [
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 90,
                "likelihood": 400,
                "published_day": 2,
                "exploited_day": None,
            }
        ],
        "exposures": [
            {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 2,
                "fix_by": 9,
            }
        ],
        "plans": [
            {
                "day": 3,
                "slots": 1,
                "upgrades": [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
            }
        ],
        "idempotency": [
            {
                "caller_id": "feed",
                "key": "s1-k-rel-1",
                "method": "POST",
                "path": "/releases",
                "body_canonical": stage1_release_body,
                "status_code": 201,
                "response_json": stage1_release_resp,
            }
        ],
    }
    s1_checksum = hashlib.sha256(
        ("exposure-stage1-state-v1:" + canonical_json(s1_state)).encode("utf-8")
    ).hexdigest()
    s1_doc = {
        "format": "exposure-stage1-state-v1",
        "version": 1,
        "checksum": s1_checksum,
        "state": s1_state,
    }

    app = create_app(db_path=str(tmp_path / "upgrade.db"))
    with TestClient(app) as c:
        assert c.post("/_test/import", json=s1_doc).status_code == 204

        # 1. Pre-export idempotent request replays EXACT Stage-1 response (no "ecosystem" key!)
        replay = c.post(
            "/releases",
            headers=auth("s1-feed", "s1-k-rel-1"),
            json={"package": "libz", "version": "1.0.0", "day": 1},
        )
        assert replay.status_code == 201
        assert replay.text == stage1_release_resp
        assert "ecosystem" not in replay.json()["release"]

        # 2. All Stage-1 packages now live in "plain"
        dep = c.get("/deployments/d1", headers=auth("s1-ops")).json()["deployment"]
        assert dep["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
        exps = c.get("/exposures?ecosystem=plain", headers=auth("s1-ops")).json()["exposures"]
        assert len(exps) == 1
        assert exps[0]["ecosystem"] == "plain"
        assert exps[0]["package"] == "libz"

        # 3. Quarter continues from day 5: day 4 is stale_time, day 3 plan still blocked
        assert c.post(
            "/releases",
            headers=auth("s1-feed", "k-stale"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 4},
        ).json()["error"]["code"] == "stale_time"
        assert c.post(
            "/releases",
            headers=auth("s1-feed", "k-cont"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 6},
        ).status_code == 201

        # 4. Can yank a Stage-1 plain release in Stage-2!
        yk = c.post(
            "/yanks",
            headers=auth("s1-feed", "k-yank-s1"),
            json={"package": "libz", "version": "1.2.0", "day": 6},
        )
        assert yk.status_code == 200
        assert yk.json() == {
            "yank": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 6}
        }


def test_stage2_crash_recovery_and_export_import(db_path: str) -> None:
    app1 = create_app(db_path=db_path)
    with TestClient(app1) as c1:
        assert c1.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        for eco, pkg, ver in [
            ("heron", "libz", "1.0"),
            ("heron", "libz", "2.0"),
            ("heron", "libz", "2.1"),
            ("crane", "libz", "1.0~rc1"),
            ("wren", "libz", "1.0.0-alpha.1+b1"),
        ]:
            assert c1.post(
                "/releases",
                headers=auth("tok-feed", f"r-{eco}-{ver}"),
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 1},
            ).status_code == 201

        assert c1.post(
            "/yanks",
            headers=auth("tok-feed", "y-heron-20"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
        ).status_code == 200

        assert c1.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-1"),
            json={
                "day": 2,
                "packages": [
                    {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "0:1.0~rc1-0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha.1+scan"},
                ],
            },
        ).status_code == 200

        assert c1.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 90,
                "likelihood": 500,
                "day": 2,
            },
        ).status_code == 201

        assert c1.post(
            "/freezes",
            headers=auth("tok-t1", "fr-1"),
            json={"deployment_id": "d1", "from": 3, "until": 3, "day": 2},
        ).status_code == 201

        exported = c1.get("/_test/export").json()
        assert exported["format"] == "exposure-stage4-state-v1"
        summary_before = c1.get("/summary", headers=auth("tok-ops")).json()

    # Reopen DB from disk (journal replay recovery)
    app2 = create_app(db_path=db_path)
    with TestClient(app2) as c2:
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_before
        # Day 3 plan sees freeze persisted across restart
        p3 = c2.post("/plans", headers=auth("tok-ops", "p3"), json={"day": 3, "slots": 5})
        assert p3.json()["plan"]["upgrades"] == []
        # Day 7 plan sees yank persisted across restart (skips 2.0, picks 2.1)
        p7 = c2.post("/plans", headers=auth("tok-ops", "p7"), json={"day": 7, "slots": 5})
        assert p7.json()["plan"]["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}
        ]

        # Tampered export rejected cleanly without altering state
        tampered = copy.deepcopy(exported)
        tampered["state"]["highest_accepted_day"] = 999
        assert c2.post("/_test/import", json=tampered).status_code == 422

        # Reset + import restores exact pre-plan state (yank + freeze + scan spellings)
        assert c2.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert c2.post("/_test/import", json=exported).status_code == 204
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_before
        p3_again = c2.post("/plans", headers=auth("tok-ops", "p3-imp"), json={"day": 3, "slots": 5})
        assert p3_again.json()["plan"]["upgrades"] == []
        p7_again = c2.post("/plans", headers=auth("tok-ops", "p7-imp"), json={"day": 7, "slots": 5})
        assert p7_again.json()["plan"]["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}
        ]


def test_dashboard_and_static_routes(client: TestClient) -> None:
    # GET /dashboard requires no auth and contains all required data-testids with zero external hosts
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    html = r.text
    for testid in [
        "dashboard-token",
        "dashboard-open",
        "dashboard-refresh",
        "dashboard-error",
        "summary-day",
        "summary-open-exposures",
        "summary-overdue",
        "summary-exploited-open",
        "summary-risk",
        "exposures-ecosystem",
        "exposures",
    ]:
        assert f'data-testid="{testid}"' in html
    assert "http://" not in html and "https://" not in html

    # Path traversal blocked on /static
    assert client.get("/static/../server.py").status_code == 404
    assert client.get("/static/missing.js").status_code == 404


def test_concurrency_50_in_flight_stage2(client: TestClient) -> None:
    def publish_release(i: int) -> int:
        eco = ("plain", "wren", "heron", "crane")[i % 4]
        ver = {
            "plain": f"1.{i}.0",
            "wren": f"1.{i}.0-rc.1+b{i}",
            "heron": f"1.{i}",
            "crane": f"1.{i}-1",
        }[eco]
        r = client.post(
            "/releases",
            headers=auth("tok-feed", f"conc-rel-{i}"),
            json={"ecosystem": eco, "package": "pkg-a", "version": ver, "day": 1},
        )
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        statuses = list(pool.map(publish_release, range(50)))
    assert all(s == 201 for s in statuses)

    # Concurrent freezes on d1
    def add_freeze(i: int) -> int:
        r = client.post(
            "/freezes",
            headers=auth("tok-ops", f"conc-fr-{i}"),
            json={"deployment_id": "d1", "from": 10 + i, "until": 10 + i, "day": 1},
        )
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        fr_statuses = list(pool.map(add_freeze, range(25)))
    assert all(s == 201 for s in fr_statuses)


# ---------------------------------------------------------------------------
# Stage-1 regression coverage (updated for Stage-2 ecosystem fields)
# ---------------------------------------------------------------------------


def test_strict_check_ordering_section_4(client: TestClient) -> None:
    assert client.post("/deployments/nope/scans", content=b"not-json").status_code == 401
    assert client.post(
        "/deployments/nope/scans",
        headers=auth("tok-feed"),
        content=b"not-json",
    ).status_code == 403
    assert client.post(
        "/deployments/nope/scans",
        headers=auth("tok-scanner"),
        content=b"not-json",
    ).status_code == 404
    assert client.get("/deployments/d2", headers=auth("tok-t1")).status_code == 404

    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    ).status_code == 201
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "bad", "day": 1},
    ).status_code == 422

    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-20"),
        json={"package": "libz", "version": "1.1.0", "day": 20},
    ).status_code == 201
    replay = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert replay.status_code == 201
    assert replay.json() == {
        "release": {
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "day": 10,
            "requires": [],
        }
    }

    # Refusal replay even after release appears later
    ref1 = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "k-scan-unrel"),
        json={"day": 20, "packages": [{"package": "libz", "version": "9.0.0"}]},
    )
    assert ref1.status_code == 409
    assert ref1.json()["error"]["code"] == "unknown_release"
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-9"),
        json={"package": "libz", "version": "9.0.0", "day": 25},
    ).status_code == 201
    ref2 = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "k-scan-unrel"),
        json={"day": 20, "packages": [{"package": "libz", "version": "9.0.0"}]},
    )
    assert ref2.status_code == 409
    assert ref2.json()["error"]["code"] == "unknown_release"


def test_token_rotation_and_caller_scoped_idempotency(client: TestClient) -> None:
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k1"),
        json={"package": "libz", "version": "1.0.0", "day": 1},
    ).status_code == 201
    rot = client.post(
        "/tokens",
        headers=auth("tok-ops", "rot-feed"),
        json={"role": "feed", "token": "tok-feed-v2", "day": 5},
    )
    assert rot.status_code == 200
    assert rot.json() == {"token": {"role": "feed", "day": 5}}
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k2"),
        json={"package": "libz", "version": "2.0.0", "day": 5},
    ).status_code == 401
    replay = client.post(
        "/releases",
        headers=auth("tok-feed-v2", "k1"),
        json={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert replay.status_code == 201
    assert replay.json() == {
        "release": {
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "day": 1,
            "requires": [],
        }
    }


def test_exposure_lifecycle_sla_and_wal_truncation(tmp_path: Path) -> None:
    db_file = tmp_path / "lifecycle.db"
    wal_file = tmp_path / "lifecycle.db-wal"
    app = create_app(db_path=str(db_file))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        for ver in ("1.0.0", "1.1.0", "1.2.0"):
            assert c.post(
                "/releases",
                headers=auth("tok-feed", f"rel-{ver}"),
                json={"package": "libz", "version": ver, "day": 0},
            ).status_code == 201
        for adv_id, sev in [("A1", 95), ("A2", 75), ("A3", 40), ("A4", 39)]:
            assert c.post(
                "/advisories",
                headers=auth("tok-feed", f"adv-{adv_id}"),
                json={
                    "advisory_id": adv_id,
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": sev,
                    "likelihood": 100,
                    "day": 1,
                },
            ).status_code == 201
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "s1"),
            json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        exps = c.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
        assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in exps] == [
            ("A1", 4, 11),
            ("A2", 4, 34),
            ("A3", 4, 94),
            ("A4", 4, 184),
        ]
        assert c.post(
            "/advisories/A1/exploited",
            headers=auth("tok-feed", "exp-a1"),
            json={"day": 12},
        ).status_code == 200
        summary = c.get("/summary", headers=auth("tok-ops")).json()
        assert summary == {
            "day": 12,
            "open_exposures": 4,
            "overdue": 1,
            "exploited_open": 1,
            "risk": (3 * 95 * 10 * 5) + (3 * 75) + (3 * 40) + (3 * 39),
        }

        exported = c.get("/_test/export").json()
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert not wal_file.exists() or wal_file.stat().st_size == 0
        assert c.post("/_test/import", json=exported).status_code == 204
        assert not wal_file.exists() or wal_file.stat().st_size == 0


def test_crane_pairwise_reference_oracle() -> None:
    """Cross-check parse_version('crane', ...) against a literal pairwise spec oracle."""
    def split_runs(s: str) -> list[tuple[str, int]]:
        runs: list[tuple[str, int]] = []
        i, n = 0, len(s)
        while i < n:
            j = i
            while j < n and not s[j].isdigit():
                j += 1
            nd = s[i:j]
            k = j
            while k < n and s[k].isdigit():
                k += 1
            d = int(s[j:k]) if k > j else 0
            runs.append((nd, d))
            i = k
        return runs

    def char_order(ch: str | None) -> int:
        if ch == "~":
            return -1
        if ch is None:
            return 0
        if ch.isalpha():
            return ord(ch)
        if ch == ".":
            return 200
        if ch == "+":
            return 201
        raise AssertionError(ch)

    def cmp_nondigit(a: str, b: str) -> int:
        for idx in range(max(len(a), len(b))):
            ca = char_order(a[idx] if idx < len(a) else None)
            cb = char_order(b[idx] if idx < len(b) else None)
            if ca != cb:
                return -1 if ca < cb else 1
        return 0

    def cmp_part(a: str, b: str) -> int:
        ra, rb = split_runs(a), split_runs(b)
        for idx in range(max(len(ra), len(rb))):
            nda, da = ra[idx] if idx < len(ra) else ("", 0)
            ndb, db = rb[idx] if idx < len(rb) else ("", 0)
            c = cmp_nondigit(nda, ndb)
            if c != 0:
                return c
            if da != db:
                return -1 if da < db else 1
        return 0

    def split_crane(v: str) -> tuple[int, str, str]:
        if ":" in v:
            ep_s, rest = v.split(":", 1)
            ep = int(ep_s)
        else:
            ep, rest = 0, v
        if "-" in rest:
            up, rev = rest.split("-", 1)
        else:
            up, rev = rest, "0"
        return ep, up, rev

    def cmp_crane(a: str, b: str) -> int:
        ea, ua, ra = split_crane(a)
        eb, ub, rb = split_crane(b)
        if ea != eb:
            return -1 if ea < eb else 1
        cu = cmp_part(ua, ub)
        if cu != 0:
            return cu
        return cmp_part(ra, rb)

    samples = [
        "0", "00", "0:0", "0:0-0", "0:00-00", "0~", "0~0", "0~1", "0a", "0a0",
        "1", "01", "1~~", "1~", "1~0", "1~0~", "1~a", "1~rc1", "1-~", "1-~1",
        "1-0~", "1-0~1", "1-0", "1-00", "1-0a", "1-0a0", "1-1", "1-01", "1-2",
        "1-10", "1-a", "1-.", "1-+", "1A", "1Z", "1a~", "1a0~", "1a", "1a0",
        "1a1", "1z", "1.", "1.0", "1.0.0", "1+", "1+dfsg.1", "1:0", "1:0~1",
        "2:0.9~rc1-1",
    ]
    keys = {s: parse_version("crane", s) for s in samples}
    for a in samples:
        for b in samples:
            expected = cmp_crane(a, b)
            ka, kb = keys[a], keys[b]
            actual = -1 if ka < kb else (1 if ka > kb else 0)
            assert actual == expected, f"mismatch for {a!r} vs {b!r}: key={actual}, oracle={expected}"


def test_baseline_plan_prefers_shared_slot_over_unaffordable_older_version(tmp_path: Path) -> None:
    """When slots are full, starting policy picks a newer closing release that shares an existing slot."""
    app = create_app(db_path=str(tmp_path / "share_choice.db"))
    reset_body = {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=reset_body).status_code == 204
        for ver in ("1.0", "1.5", "2.0"):
            assert c.post(
                "/releases",
                headers=auth("tok-feed", f"r-{ver}"),
                json={"ecosystem": "heron", "package": "libz", "version": ver, "day": 0},
            ).status_code == 201

        # d1 runs 1.0 (affected by A1 fixed at 2.0)
        # d2 runs 1.0 (affected by A2 fixed at 1.5, which 2.0 also closes!)
        for dep_id in ("d1", "d2"):
            assert c.post(
                f"/deployments/{dep_id}/scans",
                headers=auth("tok-scanner", f"sc-{dep_id}"),
                json={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
            ).status_code == 200

        # A1: fixed at 2.0 (sev 95) -> d1 weight 5*95=475 -> uses slot 1 for heron libz 2.0
        # A2: fixed at 1.5 (sev 80) -> d2 weight 3*80=240 -> 1.5 would need slot 2 (>1),
        #     so starting policy MUST pick 2.0 (oldest closing version leaving slots <= 1)!
        assert c.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 95,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201
        assert c.post(
            "/advisories",
            headers=auth("tok-feed", "adv-2"),
            json={
                "advisory_id": "A2",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "1.5"}],
                "severity": 80,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201

        p = c.post("/plans", headers=auth("tok-ops", "p-0"), json={"day": 0, "slots": 1})
        assert p.status_code == 201
        upgrades = p.json()["plan"]["upgrades"]
        assert compute_slot_cost(upgrades) == 1
        assert {(u["deployment_id"], u["version"]) for u in upgrades} == {
            ("d1", "2.0"),
            ("d2", "2.0"),
        }



# ---------------------------------------------------------------------------
# Stage-3 Tests: Requirements, Top-level `via`, Rule 3/4 Plans, `as_of`, Upgrades
# ---------------------------------------------------------------------------


def test_release_requires_validation_and_idempotency(client: TestClient) -> None:
    # Release without requires -> returns requires: []
    r1 = client.post(
        "/releases",
        headers=auth("tok-feed", "req-k1"),
        json={"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 1},
    )
    assert r1.status_code == 201
    assert r1.json()["release"] == {
        "ecosystem": "wren",
        "package": "app",
        "version": "1.0.0",
        "day": 1,
        "requires": [],
    }

    # Same idempotency key with explicit requires: [] is a DIFFERENT raw JSON body -> 409
    r1_reuse = client.post(
        "/releases",
        headers=auth("tok-feed", "req-k1"),
        json={
            "ecosystem": "wren",
            "package": "app",
            "version": "1.0.0",
            "day": 1,
            "requires": [],
        },
    )
    assert r1_reuse.status_code == 409
    assert r1_reuse.json()["error"]["code"] == "idempotency_key_reuse"

    # Release requiring an UNRELEASED package with raw bound spellings preserved
    r2 = client.post(
        "/releases",
        headers=auth("tok-feed", "req-k2"),
        json={
            "ecosystem": "wren",
            "package": "app",
            "version": "2.0.0+build.1",
            "day": 2,
            "requires": [
                {
                    "package": "future-lib",
                    "range": {"introduced": "1.2.0+meta", "fixed": "2.0.0"},
                },
                {
                    "package": "open-lib",
                    "range": {"introduced": None, "fixed": None},
                },
            ],
        },
    )
    assert r2.status_code == 201
    assert r2.json()["release"]["requires"] == [
        {
            "package": "future-lib",
            "range": {"introduced": "1.2.0+meta", "fixed": "2.0.0"},
        },
        {
            "package": "open-lib",
            "range": {"introduced": None, "fixed": None},
        },
    ]

    # Exactly 10 requirements accepted; 11 rejected
    ten_reqs = [
        {"package": f"dep-{i}", "range": {"introduced": "1.0.0", "fixed": None}}
        for i in range(10)
    ]
    assert (
        client.post(
            "/releases",
            headers=auth("tok-feed", "req-10"),
            json={"package": "big", "version": "1.0.0", "day": 2, "requires": ten_reqs},
        ).status_code
        == 201
    )
    eleven_reqs = ten_reqs + [
        {"package": "dep-10", "range": {"introduced": "1.0.0", "fixed": None}}
    ]
    assert (
        client.post(
            "/releases",
            headers=auth("tok-feed", "req-11"),
            json={"package": "big", "version": "1.1.0", "day": 2, "requires": eleven_reqs},
        ).status_code
        == 422
    )

    # Invalid requires shapes -> 422
    bad_payloads = [
        # requires is null / object
        {"package": "p", "version": "1.0.0", "day": 2, "requires": None},
        {"package": "p", "version": "1.0.0", "day": 2, "requires": {}},
        # self requirement
        {
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [{"package": "p", "range": {"introduced": None, "fixed": None}}],
        },
        # duplicate required package
        {
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [
                {"package": "q", "range": {"introduced": None, "fixed": "2.0.0"}},
                {"package": "q", "range": {"introduced": "1.0.0", "fixed": None}},
            ],
        },
        # extra key inside requirement (ecosystem not allowed inside requirement)
        {
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [
                {
                    "ecosystem": "plain",
                    "package": "q",
                    "range": {"introduced": None, "fixed": None},
                }
            ],
        },
        # introduced == fixed (equivalent versions in wren!)
        {
            "ecosystem": "wren",
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [
                {
                    "package": "q",
                    "range": {"introduced": "1.0.0+a", "fixed": "1.0.0+b"},
                }
            ],
        },
        # introduced > fixed
        {
            "ecosystem": "heron",
            "package": "p",
            "version": "1.0",
            "day": 2,
            "requires": [
                {
                    "package": "q",
                    "range": {"introduced": "2.0", "fixed": "1.5"},
                }
            ],
        },
        # invalid package name
        {
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [{"package": "BAD_PKG", "range": {"introduced": None, "fixed": None}}],
        },
        # invalid version for ecosystem
        {
            "ecosystem": "plain",
            "package": "p",
            "version": "1.0.0",
            "day": 2,
            "requires": [{"package": "q", "range": {"introduced": "1.0", "fixed": None}}],
        },
    ]
    for idx, payload in enumerate(bad_payloads):
        r = client.post(
            "/releases",
            headers=auth("tok-feed", f"bad-req-{idx}"),
            json=payload,
        )
        assert r.status_code == 422, f"payload {idx} should fail 422: {payload}"


def test_top_level_via_diamond_cycle_broken_range_and_cross_ecosystem(
    client: TestClient,
) -> None:
    def rel(key: str, eco: str, pkg: str, ver: str, reqs: list[dict[str, Any]] | None = None) -> None:
        body: dict[str, Any] = {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}
        if reqs is not None:
            body["requires"] = reqs
        r = client.post("/releases", headers=auth("tok-feed", key), json=body)
        assert r.status_code == 201, r.text

    # Diamond DAG: api -> mid -> libz, worker -> mid -> libz, api -> libz
    # Plus broken range edge: broken-top -> libz (requires >= 9.0.0, but libz runs 1.0.0)
    # Plus cycle: cyc-a -> cyc-b -> cyc-a (unreachable from top-level -> via: [])
    # Plus top-into-cycle: feeder -> feed-a -> feed-b -> feed-a (-> via: ["feeder"])
    # Plus cross-ecosystem: crane/libz should NOT be affected by wren/api requiring libz
    rel("r-libz", "wren", "libz", "1.0.0")
    rel("r-mid", "wren", "mid", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
    rel(
        "r-api",
        "wren",
        "api",
        "1.0.0",
        [
            {"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}},
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
            {"package": "uninstalled", "range": {"introduced": "1.0.0", "fixed": None}},
        ],
    )
    rel("r-worker", "wren", "worker", "1.0.0", [{"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}}])
    rel(
        "r-broken",
        "wren",
        "broken-top",
        "1.0.0",
        [{"package": "libz", "range": {"introduced": "9.0.0", "fixed": None}}],
    )
    rel("r-cyca", "wren", "cyc-a", "1.0.0", [{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}])
    rel("r-cycb", "wren", "cyc-b", "1.0.0", [{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}])
    rel("r-feeder", "wren", "feeder", "1.0.0", [{"package": "feed-a", "range": {"introduced": None, "fixed": None}}])
    rel("r-feeda", "wren", "feed-a", "1.0.0", [{"package": "feed-b", "range": {"introduced": None, "fixed": None}}])
    rel("r-feedb", "wren", "feed-b", "1.0.0", [{"package": "feed-a", "range": {"introduced": None, "fixed": None}}])
    rel("r-crane-libz", "crane", "libz", "1.0-1")

    # Scan d1 using an equivalent wren version spelling for api (1.0.0+build)
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-1"),
            json={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0+build"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "broken-top", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "feeder", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "feed-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "feed-b", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                ],
            },
        ).status_code
        == 200
    )

    # Publish advisories on libz, api, cyc-a, feed-b, crane/libz
    for adv_id, eco, pkg in [
        ("A-libz", "wren", "libz"),
        ("A-api", "wren", "api"),
        ("A-cyca", "wren", "cyc-a"),
        ("A-feedb", "wren", "feed-b"),
        ("A-crane", "crane", "libz"),
    ]:
        assert (
            client.post(
                "/advisories",
                headers=auth("tok-feed", f"adv-{adv_id}"),
                json={
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 80,
                    "likelihood": 500,
                    "day": 1,
                },
            ).status_code
            == 201
        )

    exps = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    by_adv = {e["advisory_id"]: e["via"] for e in exps}
    assert by_adv["A-libz"] == ["api", "broken-top", "worker"]  # sorted, no repeats, includes broken range edge
    assert by_adv["A-api"] == ["api"]  # top-level reaches itself
    assert by_adv["A-cyca"] == []  # pure cycle has no top-level ancestor
    assert by_adv["A-feedb"] == ["feeder"]  # top-level reaching cycle
    assert by_adv["A-crane"] == ["libz"]  # isolated in crane ecosystem!

    # Day 2 scan drops broken-top & worker, keeping libz at same version -> via updates!
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-2"),
            json={
                "day": 2,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                ],
            },
        ).status_code
        == 200
    )
    exps_d2 = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    by_adv_d2 = {e["advisory_id"]: e["via"] for e in exps_d2}
    assert by_adv_d2 == {"A-api": ["api"], "A-libz": ["api"]}

    # Historical as_of=1 still reports the day-1 via!
    exps_d1 = client.get("/exposures?as_of=1", headers=auth("tok-ops")).json()["exposures"]
    by_adv_d1 = {e["advisory_id"]: e["via"] for e in exps_d1}
    assert by_adv_d1["A-libz"] == ["api", "broken-top", "worker"]


def test_stage3_spec_example_plan_rule3_and_rule4(tmp_path: Path) -> None:
    """Exact Stage-3 specification example for Rule 3 & Rule 4 bundled upgrades."""
    app = create_app(db_path=str(tmp_path / "spec_example.db"))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204

        def rel(k: str, pkg: str, ver: str, reqs: list[dict[str, Any]] | None = None) -> None:
            body: dict[str, Any] = {"ecosystem": "wren", "package": pkg, "version": ver, "day": 0}
            if reqs is not None:
                body["requires"] = reqs
            assert c.post("/releases", headers=auth("tok-feed", k), json=body).status_code == 201

        rel("r1", "libz", "1.0.0")
        rel("r2", "libz", "1.1.0")
        rel("r3", "libz", "2.0.0")
        rel("r4", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        rel("r5", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])
        rel("r6", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        rel("r7", "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])

        assert (
            c.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-0"),
                json={
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv-1"),
                json={
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 500,
                    "day": 0,
                },
            ).status_code
            == 201
        )

        # Day 0 (d1 in window [0,3]) with 2 slots: no valid bundle fits -> empty plan
        p0 = c.post("/plans", headers=auth("tok-ops", "p0"), json={"day": 0, "slots": 2})
        assert p0.status_code == 201
        assert p0.json()["plan"]["upgrades"] == []

        # Day 3 (d1 in window [0,3]) with 3 slots: moves api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0!)
        p3 = c.post("/plans", headers=auth("tok-ops", "p3"), json={"day": 3, "slots": 3})
        assert p3.status_code == 201
        upgrades = p3.json()["plan"]["upgrades"]
        assert {(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in upgrades} == {
            ("d1", "wren", "api", "2.0.0"),
            ("d1", "wren", "worker", "2.0.0"),
            ("d1", "wren", "libz", "1.1.0"),
        }


def test_stage3_baseline_multi_walk_unrelated_broken_and_shared_bundle(tmp_path: Path) -> None:
    """Verify multi-walk unlocking, pre-existing unrelated broken reqs, missing req target, and shared-slot bundles."""
    app = create_app(db_path=str(tmp_path / "planner_edge.db"))
    reset_body = {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=reset_body).status_code == 204

        def rel(k: str, eco: str, pkg: str, ver: str, reqs: list[dict[str, Any]] | None = None) -> None:
            body: dict[str, Any] = {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}
            if reqs is not None:
                body["requires"] = reqs
            assert c.post("/releases", headers=auth("tok-feed", k), json=body).status_code == 201

        # Pre-existing broken requirement between x and y (x requires y>=9.0.0, y is 1.0.0)
        rel("rx1", "wren", "x", "1.0.0", [{"package": "y", "range": {"introduced": "9.0.0", "fixed": None}}])
        rel("ry1", "wren", "y", "1.0.0")

        # Package z has a closing release 1.1.0 requiring missing pkg (blocked by Rule 3!)
        # and a closing release 1.2.0 requiring nothing (allowed!)
        rel("rz1", "wren", "z", "1.0.0")
        rel("rz2", "wren", "z", "1.1.0", [{"package": "not-installed", "range": {"introduced": None, "fixed": None}}])
        rel("rz3", "wren", "z", "1.2.0")

        # Shared bundle across d1 and d2: api@1.0.0 requires libz<1.1.0; api@2.0.0 requires libz>=1.1.0
        rel("rl1", "wren", "libz", "1.0.0")
        rel("rl2", "wren", "libz", "1.1.0")
        rel("ra1", "wren", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        rel("ra2", "wren", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])

        for dep_id in ("d1", "d2"):
            assert (
                c.post(
                    f"/deployments/{dep_id}/scans",
                    headers=auth("tok-scanner", f"sc-{dep_id}"),
                    json={
                        "day": 0,
                        "packages": [
                            {"ecosystem": "wren", "package": "x", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "y", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "z", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        ],
                    },
                ).status_code
                == 200
            )

        # Advisory on z (fixed at 1.1.0) and advisory on libz (fixed at 1.1.0)
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv-z"),
                json={
                    "advisory_id": "A-z",
                    "ecosystem": "wren",
                    "package": "z",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            ).status_code
            == 201
        )
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv-libz"),
                json={
                    "advisory_id": "A-libz",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 500,
                    "day": 0,
                },
            ).status_code
            == 201
        )

        # With 3 slots total:
        # - z@1.2.0 takes 1 shared slot across d1 & d2 (skips z@1.1.0 because not-installed is missing;
        #   not blocked by pre-existing broken x->y!)
        # - api@2.0.0 + libz@1.1.0 take 2 shared slots on d1, and then 0 extra slots on d2!
        p0 = c.post("/plans", headers=auth("tok-ops", "p0"), json={"day": 0, "slots": 3})
        assert p0.status_code == 201
        upgrades = p0.json()["plan"]["upgrades"]
        assert compute_slot_cost(upgrades) == 3
        assert {(u["deployment_id"], u["package"], u["version"]) for u in upgrades} == {
            ("d1", "z", "1.2.0"),
            ("d2", "z", "1.2.0"),
            ("d1", "api", "2.0.0"),
            ("d1", "libz", "1.1.0"),
            ("d2", "api", "2.0.0"),
            ("d2", "libz", "1.1.0"),
        }


def test_as_of_temporal_history_queries_and_same_day_semantics(client: TestClient) -> None:
    def rel(k: str, eco: str, pkg: str, ver: str, day: int, reqs: list[dict[str, Any]] | None = None) -> None:
        body: dict[str, Any] = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
        if reqs is not None:
            body["requires"] = reqs
        assert client.post("/releases", headers=auth("tok-feed", k), json=body).status_code == 201

    rel("r1", "wren", "libz", "1.0.0", 0)
    rel("r2", "wren", "libz", "1.1.0", 0)
    rel("r3", "wren", "libz", "2.0.0", 0)
    rel("r4", "wren", "api", "1.0.0", 0, [{"package": "libz", "range": {"introduced": None, "fixed": None}}])
    rel("r5", "plain", "core", "1.0.0", 0)
    rel("r6", "plain", "core", "2.0.0", 0)

    # Day 1: d1 scans libz@1.0.0 (top-level), advisory A1 (sev 95, fix_by=8) opens
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-d1-1"),
            json={"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 500,
                "day": 1,
            },
        ).status_code
        == 201
    )

    # Day 3: d1 changes criticality 3 -> 5 and windows [0,3] -> [2,5], twice on same day (last wins!)
    assert (
        client.post(
            "/deployments/d1/changes",
            headers=auth("tok-ops", "ch-1"),
            json={"day": 3, "criticality": 4, "windows": [1]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/deployments/d1/changes",
            headers=auth("tok-ops", "ch-2"),
            json={"day": 3, "criticality": 5, "windows": [2, 5]},
        ).status_code
        == 200
    )
    # Day 3: d1 scans libz@1.1.0 + api@1.0.0 (exposure A1 stays open, version->1.1.0, via->["api"])
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-d1-3"),
            json={
                "day": 3,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                ],
            },
        ).status_code
        == 200
    )

    # Day 5: A1 marked exploited
    assert (
        client.post(
            "/advisories/A1/exploited",
            headers=auth("tok-feed", "exp-1"),
            json={"day": 5},
        ).status_code
        == 200
    )

    # Day 9: A1 is now overdue (9 > fix_by=8)! Also test same-day open & close on d2 (A2)
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "adv-2"),
            json={
                "advisory_id": "A2",
                "ecosystem": "plain",
                "package": "core",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 9,
            },
        ).status_code
        == 201
    )
    # d2 opens A2 on day 9, then patches on day 9 -> NOT open at end of day 9!
    assert (
        client.post(
            "/deployments/d2/scans",
            headers=auth("tok-scanner", "sc-d2-9a"),
            json={"day": 9, "packages": [{"package": "core", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/deployments/d2/scans",
            headers=auth("tok-scanner", "sc-d2-9b"),
            json={"day": 9, "packages": [{"package": "core", "version": "2.0.0"}]},
        ).status_code
        == 200
    )

    # Day 10: d1 closes A1, then reopens A1 on the SAME day 10 -> open at end of day 10 with opened_day=10, fix_by=17!
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-d1-10a"),
            json={"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-d1-10b"),
            json={"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code
        == 200
    )

    # Day 12: d1 patches A1 permanently
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-d1-12"),
            json={"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        ).status_code
        == 200
    )

    # ---- Verify GET /deployments/{id}?as_of=d ----
    dep_d0 = client.get("/deployments/d1?as_of=0", headers=auth("tok-t1")).json()["deployment"]
    assert dep_d0["criticality"] == 3
    assert dep_d0["windows"] == [0, 3]
    assert dep_d0["packages"] == []
    assert dep_d0["last_scan_day"] is None

    dep_d2 = client.get("/deployments/d1?as_of=2", headers=auth("tok-ops")).json()["deployment"]
    assert dep_d2["criticality"] == 3
    assert dep_d2["windows"] == [0, 3]
    assert dep_d2["last_scan_day"] == 1
    assert dep_d2["packages"] == [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]

    dep_d3 = client.get("/deployments/d1?as_of=3", headers=auth("tok-ops")).json()["deployment"]
    assert dep_d3["criticality"] == 5
    assert dep_d3["windows"] == [2, 5]
    assert dep_d3["last_scan_day"] == 3
    assert dep_d3["packages"] == [
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
    ]

    dep_d2_9 = client.get("/deployments/d2?as_of=9", headers=auth("tok-t2")).json()["deployment"]
    assert dep_d2_9["last_scan_day"] == 9
    assert dep_d2_9["packages"] == [{"ecosystem": "plain", "package": "core", "version": "2.0.0"}]

    # ---- Verify GET /exposures?as_of=d ----
    assert client.get("/exposures?as_of=0", headers=auth("tok-ops")).json() == {
        "exposures": [],
        "has_more": False,
    }

    e_d1 = client.get("/exposures?as_of=1", headers=auth("tok-ops")).json()["exposures"]
    assert e_d1 == [
        {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "version": "1.0.0",
            "via": ["libz"],
            "opened_day": 1,
            "fix_by": 8,
            "exploited": False,
            "overdue": False,
            "accepted_until": None,
        }
    ]

    e_d4 = client.get("/exposures?as_of=4", headers=auth("tok-ops")).json()["exposures"]
    assert e_d4[0]["version"] == "1.1.0"
    assert e_d4[0]["via"] == ["api"]
    assert e_d4[0]["exploited"] is False
    assert e_d4[0]["overdue"] is False

    e_d5 = client.get("/exposures?as_of=5", headers=auth("tok-ops")).json()["exposures"]
    assert e_d5[0]["exploited"] is True
    assert e_d5[0]["overdue"] is False

    # Day 9: A1 is exploited AND overdue; A2 opened+closed same day so NOT present!
    e_d9 = client.get("/exposures?as_of=9", headers=auth("tok-ops")).json()["exposures"]
    assert len(e_d9) == 1
    assert e_d9[0]["advisory_id"] == "A1"
    assert e_d9[0]["exploited"] is True
    assert e_d9[0]["overdue"] is True

    # Day 10: A1 was closed and reopened -> new opened_day=10, fix_by=17, NOT overdue, via=["libz"]
    e_d10 = client.get("/exposures?as_of=10", headers=auth("tok-ops")).json()["exposures"]
    assert len(e_d10) == 1
    assert e_d10[0]["opened_day"] == 10
    assert e_d10[0]["fix_by"] == 17
    assert e_d10[0]["version"] == "1.0.0"
    assert e_d10[0]["via"] == ["libz"]
    assert e_d10[0]["exploited"] is True
    assert e_d10[0]["overdue"] is False

    # Day 12: closed
    assert client.get("/exposures?as_of=12", headers=auth("tok-ops")).json() == {
        "exposures": [],
        "has_more": False,
    }

    # Ecosystem + team filter + pagination with as_of
    assert client.get("/exposures?as_of=9&ecosystem=plain", headers=auth("tok-ops")).json() == {
        "exposures": [],
        "has_more": False,
    }
    assert len(client.get("/exposures?as_of=9&ecosystem=wren", headers=auth("tok-t1")).json()["exposures"]) == 1
    assert client.get("/exposures?as_of=9", headers=auth("tok-t2")).json() == {
        "exposures": [],
        "has_more": False,
    }

    # ---- Verify GET /summary?as_of=d (weights across criticality, exploited, overdue) ----
    assert client.get("/summary?as_of=0", headers=auth("tok-ops")).json() == {
        "day": 0,
        "open_exposures": 0,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 0,
    }
    # Day 1: crit=3, sev=95 -> risk=285
    assert client.get("/summary?as_of=1", headers=auth("tok-ops")).json() == {
        "day": 1,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 3 * 95,
    }
    # Day 3: crit=5, sev=95 -> risk=475
    assert client.get("/summary?as_of=3", headers=auth("tok-ops")).json() == {
        "day": 3,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 5 * 95,
    }
    # Day 5: crit=5, sev=95, exploited -> risk=4750
    assert client.get("/summary?as_of=5", headers=auth("tok-ops")).json() == {
        "day": 5,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 1,
        "risk": 5 * 95 * 10,
    }
    # Day 9: crit=5, sev=95, exploited & overdue -> risk=23750 (repeat call hits cache!)
    expected_d9 = {
        "day": 9,
        "open_exposures": 1,
        "overdue": 1,
        "exploited_open": 1,
        "risk": 5 * 95 * 10 * 5,
    }
    assert client.get("/summary?as_of=9", headers=auth("tok-ops")).json() == expected_d9
    assert client.get("/summary?as_of=9", headers=auth("tok-ops")).json() == expected_d9
    # Day 10: reopened (not overdue, exploited) -> risk=4750
    assert client.get("/summary?as_of=10", headers=auth("tok-ops")).json() == {
        "day": 10,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 1,
        "risk": 5 * 95 * 10,
    }
    # Day 12: 0 open
    assert client.get("/summary?as_of=12", headers=auth("tok-ops")).json() == {
        "day": 12,
        "open_exposures": 0,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 0,
    }


def test_as_of_validation_and_check_order(client: TestClient) -> None:
    assert (
        client.post(
            "/releases",
            headers=auth("tok-feed", "r1"),
            json={"package": "libz", "version": "1.0.0", "day": 5},
        ).status_code
        == 201
    )

    for bad_as_of in ["-1", "6", "abc", "1.5", "+1", "", " 2"]:
        for path in [
            f"/exposures?as_of={bad_as_of}",
            f"/summary?as_of={bad_as_of}",
            f"/deployments/d1?as_of={bad_as_of}",
        ]:
            r = client.get(path, headers=auth("tok-ops"))
            assert r.status_code == 422, f"{path} expected 422, got {r.status_code}"
            assert r.json()["error"]["code"] == "validation_failed"

    # Duplicate as_of and unknown params -> 422
    assert client.get("/summary?as_of=1&as_of=2", headers=auth("tok-ops")).status_code == 422
    assert client.get("/summary?foo=1", headers=auth("tok-ops")).status_code == 422
    assert client.get("/deployments/d1?foo=1", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?as_of=1&as_of=1", headers=auth("tok-ops")).status_code == 422

    # Check order on GET /exposures: as_of checked BEFORE deployment_id 404
    r_exp = client.get(
        "/exposures?as_of=999&deployment_id=nonexistent",
        headers=auth("tok-ops"),
    )
    assert r_exp.status_code == 422
    assert r_exp.json()["error"]["code"] == "validation_failed"

    # Check order on GET /deployments/{id}: path existence/ownership (404) checked BEFORE as_of (422)
    assert client.get("/deployments/nonexistent?as_of=999", headers=auth("tok-ops")).status_code == 404
    assert client.get("/deployments/d2?as_of=999", headers=auth("tok-t1")).status_code == 404

    # Auth/role checked before as_of
    assert client.get("/summary?as_of=999").status_code == 401
    assert client.get("/summary?as_of=999", headers=auth("tok-t1")).status_code == 403


def test_stage2_import_upgrade_floor_and_stage3_crash_recovery(tmp_path: Path) -> None:
    """Import a Stage-2 export doc, enforce min_as_of_day floor, preserve idempotency, and survive restart."""
    db_file = str(tmp_path / "upgrade_s3.db")

    stage2_state = {
        "highest_accepted_day": 12,
        "teams": ["t1"],
        "active_tokens": {
            "feed": "tok-feed",
            "ops": "tok-ops",
            "scanner": "tok-scanner",
            "team:t1": "tok-t1",
        },
        "used_tokens": ["tok-feed", "tok-ops", "tok-scanner", "tok-t1"],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 4,
                "windows": [0, 3],
                "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
                "last_scan_day": 7,
            }
        ],
        "releases": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 2},
        ],
        "yanks": [],
        "advisories": [
            {
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 500,
                "published_day": 8,
                "exploited_day": None,
            }
        ],
        "exposures": [
            {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 8,
                "fix_by": 15,
            }
        ],
        "freezes": [],
        "plans": [],
        "idempotency": [
            {
                "caller_id": "feed",
                "key": "pre-s2-rel",
                "method": "POST",
                "path": "/releases",
                "body_canonical": canonical_json(
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}
                ),
                "status_code": 201,
                "response_json": json.dumps(
                    {"release": {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}},
                    separators=(",", ":"),
                ),
            }
        ],
    }
    stage2_checksum = hashlib.sha256(
        ("exposure-stage2-state-v1:" + canonical_json(stage2_state)).encode("utf-8")
    ).hexdigest()
    stage2_doc = {
        "format": "exposure-stage2-state-v1",
        "version": 1,
        "checksum": stage2_checksum,
        "state": stage2_state,
    }

    app1 = create_app(db_path=db_file)
    with TestClient(app1) as c1:
        assert c1.post("/_test/import", json=stage2_doc).status_code == 204

        # Pre-export idempotency response repeated verbatim (no "requires" field!)
        replay = c1.post(
            "/releases",
            headers=auth("tok-feed", "pre-s2-rel"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
        )
        assert replay.status_code == 201
        assert replay.json() == {
            "release": {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}
        }

        # as_of < 12 -> 422 validation_failed on all three endpoints
        assert c1.get("/exposures?as_of=11", headers=auth("tok-ops")).status_code == 422
        assert c1.get("/summary?as_of=11", headers=auth("tok-ops")).status_code == 422
        assert c1.get("/deployments/d1?as_of=11", headers=auth("tok-ops")).status_code == 422
        assert c1.get("/summary?as_of=0", headers=auth("tok-ops")).status_code == 422

        # as_of == 12 works and shows imported state (last_scan_day=7, via=["libz"])
        d12 = c1.get("/deployments/d1?as_of=12", headers=auth("tok-ops")).json()["deployment"]
        assert d12["last_scan_day"] == 7
        e12 = c1.get("/exposures?as_of=12", headers=auth("tok-ops")).json()["exposures"]
        assert len(e12) == 1
        assert e12[0]["via"] == ["libz"]
        s12 = c1.get("/summary?as_of=12", headers=auth("tok-ops")).json()
        assert s12 == {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 380}

        # Quarter continues on day 14: new release with requires + scan + settings change
        assert (
            c1.post(
                "/releases",
                headers=auth("tok-feed", "rel-app"),
                json={
                    "ecosystem": "wren",
                    "package": "app",
                    "version": "1.0.0",
                    "day": 14,
                    "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
                },
            ).status_code
            == 201
        )
        assert (
            c1.post(
                "/deployments/d1/changes",
                headers=auth("tok-ops", "ch-14"),
                json={"day": 14, "criticality": 5},
            ).status_code
            == 200
        )
        assert (
            c1.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-14"),
                json={
                    "day": 14,
                    "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )

        # Export Stage-4 state before simulated crash
        exported_s3 = c1.get("/_test/export").json()
        assert exported_s3["format"] == "exposure-stage4-state-v1"
        assert exported_s3["state"]["min_as_of_day"] == 12

    # Simulated crash recovery from SQLite WAL + journal replay
    app2 = create_app(db_path=db_file)
    with TestClient(app2) as c2:
        # Floor min_as_of_day=12 still enforced after restart
        assert c2.get("/summary?as_of=11", headers=auth("tok-ops")).status_code == 422
        assert c2.get("/summary?as_of=12", headers=auth("tok-ops")).json() == {
            "day": 12,
            "open_exposures": 1,
            "overdue": 0,
            "exploited_open": 0,
            "risk": 380,
        }
        assert c2.get("/summary?as_of=14", headers=auth("tok-ops")).json() == {
            "day": 14,
            "open_exposures": 1,
            "overdue": 0,
            "exploited_open": 0,
            "risk": 475,
        }
        assert c2.get("/exposures?as_of=12", headers=auth("tok-ops")).json()["exposures"][0]["via"] == ["libz"]
        assert c2.get("/exposures?as_of=14", headers=auth("tok-ops")).json()["exposures"][0]["via"] == ["app"]
        assert c2.get("/deployments/d1?as_of=12", headers=auth("tok-ops")).json()["deployment"]["criticality"] == 4
        assert c2.get("/deployments/d1?as_of=14", headers=auth("tok-ops")).json()["deployment"]["criticality"] == 5

        # Reset + Stage-3 re-import restores exact history and min_as_of_day=12
        assert c2.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert c2.get("/summary?as_of=0", headers=auth("tok-ops")).status_code == 200
        assert c2.post("/_test/import", json=exported_s3).status_code == 204
        assert c2.get("/summary?as_of=11", headers=auth("tok-ops")).status_code == 422
        assert c2.get("/exposures?as_of=12", headers=auth("tok-ops")).json()["exposures"][0]["via"] == ["libz"]
        assert c2.get("/exposures?as_of=14", headers=auth("tok-ops")).json()["exposures"][0]["via"] == ["app"]


def test_stage3_concurrent_as_of_and_mutations(client: TestClient) -> None:
    """Exercise 30 concurrent reads/writes across `as_of` and live endpoints without races."""
    for i in range(5):
        assert (
            client.post(
                "/releases",
                headers=auth("tok-feed", f"cr-{i}"),
                json={"package": "libz", "version": f"1.{i}.0", "day": i},
            ).status_code
            == 201
        )
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "cs-4"),
            json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "ca-4"),
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.4.0"}],
                "severity": 70,
                "likelihood": 300,
                "day": 4,
            },
        ).status_code
        == 201
    )

    def worker(idx: int) -> int:
        if idx % 3 == 0:
            r = client.get(f"/summary?as_of={idx % 5}", headers=auth("tok-ops"))
            return r.status_code
        if idx % 3 == 1:
            r = client.get(f"/exposures?as_of={idx % 5}", headers=auth("tok-ops"))
            return r.status_code
        r = client.get(f"/deployments/d1?as_of={idx % 5}", headers=auth("tok-t1"))
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
        codes = list(pool.map(worker, range(30)))
    assert all(code == 200 for code in codes)



def test_stage3_multi_walk_unlock_and_depth3_chain_bundle(tmp_path: Path) -> None:
    """Verify walk-1 upgrade unlocking walk-2 single upgrade AND depth-3 transitive bundle."""
    app = create_app(db_path=str(tmp_path / "walk_chain.db"))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204

        def rel(k: str, pkg: str, ver: str, reqs: list[dict[str, Any]] | None = None) -> None:
            body: dict[str, Any] = {"ecosystem": "plain", "package": pkg, "version": ver, "day": 0}
            if reqs is not None:
                body["requires"] = reqs
            assert c.post("/releases", headers=auth("tok-feed", k), json=body).status_code == 201

        # Case 1: Multi-walk unlock on d1:
        # libz (higher weight) is blocked by api@1.0.0 (<1.1.0).
        # api (lower weight) ALSO has an advisory and can upgrade singly to api@2.0.0 (requires libz >= 1.0.0).
        # Walk 1 skips libz, upgrades api->2.0.0; Walk 2 now upgrades libz->1.1.0 singly!
        rel("l1", "libz", "1.0.0")
        rel("l2", "libz", "1.1.0")
        rel("a1", "api", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.1.0"}}])
        rel("a2", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}])

        # Case 2: Depth-3 chain on d2: c->b->a all must move from 1.0.0 to 2.0.0 together
        rel("ca1", "pa", "1.0.0")
        rel("ca2", "pa", "2.0.0")
        rel("cb1", "pb", "1.0.0", [{"package": "pa", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        rel("cb2", "pb", "2.0.0", [{"package": "pa", "range": {"introduced": "2.0.0", "fixed": None}}])
        rel("cc1", "pc", "1.0.0", [{"package": "pb", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        rel("cc2", "pc", "2.0.0", [{"package": "pb", "range": {"introduced": "2.0.0", "fixed": None}}])

        assert (
            c.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc1"),
                json={
                    "day": 0,
                    "packages": [
                        {"package": "libz", "version": "1.0.0"},
                        {"package": "api", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )
        assert (
            c.post(
                "/deployments/d2/scans",
                headers=auth("tok-scanner", "sc2"),
                json={
                    "day": 0,
                    "packages": [
                        {"package": "pa", "version": "1.0.0"},
                        {"package": "pb", "version": "1.0.0"},
                        {"package": "pc", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )

        # Higher severity on libz, lower on api
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv1"),
                json={
                    "advisory_id": "A-libz",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 500,
                    "day": 0,
                },
            ).status_code
            == 201
        )
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv2"),
                json={
                    "advisory_id": "A-api",
                    "package": "api",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            ).status_code
            == 201
        )
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "adv3"),
                json={
                    "advisory_id": "A-pa",
                    "package": "pa",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 90,
                    "likelihood": 500,
                    "day": 0,
                },
            ).status_code
            == 201
        )

        # Day 0: d1 in window [0, 3] -> multi-walk upgrades api then libz
        p0 = c.post("/plans", headers=auth("tok-ops", "p0"), json={"day": 0, "slots": 2})
        assert p0.status_code == 201
        assert {(u["package"], u["version"]) for u in p0.json()["plan"]["upgrades"]} == {
            ("api", "2.0.0"),
            ("libz", "1.1.0"),
        }

        # Day 1: d2 in window [1, 4] -> depth-3 chain bundle needs 3 slots
        p1 = c.post("/plans", headers=auth("tok-ops", "p1"), json={"day": 1, "slots": 2})
        assert p1.json()["plan"]["upgrades"] == []
        p4 = c.post("/plans", headers=auth("tok-ops", "p4"), json={"day": 4, "slots": 3})
        assert {(u["package"], u["version"]) for u in p4.json()["plan"]["upgrades"]} == {
            ("pa", "2.0.0"),
            ("pb", "2.0.0"),
            ("pc", "2.0.0"),
        }


def test_as_of_exposures_pagination_and_stage1_import_floor(client: TestClient) -> None:
    for pkg in ("a", "b"):
        assert (
            client.post(
                "/releases",
                headers=auth("tok-feed", f"r-{pkg}"),
                json={"package": pkg, "version": "1.0.0", "day": 1},
            ).status_code
            == 201
        )
    for dep_id in ("d1", "d2"):
        assert (
            client.post(
                f"/deployments/{dep_id}/scans",
                headers=auth("tok-scanner", f"s-{dep_id}"),
                json={
                    "day": 1,
                    "packages": [
                        {"package": "a", "version": "1.0.0"},
                        {"package": "b", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )
    for adv_id, pkg in [("A1", "a"), ("A2", "b")]:
        assert (
            client.post(
                "/advisories",
                headers=auth("tok-feed", f"adv-{adv_id}"),
                json={
                    "advisory_id": adv_id,
                    "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 1,
                },
            ).status_code
            == 201
        )
    # Advance to day 2 closing all exposures on d1 and d2
    for dep_id in ("d1", "d2"):
        assert (
            client.post(
                f"/deployments/{dep_id}/scans",
                headers=auth("tok-scanner", f"s2-{dep_id}"),
                json={"day": 2, "packages": []},
            ).status_code
            == 200
        )

    # Paginate as_of=1 one item at a time -> 4 pages in exact (dep_id, adv_id) order
    collected: list[tuple[str, str]] = []
    after: str | None = None
    while True:
        url = "/exposures?as_of=1&limit=1"
        if after is not None:
            url += f"&after={after}"
        page = client.get(url, headers=auth("tok-ops")).json()
        assert len(page["exposures"]) == 1
        item = page["exposures"][0]
        collected.append((item["deployment_id"], item["advisory_id"]))
        after = f"{item['deployment_id']}/{item['advisory_id']}"
        if not page["has_more"]:
            break
    assert collected == [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")]

    # Stage-1 import also enforces min_as_of_day = highest_accepted_day
    s1_state = {
        "highest_accepted_day": 6,
        "teams": ["t1"],
        "active_tokens": {
            "feed": "tok-feed",
            "ops": "tok-ops",
            "scanner": "tok-scanner",
            "team:t1": "tok-t1",
        },
        "used_tokens": ["tok-feed", "tok-ops", "tok-scanner", "tok-t1"],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 2,
                "windows": [0],
                "packages": [{"package": "libz", "version": "1.0.0"}],
                "last_scan_day": 4,
            }
        ],
        "releases": [{"package": "libz", "version": "1.0.0", "day": 1}],
        "advisories": [],
        "exposures": [],
        "plans": [],
        "idempotency": [],
    }
    s1_checksum = hashlib.sha256(
        ("exposure-stage1-state-v1:" + canonical_json(s1_state)).encode("utf-8")
    ).hexdigest()
    s1_doc = {
        "format": "exposure-stage1-state-v1",
        "version": 1,
        "checksum": s1_checksum,
        "state": s1_state,
    }
    assert client.post("/_test/import", json=s1_doc).status_code == 204
    assert client.get("/summary?as_of=5", headers=auth("tok-ops")).status_code == 422
    assert client.get("/summary?as_of=6", headers=auth("tok-ops")).status_code == 200
    assert client.get("/deployments/d1?as_of=6", headers=auth("tok-ops")).json()["deployment"][
        "last_scan_day"
    ] == 4



# ===========================================================================
# Stage-4 Tests: Amendments, Withdrawals, Late Exploits, Late Scans,
# Reading What Was Known, Accepted Risk, Failed Upgrades, Stage-3 Import,
# Crash Recovery, Concurrency, and Scale/Latency
# ===========================================================================


def _seed_basic_stage4(c: TestClient) -> None:
    """Seed releases for plain/liba 1.0.0, 1.2.0, 1.3.0, 2.0.0 and wren/libb 1.0.0, 2.0.0 on day 0."""
    for idx, (eco, pkg, ver) in enumerate(
        [
            ("plain", "liba", "1.0.0"),
            ("plain", "liba", "1.2.0"),
            ("plain", "liba", "1.3.0"),
            ("plain", "liba", "2.0.0"),
            ("wren", "libb", "1.0.0"),
            ("wren", "libb", "2.0.0"),
        ],
        start=1,
    ):
        r = c.post(
            "/releases",
            headers=auth("tok-feed", f"seed-rel-{idx}"),
            json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
        )
        assert r.status_code == 201


def test_amendments_withdrawals_and_dynamic_fix_by(client: TestClient) -> None:
    _seed_basic_stage4(client)

    # Scan d1 with liba@1.2.0 on day 2
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-1"),
            json={"day": 2, "packages": [{"package": "liba", "version": "1.2.0"}]},
        ).status_code
        == 200
    )

    # Publish A1 covering [1.0.0, 1.2.0) severity 50 on day 5 -> does NOT match 1.2.0
    r_adv = client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-1"),
        json={
            "advisory_id": "A1",
            "package": "liba",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 50,
            "likelihood": 200,
            "day": 5,
        },
    )
    assert r_adv.status_code == 201
    adv_body = r_adv.json()["advisory"]
    assert adv_body["amended_day"] is None
    assert adv_body["withdrawn_day"] is None
    assert client.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []

    # Validation checks on amendment endpoint
    # 401/403/404/422 check order
    assert (
        client.post("/advisories/A1/amendments", json={"day": 6, "severity": 80}).status_code == 401
    )
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-ops", "am-forb"),
            json={"day": 6, "severity": 80},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/advisories/NOPE/amendments",
            headers=auth("tok-feed", "am-404"),
            json={"day": 6, "severity": 80},
        ).status_code
        == 404
    )
    # Missing ranges & severity -> 422
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-empty"),
            json={"day": 6},
        ).status_code
        == 422
    )
    # Extra field -> 422
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-extra"),
            json={"day": 6, "severity": 80, "likelihood": 100},
        ).status_code
        == 422
    )
    # Invalid range (introduced >= fixed) -> 422
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-badrng"),
            json={"day": 6, "ranges": [{"introduced": "1.3.0", "fixed": "1.2.0"}]},
        ).status_code
        == 422
    )
    # Stale time -> 409 stale_time (and idempotent refusal)
    r_stale = client.post(
        "/advisories/A1/amendments",
        headers=auth("tok-feed", "am-stale"),
        json={"day": 4, "severity": 80},
    )
    assert r_stale.status_code == 409
    assert r_stale.json()["error"]["code"] == "stale_time"
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-stale"),
            json={"day": 4, "severity": 80},
        ).status_code
        == 409
    )

    # Day 10: Amend A1 ranges to [1.0.0, 1.3.0) (severity stays 50 -> +90 days) -> OPENS (d1, A1)
    r_am1 = client.post(
        "/advisories/A1/amendments",
        headers=auth("tok-feed", "am-1"),
        json={"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}]},
    )
    assert r_am1.status_code == 200
    assert r_am1.json()["advisory"]["amended_day"] == 10
    assert r_am1.json()["advisory"]["severity"] == 50
    assert r_am1.json()["advisory"]["withdrawn_day"] is None
    # Idempotency replay
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-1"),
            json={"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}]},
        ).json()
        == r_am1.json()
    )
    # Reuse with different body -> 409 idempotency_key_reuse
    assert (
        client.post(
            "/advisories/A1/amendments",
            headers=auth("tok-feed", "am-1"),
            json={"day": 10, "severity": 95},
        ).json()["error"]["code"]
        == "idempotency_key_reuse"
    )

    exps_d10 = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert len(exps_d10) == 1
    assert exps_d10[0]["opened_day"] == 10
    assert exps_d10[0]["fix_by"] == 100  # 10 + 90
    assert exps_d10[0]["overdue"] is False

    # Day 20: Amend severity to 95 (+7 days -> fix_by moves to 17 -> NOW OVERDUE on day 20!)
    r_am2 = client.post(
        "/advisories/A1/amendments",
        headers=auth("tok-feed", "am-2"),
        json={"day": 20, "severity": 95},
    )
    assert r_am2.status_code == 200
    assert r_am2.json()["advisory"]["amended_day"] == 20
    assert r_am2.json()["advisory"]["severity"] == 95

    exps_d20 = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert len(exps_d20) == 1
    assert exps_d20[0]["opened_day"] == 10
    assert exps_d20[0]["fix_by"] == 17  # dynamic Rule 5!
    assert exps_d20[0]["overdue"] is True

    # Historical as_of=15 STILL uses day-15 severity (50 -> fix_by=100, not overdue)!
    exps_asof15 = client.get("/exposures?as_of=15", headers=auth("tok-ops")).json()["exposures"]
    assert len(exps_asof15) == 1
    assert exps_asof15[0]["fix_by"] == 100
    assert exps_asof15[0]["overdue"] is False
    # Historical as_of=9 has no exposure (opened on day 10 by amendment)
    assert client.get("/exposures?as_of=9", headers=auth("tok-ops")).json()["exposures"] == []

    # Summary at as_of=15 uses severity 50, not overdue: 3 * 50 = 150
    assert client.get("/summary?as_of=15", headers=auth("tok-ops")).json() == {
        "day": 15,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 150,
    }
    # Summary live (day 20) uses severity 95, overdue (5x): 3 * 95 * 5 = 1425
    assert client.get("/summary", headers=auth("tok-ops")).json() == {
        "day": 20,
        "open_exposures": 1,
        "overdue": 1,
        "exploited_open": 0,
        "risk": 1425,
    }

    # Day 22: Withdraw A1 -> closes exposure, future scans don't match, further mutations -> 409 withdrawn
    assert (
        client.post(
            "/advisories/A1/withdrawal",
            headers=auth("tok-feed", "wd-bad"),
            json={"day": 22, "extra": 1},
        ).status_code
        == 422
    )
    r_wd = client.post(
        "/advisories/A1/withdrawal",
        headers=auth("tok-feed", "wd-1"),
        json={"day": 22},
    )
    assert r_wd.status_code == 200
    assert r_wd.json()["advisory"]["withdrawn_day"] == 22
    assert r_wd.json()["advisory"]["amended_day"] == 20
    assert client.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []
    assert client.get("/summary", headers=auth("tok-ops")).json()["open_exposures"] == 0
    # Historical as_of=21 still shows exposure
    assert len(client.get("/exposures?as_of=21", headers=auth("tok-ops")).json()["exposures"]) == 1
    # GET /advisories/A1 reflects amended_day and withdrawn_day
    got_adv = client.get("/advisories/A1", headers=auth("tok-ops")).json()["advisory"]
    assert got_adv["amended_day"] == 20
    assert got_adv["withdrawn_day"] == 22

    # Amending, withdrawing, or flagging a withdrawn advisory -> 409 withdrawn
    for path, body, key in [
        ("/advisories/A1/amendments", {"day": 22, "severity": 10}, "after-wd-am"),
        ("/advisories/A1/withdrawal", {"day": 22}, "after-wd-wd"),
        ("/advisories/A1/exploited", {"day": 22}, "after-wd-ex"),
    ]:
        r = client.post(path, headers=auth("tok-feed", key), json=body)
        assert r.status_code == 409
        assert r.json()["error"]["code"] == "withdrawn"

    # Scanning d2 with vulnerable version liba@1.0.0 after withdrawal creates NO exposure
    assert (
        client.post(
            "/deployments/d2/scans",
            headers=auth("tok-scanner", "sc-d2"),
            json={"day": 23, "packages": [{"package": "liba", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert client.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []


def test_exploits_found_late_and_known_queries(client: TestClient) -> None:
    _seed_basic_stage4(client)

    # Day 5: scan d1 with liba@1.0.0, publish A1 on day 10
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-1"),
            json={"day": 5, "packages": [{"package": "liba", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 10,
            },
        ).status_code
        == 201
    )

    # Advance to day 20 and warm summary_cache for day 15 (not exploited yet)
    assert (
        client.post(
            "/releases",
            headers=auth("tok-feed", "rel-20"),
            json={"package": "liba", "version": "3.0.0", "day": 20},
        ).status_code
        == 201
    )
    s15_before = client.get("/summary?as_of=15", headers=auth("tok-ops")).json()
    assert s15_before == {
        "day": 15,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 150,
    }

    # Validation errors on `since`
    for bad_body in [
        {"day": 20, "since": -1},
        {"day": 20, "since": 21},
        {"day": 20, "since": None},
        {"day": 20, "since": True},
        {"day": 20, "since": "12"},
    ]:
        r = client.post(
            "/advisories/A1/exploited",
            headers=auth("tok-feed", f"bad-{bad_body['since']}"),
            json=bad_body,
        )
        assert r.status_code == 422

    # since < published_day (10) -> 409 before_publication
    r_bp = client.post(
        "/advisories/A1/exploited",
        headers=auth("tok-feed", "ex-bp"),
        json={"day": 20, "since": 9},
    )
    assert r_bp.status_code == 409
    assert r_bp.json()["error"]["code"] == "before_publication"

    # Flag exploited on day 25 with since=14
    r_ex = client.post(
        "/advisories/A1/exploited",
        headers=auth("tok-feed", "ex-ok"),
        json={"day": 25, "since": 14},
    )
    assert r_ex.status_code == 200
    assert r_ex.json()["advisory"]["exploited_day"] == 14

    # Flagging again -> 409 already_exploited (even if since < published_day!)
    r_dup = client.post(
        "/advisories/A1/exploited",
        headers=auth("tok-feed", "ex-dup"),
        json={"day": 25, "since": 5},
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["error"]["code"] == "already_exploited"

    # Now check as_of=13 (before since=14): not exploited
    assert client.get("/summary?as_of=13", headers=auth("tok-ops")).json()["exploited_open"] == 0
    # Check as_of=15 (now, cache MUST have been invalidated!): exploited!
    s15_now = client.get("/summary?as_of=15", headers=auth("tok-ops")).json()
    assert s15_now == {
        "day": 15,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 1,
        "risk": 1500,
    }
    assert (
        client.get("/exposures?as_of=15", headers=auth("tok-ops")).json()["exposures"][0][
            "exploited"
        ]
        is True
    )

    # Check as_of=15&known=24 (before day 25 flag): NOT exploited!
    s15_k24 = client.get("/summary?as_of=15&known=24", headers=auth("tok-ops")).json()
    assert s15_k24 == {
        "day": 15,
        "open_exposures": 1,
        "overdue": 0,
        "exploited_open": 0,
        "risk": 150,
    }
    assert (
        client.get("/exposures?as_of=15&known=24", headers=auth("tok-ops")).json()["exposures"][0][
            "exploited"
        ]
        is False
    )

    # Check as_of=15&known=25 (at/after day 25 flag): exploited!
    assert (
        client.get("/summary?as_of=15&known=25", headers=auth("tok-ops")).json() == s15_now
    )
    assert (
        client.get("/exposures?as_of=15&known=25", headers=auth("tok-ops")).json()["exposures"][0][
            "exploited"
        ]
        is True
    )


def test_late_scans_moment_ordering_and_known_projections(client: TestClient) -> None:
    _seed_basic_stage4(client)

    # Day 5: publish A1 covering [1.0.0, 2.0.0), severity 90 (+7d)
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 5,
            },
        ).status_code
        == 201
    )

    # Day 10: scan d1 running liba@1.2.0 -> opens (d1, A1) on day 10, fix_by=17
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-10"),
            json={"day": 10, "packages": [{"package": "liba", "version": "1.2.0"}]},
        ).status_code
        == 200
    )

    # Day 18: advance clock (e.g. scan d2 empty) -> warm summary_cache for days 7..17
    assert (
        client.post(
            "/deployments/d2/scans",
            headers=auth("tok-scanner", "sc-18"),
            json={"day": 18, "packages": []},
        ).status_code
        == 200
    )
    assert client.get("/summary?as_of=7", headers=auth("tok-ops")).json()["open_exposures"] == 0
    assert client.get("/summary?as_of=14", headers=auth("tok-ops")).json()["overdue"] == 0

    # Late scan 15 days old (day 3 < 18 - 14 = 4) -> 409 stale_time
    r_too_old = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-3"),
        json={"day": 3, "packages": [{"package": "liba", "version": "1.0.0"}]},
    )
    assert r_too_old.status_code == 409
    assert r_too_old.json()["error"]["code"] == "stale_time"

    # Late scan 14 days old (day 4 == 18 - 14) -> ACCEPTED!
    # Running liba@1.0.0 on day 4 -> A1 published on day 5 opens (d1, A1) on day 5 (NOT day 10!)
    # fix_by shifts from 17 to 5 + 7 = 12!
    r_late = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-4"),
        json={"day": 4, "packages": [{"package": "liba", "version": "1.0.0"}]},
    )
    assert r_late.status_code == 200
    # Response deployment MUST show latest state (day 10 scan: liba@1.2.0, last_scan_day=10)!
    dep_resp = r_late.json()["deployment"]
    assert dep_resp["last_scan_day"] == 10
    assert dep_resp["packages"] == [{"ecosystem": "plain", "package": "liba", "version": "1.2.0"}]

    # Live exposure now has opened_day=5, fix_by=12, version=1.2.0
    live_exps = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert len(live_exps) == 1
    assert live_exps[0]["opened_day"] == 5
    assert live_exps[0]["fix_by"] == 12
    assert live_exps[0]["version"] == "1.2.0"
    assert live_exps[0]["overdue"] is True

    # Historical as_of=7 (now): opened_day=5, version=1.0.0!
    e7_now = client.get("/exposures?as_of=7", headers=auth("tok-ops")).json()["exposures"]
    assert len(e7_now) == 1
    assert e7_now[0]["opened_day"] == 5
    assert e7_now[0]["version"] == "1.0.0"
    assert client.get("/summary?as_of=7", headers=auth("tok-ops")).json()["open_exposures"] == 1
    # Day 14 is now overdue (14 > 12)!
    assert client.get("/summary?as_of=14", headers=auth("tok-ops")).json()["overdue"] == 1

    # Deployment as_of=7 reflects late scan on day 4!
    dep7 = client.get("/deployments/d1?as_of=7", headers=auth("tok-ops")).json()["deployment"]
    assert dep7["last_scan_day"] == 4
    assert dep7["packages"] == [{"ecosystem": "plain", "package": "liba", "version": "1.0.0"}]
    # GET /deployments/{id} rejects `known` with 422!
    assert (
        client.get("/deployments/d1?as_of=7&known=10", headers=auth("tok-ops")).status_code == 422
    )

    # Reading what was known at end of day 17 (before day-18 late scan):
    assert client.get("/exposures?as_of=7&known=17", headers=auth("tok-ops")).json()["exposures"] == []
    assert client.get("/summary?as_of=7&known=17", headers=auth("tok-ops")).json()["open_exposures"] == 0
    e14_k17 = client.get("/exposures?as_of=14&known=17", headers=auth("tok-ops")).json()["exposures"]
    assert len(e14_k17) == 1
    assert e14_k17[0]["opened_day"] == 10
    assert e14_k17[0]["fix_by"] == 17
    assert e14_k17[0]["overdue"] is False
    assert client.get("/summary?as_of=14&known=17", headers=auth("tok-ops")).json()["overdue"] == 0

    # Now send an INTERMEDIATE late scan on day 8 with fixed version liba@2.0.0!
    # This splits the exposure: [5, 8) closed at 8, reopened at 10 (by day-10 scan)!
    r_split = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-8"),
        json={"day": 8, "packages": [{"package": "liba", "version": "2.0.0"}]},
    )
    assert r_split.status_code == 200
    assert r_split.json()["deployment"]["last_scan_day"] == 10

    # Live exposure is back to opened_day=10, fix_by=17!
    live2 = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert len(live2) == 1
    assert live2[0]["opened_day"] == 10
    assert live2[0]["fix_by"] == 17
    # Day 7 still open (opened_day=5), day 8 closed, day 10 open (opened_day=10)
    assert len(client.get("/exposures?as_of=7", headers=auth("tok-ops")).json()["exposures"]) == 1
    assert client.get("/exposures?as_of=8", headers=auth("tok-ops")).json()["exposures"] == []
    assert client.get("/exposures?as_of=10", headers=auth("tok-ops")).json()["exposures"][0][
        "opened_day"
    ] == 10

    # Validation checks on `known` parameter
    assert client.get("/exposures?known=10", headers=auth("tok-ops")).status_code == 422
    assert client.get("/summary?known=10", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?as_of=10&known=9", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?as_of=10&known=19", headers=auth("tok-ops")).status_code == 422
    assert client.get("/summary?as_of=10&known=abc", headers=auth("tok-ops")).status_code == 422
    # Check order: invalid `known` returns 422 before unknown `deployment_id` returns 404!
    assert (
        client.get(
            "/exposures?as_of=10&known=9&deployment_id=NOPE", headers=auth("tok-ops")
        ).status_code
        == 422
    )
    # Valid `known` with unknown `deployment_id` returns 404!
    assert (
        client.get(
            "/exposures?as_of=10&known=12&deployment_id=NOPE", headers=auth("tok-ops")
        ).status_code
        == 404
    )


def test_late_scan_before_withdrawal_and_same_day_ordering(client: TestClient) -> None:
    _seed_basic_stage4(client)

    # Day 5: publish A1; Day 10: withdraw A1
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "adv-1"),
            json={
                "advisory_id": "A1",
                "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 5,
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/advisories/A1/withdrawal",
            headers=auth("tok-feed", "wd-1"),
            json={"day": 10},
        ).status_code
        == 200
    )

    # Day 12: advance day
    assert (
        client.post(
            "/releases",
            headers=auth("tok-feed", "rel-12"),
            json={"package": "liba", "version": "3.0.0", "day": 12},
        ).status_code
        == 201
    )

    # Late scan for d1 on day 7 running vulnerable liba@1.0.0:
    # opens at day 7, closes at day 10 (withdrawal) -> NOT open live, OPEN on as_of=8!
    r_sc = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-7"),
        json={"day": 7, "packages": [{"package": "liba", "version": "1.0.0"}]},
    )
    assert r_sc.status_code == 200
    assert r_sc.json()["deployment"]["last_scan_day"] == 7
    assert client.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []
    e8 = client.get("/exposures?as_of=8", headers=auth("tok-ops")).json()["exposures"]
    assert len(e8) == 1
    assert e8[0]["opened_day"] == 7
    assert client.get("/exposures?as_of=10", headers=auth("tok-ops")).json()["exposures"] == []
    # At known=10 (before day-12 late scan), as_of=8 was empty!
    assert client.get("/exposures?as_of=8&known=10", headers=auth("tok-ops")).json()["exposures"] == []

    # Late scan on day 10 (same day as withdrawal, but higher seq!) -> A1 already withdrawn!
    assert (
        client.post(
            "/deployments/d2/scans",
            headers=auth("tok-scanner", "sc-d2-10"),
            json={"day": 10, "packages": [{"package": "liba", "version": "1.0.0"}]},
        ).status_code
        == 200
    )
    assert client.get("/exposures?as_of=10", headers=auth("tok-ops")).json()["exposures"] == []


def test_accepted_risk_api_summary_planning_and_failed_upgrades(client: TestClient) -> None:
    _seed_basic_stage4(client)

    # Day 0: scan d1 (team t1, windows [0,3], crit 3) with liba@1.0.0 and libb@1.0.0
    assert (
        client.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-0"),
            json={
                "day": 0,
                "packages": [
                    {"ecosystem": "plain", "package": "liba", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libb", "version": "1.0.0"},
                ],
            },
        ).status_code
        == 200
    )
    # Publish A1 (plain/liba, sev 95 -> fix_by=7) and A2 (wren/libb, sev 50 -> fix_by=90)
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "a1"),
            json={
                "advisory_id": "A1",
                "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 100,
                "day": 0,
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/advisories",
            headers=auth("tok-feed", "a2"),
            json={
                "advisory_id": "A2",
                "ecosystem": "wren",
                "package": "libb",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
        ).status_code
        == 201
    )
    # Flag A1 exploited on day 0
    assert (
        client.post(
            "/advisories/A1/exploited",
            headers=auth("tok-feed", "ex-a1"),
            json={"day": 0},
        ).status_code
        == 200
    )

    # Auth / role / validation / state checks on POST /acceptances
    assert (
        client.post(
            "/acceptances",
            headers=auth("tok-feed", "acc-forb"),
            json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/acceptances",
            headers=auth("tok-t1", "acc-baduntil"),
            json={"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 10},
        ).status_code
        == 422
    )
    # Team t2 trying to accept d1 (owned by t1) -> 404 not_found
    r_other = client.post(
        "/acceptances",
        headers=auth("tok-t2", "acc-other"),
        json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
    )
    assert r_other.status_code == 404
    assert r_other.json()["error"]["code"] == "not_found"
    # Unknown deployment -> 404 not_found
    assert (
        client.post(
            "/acceptances",
            headers=auth("tok-ops", "acc-nodep"),
            json={"deployment_id": "d999", "advisory_id": "NOPE", "until": 20, "day": 10},
        ).status_code
        == 404
    )
    # Non-exposed / unknown advisory -> 409 not_exposed
    r_ne = client.post(
        "/acceptances",
        headers=auth("tok-t1", "acc-ne"),
        json={"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 10},
    )
    assert r_ne.status_code == 409
    assert r_ne.json()["error"]["code"] == "not_exposed"

    # Team t1 accepts (d1, A1) on day 10 until day 14 (d1/A1 would be overdue since 10 > 7!)
    r_acc1 = client.post(
        "/acceptances",
        headers=auth("tok-t1", "acc-1"),
        json={"deployment_id": "d1", "advisory_id": "A1", "until": 14, "day": 10},
    )
    assert r_acc1.status_code == 201
    assert r_acc1.json() == {
        "acceptance": {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "from": 10,
            "until": 14,
        }
    }
    # Ops adds a second overlapping acceptance extending until 21 (max until = 21)
    r_acc2 = client.post(
        "/acceptances",
        headers=auth("tok-ops", "acc-2"),
        json={"deployment_id": "d1", "advisory_id": "A1", "until": 21, "day": 10},
    )
    assert r_acc2.status_code == 201

    # Check live exposures on day 10: A1 is accepted_until=21, overdue=False, exploited=True!
    exps10 = {
        e["advisory_id"]: e
        for e in client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    }
    assert exps10["A1"]["accepted_until"] == 21
    assert exps10["A1"]["overdue"] is False
    assert exps10["A1"]["exploited"] is True
    assert exps10["A2"]["accepted_until"] is None

    # Summary on day 10: open_exposures=2, exploited_open=1, overdue=0, risk=only A2 (3*50=150)!
    assert client.get("/summary", headers=auth("tok-ops")).json() == {
        "day": 10,
        "open_exposures": 2,
        "overdue": 0,
        "exploited_open": 1,
        "risk": 150,
    }

    # Historical as_of=9 (before acceptance): A1 IS overdue (9 > 7), accepted_until=None!
    exps9 = {
        e["advisory_id"]: e
        for e in client.get("/exposures?as_of=9", headers=auth("tok-ops")).json()["exposures"]
    }
    assert exps9["A1"]["accepted_until"] is None
    assert exps9["A1"]["overdue"] is True
    assert client.get("/summary?as_of=9", headers=auth("tok-ops")).json()["overdue"] == 1

    # Plan on day 10 (d1 in window 10%7==3, 1 slot): A1 is accepted so baseline_plan MUST pick A2 (libb) only!
    p10 = client.post("/plans", headers=auth("tok-ops", "p-10"), json={"day": 10, "slots": 5})
    assert p10.status_code == 201
    assert p10.json()["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "libb", "version": "2.0.0"}
    ]

    # Failed upgrade: team fails to upgrade libb; no scan changes running state.
    # On day 24 (d1 in window 24%7==3, AFTER acceptance until=21 expired!):
    # BOTH A1 (now unaccepted, overdue & exploited!) and A2 are still open and get planned!
    p24 = client.post("/plans", headers=auth("tok-ops", "p-24"), json={"day": 24, "slots": 5})
    assert p24.status_code == 201
    planned_pkgs = {(u["ecosystem"], u["package"]) for u in p24.json()["plan"]["upgrades"]}
    assert planned_pkgs == {("plain", "liba"), ("wren", "libb")}

    # Summary on day 24: A1 acceptance expired -> overdue=1, risk includes A1 (3*95*10*5=14250) + A2 (150) = 14400
    assert client.get("/summary", headers=auth("tok-ops")).json() == {
        "day": 24,
        "open_exposures": 2,
        "overdue": 1,
        "exploited_open": 1,
        "risk": 14400,
    }
    # Historical as_of=21 (last day of acceptance): A1 accepted_until=21, overdue=0
    assert client.get("/summary?as_of=21", headers=auth("tok-ops")).json()["overdue"] == 0
    # Historical as_of=22 (day after acceptance expired): A1 accepted_until=None, overdue=1
    assert client.get("/summary?as_of=22", headers=auth("tok-ops")).json()["overdue"] == 1


def test_stage3_import_upgrade_floors_and_stage4_roundtrip_crash_recovery(tmp_path: Path) -> None:
    """Import a checksummed Stage-3 document into Stage 4, enforce scan/known floors, and test crash recovery."""
    # Construct a valid Stage-3 export at highest_accepted_day=20, min_as_of_day=0
    pre_export_adv_resp = json.dumps(
        {
            "advisory": {
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 300,
                "published_day": 5,
                "exploited_day": None,
            }
        },
        separators=(",", ":"),
    )
    pre_export_adv_body = canonical_json(
        {
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80,
            "likelihood": 300,
            "day": 5,
        }
    )

    s3_state = {
        "highest_accepted_day": 20,
        "min_as_of_day": 0,
        "teams": ["t1"],
        "active_tokens": {
            "feed": "tok-feed",
            "ops": "tok-ops",
            "scanner": "tok-scanner",
            "team:t1": "tok-t1",
        },
        "used_tokens": ["tok-feed", "tok-ops", "tok-scanner", "tok-t1"],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 4,
                "windows": [0, 3],
                "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
                "last_scan_day": 10,
            }
        ],
        "releases": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1, "requires": []},
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1, "requires": []},
        ],
        "yanks": [],
        "advisories": [
            {
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 300,
                "published_day": 5,
                "exploited_day": None,
            }
        ],
        "exposures": [
            {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 10,
                "fix_by": 40,
            }
        ],
        "freezes": [],
        "plans": [],
        "idempotency": [
            {
                "caller_id": "feed",
                "key": "pre-s3-adv",
                "method": "POST",
                "path": "/advisories",
                "body_canonical": pre_export_adv_body,
                "status_code": 201,
                "response_json": pre_export_adv_resp,
            }
        ],
        "history": {
            "settings": {"d1": [[0, 4, [0, 3]]]},
            "scans": {"d1": [[10, 10, [["wren", "libz", "1.0.0"]]]]},
            "exposure_intervals": [["d1", "A1", [[10, 40, None, [[10, "1.0.0"]]]]]],
        },
    }
    s3_checksum = hashlib.sha256(
        ("exposure-stage3-state-v1:" + canonical_json(s3_state)).encode("utf-8")
    ).hexdigest()
    s3_doc = {
        "format": "exposure-stage3-state-v1",
        "version": 1,
        "checksum": s3_checksum,
        "state": s3_state,
    }

    db_file = str(tmp_path / "upgrade.db")
    app1 = create_app(db_path=db_file)
    with TestClient(app1) as c1:
        assert c1.post("/_test/import", json=s3_doc).status_code == 204

        # Stage-3 advisory now carries amended_day=None, withdrawn_day=None
        adv = c1.get("/advisories/A1", headers=auth("tok-ops")).json()["advisory"]
        assert adv["amended_day"] is None
        assert adv["withdrawn_day"] is None

        # Pre-export idempotency response repeated EXACTLY as it was (Stage-3 body verbatim!)
        replay = c1.post(
            "/advisories",
            headers=auth("tok-feed", "pre-s3-adv"),
            json={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 300,
                "day": 5,
            },
        )
        assert replay.status_code == 201
        assert replay.text == pre_export_adv_resp

        # Floor enforcement: scan dated before 20 -> 409 stale_time (even though 19 >= 20 - 14!)
        r_scan19 = c1.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "sc-19"),
            json={"day": 19, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        )
        assert r_scan19.status_code == 409
        assert r_scan19.json()["error"]["code"] == "stale_time"

        # Floor enforcement: known before 20 -> 422 validation_failed, known == 20 -> 200 OK!
        assert c1.get("/exposures?as_of=15&known=19", headers=auth("tok-ops")).status_code == 422
        assert c1.get("/summary?as_of=15&known=19", headers=auth("tok-ops")).status_code == 422
        assert c1.get("/summary?as_of=15&known=20", headers=auth("tok-ops")).status_code == 200

        # Advance to day 25, then send a late scan dated day 20 (allowed since 20 >= min_scan_day=20!)
        assert (
            c1.post(
                "/advisories/A1/exploited",
                headers=auth("tok-feed", "ex-25"),
                json={"day": 25, "since": 12},
            ).status_code
            == 200
        )
        assert (
            c1.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-20-late"),
                json={"day": 20, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
            ).status_code
            == 200
        )

        # Now live (day 25): closed; as_of=20 (now): closed; as_of=20&known=20: OPEN & NOT exploited!
        assert c1.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []
        assert c1.get("/exposures?as_of=20", headers=auth("tok-ops")).json()["exposures"] == []
        e20_k20 = c1.get("/exposures?as_of=20&known=20", headers=auth("tok-ops")).json()["exposures"]
        assert len(e20_k20) == 1
        assert e20_k20[0]["opened_day"] == 10
        assert e20_k20[0]["exploited"] is False
        # as_of=15 (now): open AND exploited (since=12); as_of=15&known=20: open & NOT exploited!
        assert (
            c1.get("/exposures?as_of=15", headers=auth("tok-ops")).json()["exposures"][0][
                "exploited"
            ]
            is True
        )
        assert (
            c1.get("/exposures?as_of=15&known=20", headers=auth("tok-ops")).json()["exposures"][0][
                "exploited"
            ]
            is False
        )

        exported_s4 = c1.get("/_test/export").json()
        assert exported_s4["format"] == "exposure-stage4-state-v1"
        summary_live = c1.get("/summary", headers=auth("tok-ops")).json()
        summary_asof15 = c1.get("/summary?as_of=15", headers=auth("tok-ops")).json()
        summary_asof20_k20 = c1.get("/summary?as_of=20&known=20", headers=auth("tok-ops")).json()

    # Simulated crash recovery from SQLite WAL + journal replay (including post-import late scan!)
    app2 = create_app(db_path=db_file)
    with TestClient(app2) as c2:
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_live
        assert c2.get("/summary?as_of=15", headers=auth("tok-ops")).json() == summary_asof15
        assert c2.get("/summary?as_of=20&known=20", headers=auth("tok-ops")).json() == summary_asof20_k20
        assert c2.get("/summary?as_of=15&known=19", headers=auth("tok-ops")).status_code == 422

    # Round-trip Stage-4 export into a fresh DB
    app3 = create_app(db_path=str(tmp_path / "roundtrip.db"))
    with TestClient(app3) as c3:
        assert c3.post("/_test/import", json=exported_s4).status_code == 204
        assert c3.get("/summary", headers=auth("tok-ops")).json() == summary_live
        assert c3.get("/summary?as_of=15", headers=auth("tok-ops")).json() == summary_asof15
        assert c3.get("/summary?as_of=20&known=20", headers=auth("tok-ops")).json() == summary_asof20_k20
        assert c3.get("/summary?as_of=15&known=19", headers=auth("tok-ops")).status_code == 422


def test_stage4_large_day_jump_and_concurrency(tmp_path: Path) -> None:
    """Verify O(1) day-jump cutoff handling (day=1000000) and 50-thread concurrency."""
    app = create_app(db_path=str(tmp_path / "conc4.db"))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        _seed_basic_stage4(c)
        assert (
            c.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "s0"),
                json={"day": 0, "packages": [{"package": "liba", "version": "1.0.0"}]},
            ).status_code
            == 200
        )
        assert (
            c.post(
                "/advisories",
                headers=auth("tok-feed", "a0"),
                json={
                    "advisory_id": "A1",
                    "package": "liba",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            ).status_code
            == 201
        )
        # Huge single-step jump to day 1_000_000 must stay instant (no O(day) loop!)
        assert (
            c.post(
                "/releases",
                headers=auth("tok-feed", "bigjump"),
                json={"package": "liba", "version": "9.0.0", "day": 1_000_000},
            ).status_code
            == 201
        )
        assert (
            c.get("/summary?as_of=500000&known=999999", headers=auth("tok-ops")).json()[
                "open_exposures"
            ]
            == 1
        )

        # Concurrent Stage-4 reads and mutations across 50 worker threads
        def _worker(i: int) -> int:
            if i % 4 == 0:
                return c.get(
                    "/exposures?as_of=500000&known=999999", headers=auth("tok-ops")
                ).status_code
            if i % 4 == 1:
                return c.get(
                    "/summary?as_of=500000&known=999999", headers=auth("tok-ops")
                ).status_code
            if i % 4 == 2:
                return c.post(
                    "/acceptances",
                    headers=auth("tok-ops", f"conc-acc-{i}"),
                    json={
                        "deployment_id": "d1",
                        "advisory_id": "A1",
                        "until": 1_000_000 + i,
                        "day": 1_000_000,
                    },
                ).status_code
            return c.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", f"conc-sc-{i}"),
                json={
                    "day": 999_990,
                    "packages": [{"package": "liba", "version": "1.0.0"}],
                },
            ).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            statuses = list(pool.map(_worker, range(50)))
        assert all(s in (200, 201) for s in statuses)


def test_stage4_crash_recovery_after_amendment_withdrawal_late_scan_acceptance(
    tmp_path: Path,
) -> None:
    """Verify full WAL journal replay when amendments, late scans, subsequent normal scans, and acceptances mix."""
    db_file = str(tmp_path / "crash_mix.db")
    app1 = create_app(db_path=db_file)
    with TestClient(app1) as c1:
        assert c1.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        _seed_basic_stage4(c1)

        # Day 2: publish A1 [1.0, 2.0) sev 50, A2 [1.0, 2.0) sev 80
        assert (
            c1.post(
                "/advisories",
                headers=auth("tok-feed", "a1"),
                json={
                    "advisory_id": "A1",
                    "package": "liba",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 2,
                },
            ).status_code
            == 201
        )
        assert (
            c1.post(
                "/advisories",
                headers=auth("tok-feed", "a2"),
                json={
                    "advisory_id": "A2",
                    "ecosystem": "wren",
                    "package": "libb",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 2,
                },
            ).status_code
            == 201
        )
        # Day 8: scan d1 with liba@1.0.0
        assert (
            c1.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-8"),
                json={"day": 8, "packages": [{"package": "liba", "version": "1.0.0"}]},
            ).status_code
            == 200
        )
        # Day 10: late scan d1 on day 4 with liba@1.0.0 (shifts A1 opened_day to 4!)
        assert (
            c1.post(
                "/releases",
                headers=auth("tok-feed", "r-10"),
                json={"package": "liba", "version": "4.0.0", "day": 10},
            ).status_code
            == 201
        )
        assert (
            c1.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-4-late"),
                json={"day": 4, "packages": [{"package": "liba", "version": "1.0.0"}]},
            ).status_code
            == 200
        )
        # Day 12: normal scan d1 adding libb@1.0.0
        assert (
            c1.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-12"),
                json={
                    "day": 12,
                    "packages": [
                        {"ecosystem": "plain", "package": "liba", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libb", "version": "1.0.0"},
                    ],
                },
            ).status_code
            == 200
        )
        # Day 12: amend A1 severity to 95 (+7d -> fix_by=11), accept A1 until 20, withdraw A2 on day 14
        assert (
            c1.post(
                "/advisories/A1/amendments",
                headers=auth("tok-feed", "am-12"),
                json={"day": 12, "severity": 95},
            ).status_code
            == 200
        )
        assert (
            c1.post(
                "/acceptances",
                headers=auth("tok-t1", "acc-12"),
                json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12},
            ).status_code
            == 201
        )
        assert (
            c1.post(
                "/advisories/A2/withdrawal",
                headers=auth("tok-feed", "wd-14"),
                json={"day": 14},
            ).status_code
            == 200
        )

        snap_live = c1.get("/exposures", headers=auth("tok-ops")).json()
        snap_sum_live = c1.get("/summary", headers=auth("tok-ops")).json()
        snap_d5 = c1.get("/exposures?as_of=5", headers=auth("tok-ops")).json()
        snap_d5_k9 = c1.get("/exposures?as_of=5&known=9", headers=auth("tok-ops")).json()
        snap_d13 = c1.get("/exposures?as_of=13", headers=auth("tok-ops")).json()

    # Reopen DB without export/import (pure journal replay!)
    app2 = create_app(db_path=db_file)
    with TestClient(app2) as c2:
        assert c2.get("/exposures", headers=auth("tok-ops")).json() == snap_live
        assert c2.get("/summary", headers=auth("tok-ops")).json() == snap_sum_live
        assert c2.get("/exposures?as_of=5", headers=auth("tok-ops")).json() == snap_d5
        assert c2.get("/exposures?as_of=5&known=9", headers=auth("tok-ops")).json() == snap_d5_k9
        assert c2.get("/exposures?as_of=13", headers=auth("tok-ops")).json() == snap_d13
