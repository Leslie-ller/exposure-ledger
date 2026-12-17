"""Stage-2 API, ecosystem version grammar, yank, freeze, slot, upgrade, and persistence tests."""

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
        "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}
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
        assert exported["format"] == "exposure-stage2-state-v1"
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
        "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 10}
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
        "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1}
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
