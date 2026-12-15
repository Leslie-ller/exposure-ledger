"""Core API, validation, persistence, idempotency, export/import, and concurrency tests."""

from __future__ import annotations

import concurrent.futures
import copy
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.models import VersionRange, parse_version, version_in_ranges
from app.server import create_app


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
        # Unknown route uses spec error shape
        r404 = c.get("/no-such-route")
        assert r404.status_code == 404
        assert r404.json()["error"]["code"] == "not_found"


def test_version_parsing_and_ranges() -> None:
    assert parse_version("0.0.0") == (0, 0, 0)
    assert parse_version("1.10.0") > parse_version("1.9.0")
    assert parse_version("999999999.0.1") == (999999999, 0, 1)

    for bad in [
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "1.0",
        "1.0.0.0",
        "1000000000.0.0",
        "1.0.0-rc1",
        "1.0.0\n",
        "-1.0.0",
    ]:
        with pytest.raises(ValueError):
            parse_version(bad)

    r1 = VersionRange(introduced=(1, 0, 0), fixed=(1, 2, 0))
    assert not version_in_ranges((0, 9, 9), [r1])
    assert version_in_ranges((1, 0, 0), [r1])
    assert version_in_ranges((1, 1, 9), [r1])
    assert not version_in_ranges((1, 2, 0), [r1])

    r_open = VersionRange(introduced=None, fixed=None)
    assert version_in_ranges((0, 0, 0), [r_open])
    assert version_in_ranges((999, 999, 999), [r_open])


def test_reset_validation_and_atomicity(client: TestClient) -> None:
    # Seed a release first
    r = client.post(
        "/releases",
        headers=auth("tok-feed", "rel-1"),
        json={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert r.status_code == 201

    invalid_payloads: list[dict[str, Any]] = [
        # duplicate token across roles
        {**DEFAULT_RESET, "scanner_token": "tok-feed"},
        # duplicate token with team
        {**DEFAULT_RESET, "teams": [{"team_id": "t1", "token": "tok-ops"}], "deployments": []},
        # unknown team_id in deployment
        {
            **DEFAULT_RESET,
            "deployments": [{"deployment_id": "d1", "team_id": "t99", "criticality": 3, "windows": [0]}],
        },
        # boolean masquerading as int
        {
            **DEFAULT_RESET,
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}],
        },
        # empty windows
        {
            **DEFAULT_RESET,
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}],
        },
        # duplicate window day
        {
            **DEFAULT_RESET,
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]}],
        },
        # extra unknown field
        {**DEFAULT_RESET, "extra": 123},
    ]

    for bad in invalid_payloads:
        resp = client.post("/_test/reset", json=bad)
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "validation_failed"

    # Previous state must be untouched (highest_accepted_day still 1)
    s = client.get("/summary", headers=auth("tok-ops"))
    assert s.status_code == 200
    assert s.json()["day"] == 1


def test_strict_check_ordering_section_4(client: TestClient) -> None:
    # 1. Missing/bad token beats 403, 404, 422
    r = client.post("/deployments/nope/scans", content=b"not-json")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"

    # 2. Forbidden role beats 404 path and 422 body/header
    r = client.post(
        "/deployments/nope/scans",
        headers=auth("tok-feed"),
        content=b"not-json",
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"

    # 3. Path 404 beats missing Idempotency-Key and malformed JSON body
    r = client.post(
        "/deployments/nope/scans",
        headers=auth("tok-scanner"),
        content=b"not-json",
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    # 4. Team reading other team's deployment is 404, NOT 403
    r = client.get("/deployments/d2", headers=auth("tok-t1"))
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    # 5. Advance day to 10 via release
    r = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert r.status_code == 201

    # 6. Body validation 422 beats idempotency key reuse and stale_time
    r = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "bad", "day": 1},
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"

    # 7. Idempotency replay beats stale_time even when day advances later
    r2 = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-20"),
        json={"package": "libz", "version": "1.1.0", "day": 20},
    )
    assert r2.status_code == 201
    replay = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert replay.status_code == 201
    assert replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 10}}

    # 8. Key reuse with different valid body -> 409 idempotency_key_reuse (before stale_time)
    reuse = client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-10"),
        json={"package": "libz", "version": "2.0.0", "day": 1},
    )
    assert reuse.status_code == 409
    assert reuse.json()["error"]["code"] == "idempotency_key_reuse"

    # 9. Key reuse on different path -> 409 idempotency_key_reuse
    reuse_path = client.post(
        "/advisories",
        headers=auth("tok-feed", "k-rel-10"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 20,
        },
    )
    assert reuse_path.status_code == 409
    assert reuse_path.json()["error"]["code"] == "idempotency_key_reuse"

    # 10. Refusals (e.g. unknown_release) are recorded and replayed even after release appears
    refusal1 = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "k-scan-unrel"),
        json={"day": 20, "packages": [{"package": "libz", "version": "9.0.0"}]},
    )
    assert refusal1.status_code == 409
    assert refusal1.json()["error"]["code"] == "unknown_release"

    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k-rel-9"),
        json={"package": "libz", "version": "9.0.0", "day": 25},
    ).status_code == 201

    refusal2 = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "k-scan-unrel"),
        json={"day": 20, "packages": [{"package": "libz", "version": "9.0.0"}]},
    )
    assert refusal2.status_code == 409
    assert refusal2.json()["error"]["code"] == "unknown_release"


def test_token_rotation_and_caller_scoped_idempotency(client: TestClient) -> None:
    # Feed publishes release with key k1 under original token
    r = client.post(
        "/releases",
        headers=auth("tok-feed", "k1"),
        json={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert r.status_code == 201

    # Invalid token rotation bodies
    for bad in [
        {"role": "ops", "token": "tok-new", "day": 2},
        {"role": "feed", "team_id": "t1", "token": "tok-new", "day": 2},
        {"token": "tok-new", "day": 2},
        {"team_id": "t1", "token": "", "day": 2},
    ]:
        resp = client.post("/tokens", headers=auth("tok-ops", f"bad-{id(bad)}"), json=bad)
        assert resp.status_code == 422

    # Unknown team -> 404
    r_nf = client.post(
        "/tokens",
        headers=auth("tok-ops", "tok-nf"),
        json={"team_id": "t999", "token": "tok-fresh", "day": 2},
    )
    assert r_nf.status_code == 404
    assert r_nf.json()["error"]["code"] == "not_found"

    # Rotate feed token
    rot = client.post(
        "/tokens",
        headers=auth("tok-ops", "rot-feed"),
        json={"role": "feed", "token": "tok-feed-v2", "day": 5},
    )
    assert rot.status_code == 200
    assert rot.json() == {"token": {"role": "feed", "day": 5}}
    assert "tok-feed-v2" not in rot.text

    # Old feed token is now 401
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "k2"),
        json={"package": "libz", "version": "2.0.0", "day": 5},
    ).status_code == 401

    # New feed token retains k1 idempotency history
    replay = client.post(
        "/releases",
        headers=auth("tok-feed-v2", "k1"),
        json={"package": "libz", "version": "1.0.0", "day": 1},
    )
    assert replay.status_code == 201
    assert replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}

    # Reusing previously held token (tok-feed) for team t1 -> 409 token_taken
    taken = client.post(
        "/tokens",
        headers=auth("tok-ops", "rot-t1-taken"),
        json={"team_id": "t1", "token": "tok-feed", "day": 6},
    )
    assert taken.status_code == 409
    assert taken.json()["error"]["code"] == "token_taken"

    # Rotating team t1 to a fresh token works
    rot_t1 = client.post(
        "/tokens",
        headers=auth("tok-ops", "rot-t1-ok"),
        json={"team_id": "t1", "token": "tok-t1-v2", "day": 6},
    )
    assert rot_t1.status_code == 200
    assert rot_t1.json() == {"token": {"team_id": "t1", "day": 6}}
    assert client.get("/deployments/d1", headers=auth("tok-t1")).status_code == 401
    assert client.get("/deployments/d1", headers=auth("tok-t1-v2")).status_code == 200


def test_exposure_lifecycle_sla_changes_and_pagination(client: TestClient) -> None:
    # Publish releases
    for ver in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        assert client.post(
            "/releases",
            headers=auth("tok-feed", f"rel-{ver}"),
            json={"package": "libz", "version": ver, "day": 0},
        ).status_code == 201

    # Initial deployment has null last_scan_day
    d1 = client.get("/deployments/d1", headers=auth("tok-t1")).json()["deployment"]
    assert d1["last_scan_day"] is None
    assert d1["packages"] == []

    # Publish 4 advisories testing all 4 SLA bands (A1..A4)
    adv_specs = [
        ("A1", 95, 7),   # >=90 -> +7
        ("A2", 75, 30),  # 70..89 -> +30
        ("A3", 40, 90),  # 40..69 -> +90
        ("A4", 39, 180), # <40 -> +180
    ]
    for adv_id, sev, _ in adv_specs:
        r = client.post(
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
        )
        assert r.status_code == 201

    # Scan d1 on day 4 with libz@1.0.0 -> opens A1..A4
    scan1 = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "s1"),
        json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
    )
    assert scan1.status_code == 200
    assert scan1.json()["deployment"]["last_scan_day"] == 4

    exps = client.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
    assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in exps] == [
        ("A1", 4, 11),
        ("A2", 4, 34),
        ("A3", 4, 94),
        ("A4", 4, 184),
    ]

    # Scan d1 on day 6 moving to 1.1.0 (still exposed) -> version updates, opened_day/fix_by unchanged!
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "s2"),
        json={"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]},
    ).status_code == 200
    exps2 = client.get("/exposures", headers=auth("tok-t1")).json()["exposures"]
    assert all(e["version"] == "1.1.0" and e["opened_day"] == 4 for e in exps2)

    # Change deployment criticality on day 11 -> fix_by unchanged; day==11 is NOT overdue for A1 (fix_by=11)
    ch = client.post(
        "/deployments/d1/changes",
        headers=auth("tok-ops", "ch1"),
        json={"day": 11, "criticality": 5},
    )
    assert ch.status_code == 200
    assert ch.json()["deployment"]["criticality"] == 5
    exps3 = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert exps3[0]["advisory_id"] == "A1"
    assert exps3[0]["fix_by"] == 11
    assert exps3[0]["overdue"] is False

    # Flag A1 exploited on day 12 -> now day=12 > fix_by=11 (overdue=True, exploited=True)
    fl = client.post(
        "/advisories/A1/exploited",
        headers=auth("tok-feed", "exp-a1"),
        json={"day": 12},
    )
    assert fl.status_code == 200
    assert fl.json()["advisory"]["exploited_day"] == 12
    # Flagging again -> 409 already_exploited
    assert client.post(
        "/advisories/A1/exploited",
        headers=auth("tok-feed", "exp-a1-dup"),
        json={"day": 12},
    ).status_code == 409

    # Check summary exact risk on day 12
    # d1 criticality=5:
    # A1: 5 * 95 * 10 (exploited) * 5 (overdue) = 23750
    # A2: 5 * 75 * 1 * 1 = 375
    # A3: 5 * 40 * 1 * 1 = 200
    # A4: 5 * 39 * 1 * 1 = 195
    summary = client.get("/summary", headers=auth("tok-ops")).json()
    assert summary == {
        "day": 12,
        "open_exposures": 4,
        "overdue": 1,
        "exploited_open": 1,
        "risk": 23750 + 375 + 200 + 195,
    }

    # Pagination test
    p1 = client.get("/exposures?limit=2", headers=auth("tok-ops")).json()
    assert [e["advisory_id"] for e in p1["exposures"]] == ["A1", "A2"]
    assert p1["has_more"] is True
    p2 = client.get("/exposures?limit=2&after=d1/A2", headers=auth("tok-ops")).json()
    assert [e["advisory_id"] for e in p2["exposures"]] == ["A3", "A4"]
    assert p2["has_more"] is False

    # Team t2 sees nothing and gets 404 for deployment_id=d1
    assert client.get("/exposures", headers=auth("tok-t2")).json() == {
        "exposures": [],
        "has_more": False,
    }
    assert client.get("/exposures?deployment_id=d1", headers=auth("tok-t2")).status_code == 404

    # Invalid query params -> 422
    assert client.get("/exposures?limit=0", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?limit=501", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?after=invalid", headers=auth("tok-ops")).status_code == 422
    assert client.get("/exposures?after=a/b/c", headers=auth("tok-ops")).status_code == 422

    # Close all exposures by upgrading to 1.2.0 on day 15, then re-open on day 16 -> fresh opened_day & fix_by
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "s3"),
        json={"day": 15, "packages": [{"package": "libz", "version": "1.2.0"}]},
    ).status_code == 200
    assert client.get("/exposures", headers=auth("tok-ops")).json()["exposures"] == []

    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "s4"),
        json={"day": 16, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    reopened = client.get("/exposures", headers=auth("tok-ops")).json()["exposures"]
    assert reopened[0]["advisory_id"] == "A1"
    assert reopened[0]["opened_day"] == 16
    assert reopened[0]["fix_by"] == 23
    assert reopened[0]["exploited"] is True
    assert reopened[0]["overdue"] is False


def test_plans_baseline_and_rules(client: TestClient) -> None:
    for pkg, vers in [("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]), ("curl", ["1.0.0", "2.0.0"])]:
        for ver in vers:
            assert client.post(
                "/releases",
                headers=auth("tok-feed", f"rel-{pkg}-{ver}"),
                json={"package": pkg, "version": ver, "day": 0},
            ).status_code == 201

    # d1 windows=[0, 3], d2 windows=[1, 4]
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "s-d1"),
        json={
            "day": 1,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "curl", "version": "1.0.0"},
            ],
        },
    ).status_code == 200
    assert client.post(
        "/deployments/d2/scans",
        headers=auth("tok-scanner", "s-d2"),
        json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # Advisories published after scan (opens exposures immediately)
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-1"),
        json={
            "advisory_id": "A-libz",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 80,
            "likelihood": 200,
            "day": 2,
        },
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-2"),
        json={
            "advisory_id": "A-curl",
            "package": "curl",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 60,
            "likelihood": 100,
            "day": 2,
        },
    ).status_code == 201

    # Day 3: 3 mod 7 == 3 -> only d1 is in window!
    plan_r = client.post(
        "/plans",
        headers=auth("tok-ops", "plan-d3"),
        json={"day": 3, "slots": 1},
    )
    assert plan_r.status_code == 201
    plan = plan_r.json()["plan"]
    assert plan["day"] == 3
    assert plan["slots"] == 1
    assert len(plan["upgrades"]) == 1
    # Must target d1 (in window), must be libz or curl with newer closing version
    u = plan["upgrades"][0]
    assert u["deployment_id"] == "d1"
    assert u["package"] in ("libz", "curl")

    # Plan does NOT change what d1 runs (§1 rule 1)
    d1 = client.get("/deployments/d1", headers=auth("tok-ops")).json()["deployment"]
    assert d1["packages"] == [
        {"package": "curl", "version": "1.0.0"},
        {"package": "libz", "version": "1.0.0"},
    ]

    # Asking for another plan on day 3 -> 409 already_planned
    dup = client.post(
        "/plans",
        headers=auth("tok-ops", "plan-d3-dup"),
        json={"day": 3, "slots": 5},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "already_planned"

    # Day 7: 7 mod 7 == 0 -> d1 in window, slots=5 -> must upgrade BOTH libz and curl (Rule 4)
    plan7 = client.post(
        "/plans",
        headers=auth("tok-ops", "plan-d7"),
        json={"day": 7, "slots": 5},
    )
    assert plan7.status_code == 201
    upgrades7 = plan7.json()["plan"]["upgrades"]
    assert len(upgrades7) == 2
    assert {(u["deployment_id"], u["package"]) for u in upgrades7} == {
        ("d1", "libz"),
        ("d1", "curl"),
    }


def test_crash_recovery_and_export_import(db_path: str) -> None:
    # Phase 1: mutate state, rotate token, create plan, export state
    app1 = create_app(db_path=db_path)
    with TestClient(app1) as c1:
        assert c1.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert c1.post(
            "/releases",
            headers=auth("tok-feed", "k-rel"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        ).status_code == 201
        assert c1.post(
            "/releases",
            headers=auth("tok-feed", "k-rel-2"),
            json={"package": "libz", "version": "1.2.0", "day": 1},
        ).status_code == 201
        assert c1.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "k-scan"),
            json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        assert c1.post(
            "/advisories",
            headers=auth("tok-feed", "k-adv"),
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 90,
                "likelihood": 500,
                "day": 3,
            },
        ).status_code == 201
        assert c1.post(
            "/tokens",
            headers=auth("tok-ops", "k-tok"),
            json={"role": "feed", "token": "tok-feed-new", "day": 4},
        ).status_code == 200
        plan_resp = c1.post(
            "/plans",
            headers=auth("tok-ops", "k-plan"),
            json={"day": 7, "slots": 2},
        )
        assert plan_resp.status_code == 201
        exported = c1.get("/_test/export").json()
        summary_before = c1.get("/summary", headers=auth("tok-ops")).json()

    # Phase 2: simulate restart by opening a fresh app instance on the same SQLite DB
    app2 = create_app(db_path=db_path)
    with TestClient(app2) as c2:
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_before
        # Old feed token still rejected, new feed token replays k-rel!
        assert c2.post(
            "/releases",
            headers=auth("tok-feed", "k-rel"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        ).status_code == 401
        replay = c2.post(
            "/releases",
            headers=auth("tok-feed-new", "k-rel"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert replay.status_code == 201
        # Day 7 plan still exists -> 409 already_planned
        assert c2.post(
            "/plans",
            headers=auth("tok-ops", "k-plan-2"),
            json={"day": 7, "slots": 1},
        ).status_code == 409

        # Foreign / tampered import must return 422 and change nothing
        assert c2.post("/_test/import", json={"hello": "world"}).status_code == 422
        tampered = copy.deepcopy(exported)
        tampered["state"]["highest_accepted_day"] = 999
        assert c2.post("/_test/import", json=tampered).status_code == 422
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_before

        # Reset to blank then import exported doc -> exact restoration!
        assert c2.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert c2.get("/summary", headers=auth("tok-ops")).json()["day"] == 0
        assert c2.post("/_test/import", json=exported).status_code == 204
        assert c2.get("/summary", headers=auth("tok-ops")).json() == summary_before
        # Previously used token still blocked after import
        assert c2.post(
            "/tokens",
            headers=auth("tok-ops", "k-tok-reuse"),
            json={"team_id": "t1", "token": "tok-feed", "day": 7},
        ).status_code == 409
        # Idempotency record still works after import
        assert c2.post(
            "/releases",
            headers=auth("tok-feed-new", "k-rel"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        ).status_code == 201


def test_concurrency_50_in_flight(client: TestClient) -> None:
    def publish_release(i: int) -> int:
        r = client.post(
            "/releases",
            headers=auth("tok-feed", f"conc-rel-{i}"),
            json={"package": "pkg-a", "version": f"1.{i}.0", "day": 1},
        )
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        statuses = list(pool.map(publish_release, range(50)))

    assert all(s == 201 for s in statuses)

    # Now fire 50 concurrent retries of the SAME key + same body -> all must return 201
    def retry_same(_: int) -> tuple[int, dict[str, Any]]:
        r = client.post(
            "/releases",
            headers=auth("tok-feed", "conc-rel-0"),
            json={"package": "pkg-a", "version": "1.0.0", "day": 1},
        )
        return r.status_code, r.json()

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        results = list(pool.map(retry_same, range(50)))

    assert all(
        st == 201 and body == {"release": {"package": "pkg-a", "version": "1.0.0", "day": 1}}
        for st, body in results
    )


def test_additional_edge_cases(client: TestClient) -> None:
    # Idempotency-Key length boundaries (0, 200, 201) and missing
    assert client.post(
        "/releases",
        headers=auth("tok-feed"),
        json={"package": "libz", "version": "1.0.0", "day": 0},
    ).status_code == 422
    assert client.post(
        "/releases",
        headers=auth("tok-feed", ""),
        json={"package": "libz", "version": "1.0.0", "day": 0},
    ).status_code == 422
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "x" * 201),
        json={"package": "libz", "version": "1.0.0", "day": 0},
    ).status_code == 422
    assert client.post(
        "/releases",
        headers=auth("tok-feed", "x" * 200),
        json={"package": "libz", "version": "1.0.0", "day": 0},
    ).status_code == 201

    # Different JSON key order / whitespace with same key replays original 201
    replay_ws = client.post(
        "/releases",
        headers={**auth("tok-feed", "x" * 200), "Content-Type": "application/json"},
        content=b'  { "day" : 0 , "version" : "1.0.0" , "package" : "libz" } ',
    )
    assert replay_ws.status_code == 201

    # NaN / Infinity rejected with 422
    assert client.post(
        "/releases",
        headers={**auth("tok-feed", "k-nan"), "Content-Type": "application/json"},
        content=b'{"package": "libz", "version": "1.0.0", "day": NaN}',
    ).status_code == 422

    # Advisory on unreleased package + open-ended ranges + invalid ranges
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-unrel"),
        json={
            "advisory_id": "ADV-UNREL",
            "package": "future-pkg",
            "ranges": [
                {"introduced": None, "fixed": "1.0.0"},
                {"introduced": "2.0.0", "fixed": None},
            ],
            "severity": 0,
            "likelihood": 1000,
            "day": 0,
        },
    ).status_code == 201
    # GET /advisories/{id} ops vs non-ops vs 404
    assert client.get("/advisories/ADV-UNREL", headers=auth("tok-ops")).status_code == 200
    assert client.get("/advisories/NOPE", headers=auth("tok-ops")).status_code == 404
    assert client.get("/advisories/ADV-UNREL", headers=auth("tok-feed")).status_code == 403
    assert client.get("/advisories/ADV-UNREL", headers=auth("tok-t1")).status_code == 403
    # Duplicate advisory -> 409 already_exists
    assert client.post(
        "/advisories",
        headers=auth("tok-feed", "adv-unrel-dup"),
        json={
            "advisory_id": "ADV-UNREL",
            "package": "future-pkg",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 10,
            "likelihood": 10,
            "day": 0,
        },
    ).status_code == 409

    # Invalid ranges: empty, >10, introduced >= fixed
    for idx, bad_ranges in enumerate([
        [],
        [{"introduced": None, "fixed": None}] * 11,
        [{"introduced": "1.0.0", "fixed": "1.0.0"}],
        [{"introduced": "1.2.0", "fixed": "1.1.0"}],
    ]):
        assert client.post(
            "/advisories",
            headers=auth("tok-feed", f"adv-badr-{idx}"),
            json={
                "advisory_id": f"ADV-BAD-{idx}",
                "package": "libz",
                "ranges": bad_ranges,
                "severity": 50,
                "likelihood": 50,
                "day": 0,
            },
        ).status_code == 422

    # Deployment change: neither criticality nor windows -> 422; windows only -> 200
    assert client.post(
        "/deployments/d1/changes",
        headers=auth("tok-ops", "ch-empty"),
        json={"day": 1},
    ).status_code == 422
    ch_win = client.post(
        "/deployments/d1/changes",
        headers=auth("tok-ops", "ch-win"),
        json={"day": 1, "windows": [5, 2]},
    )
    assert ch_win.status_code == 200
    assert ch_win.json()["deployment"]["windows"] == [2, 5]

    # Duplicate package in scan -> 422; empty scan clears packages
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-dup"),
        json={
            "day": 1,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
        },
    ).status_code == 422
    assert client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-1"),
        json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    sc_empty = client.post(
        "/deployments/d1/scans",
        headers=auth("tok-scanner", "sc-empty"),
        json={"day": 2, "packages": []},
    )
    assert sc_empty.status_code == 200
    assert sc_empty.json()["deployment"]["packages"] == []

    # Plan with slots=0 succeeds and still prevents duplicate plan on same day
    p0 = client.post(
        "/plans",
        headers=auth("tok-ops", "p-zero"),
        json={"day": 2, "slots": 0},
    )
    assert p0.status_code == 201
    assert p0.json()["plan"] == {"day": 2, "slots": 0, "upgrades": []}
    assert client.post(
        "/plans",
        headers=auth("tok-ops", "p-zero-2"),
        json={"day": 2, "slots": 1},
    ).status_code == 409
    assert client.post(
        "/plans",
        headers=auth("tok-ops", "p-bad-slots"),
        json={"day": 3, "slots": 1001},
    ).status_code == 422


def test_wal_checkpoint_truncate_on_reset_and_import(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_reset.db"
    wal_file = tmp_path / "wal_reset.db-wal"
    app = create_app(db_path=str(db_file))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        # Generate substantial WAL traffic (hundreds of releases & scans)
        for i in range(400):
            r = c.post(
                "/releases",
                headers=auth("tok-feed", f"wal-rel-{i}"),
                json={"package": "libz", "version": f"1.{i}.0", "day": 1},
            )
            assert r.status_code == 201
        assert wal_file.exists() and wal_file.stat().st_size > 0

        # Export -> reset -> verify WAL truncated to 0 bytes -> import -> verify WAL truncated
        exported = c.get("/_test/export").json()
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert not wal_file.exists() or wal_file.stat().st_size == 0

        assert c.post("/_test/import", json=exported).status_code == 204
        assert not wal_file.exists() or wal_file.stat().st_size == 0

        # Re-open on disk and confirm all 400 releases persisted cleanly
    app2 = create_app(db_path=str(db_file))
    with TestClient(app2) as c2:
        # Duplicate release 1.399.0 must be rejected with 409 already_released
        dup = c2.post(
            "/releases",
            headers=auth("tok-feed", "wal-rel-dup-check"),
            json={"package": "libz", "version": "1.399.0", "day": 1},
        )
        assert dup.status_code == 409
        assert dup.json()["error"]["code"] == "already_released"


def test_scan_package_diff_persistence_across_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "scan_diff.db"
    app = create_app(db_path=str(db_file))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        for pkg, ver in [
            ("pkg-a", "1.0.0"),
            ("pkg-a", "1.1.0"),
            ("pkg-b", "2.0.0"),
            ("pkg-c", "3.0.0"),
        ]:
            assert c.post(
                "/releases",
                headers=auth("tok-feed", f"rel-{pkg}-{ver}"),
                json={"package": pkg, "version": ver, "day": 1},
            ).status_code == 201

        # Scan 1: pkg-a@1.0.0, pkg-b@2.0.0
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "s1"),
            json={
                "day": 1,
                "packages": [
                    {"package": "pkg-a", "version": "1.0.0"},
                    {"package": "pkg-b", "version": "2.0.0"},
                ],
            },
        ).status_code == 200

        # Scan 2: unchanged scan (0 package mutations)
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "s2"),
            json={
                "day": 2,
                "packages": [
                    {"package": "pkg-a", "version": "1.0.0"},
                    {"package": "pkg-b", "version": "2.0.0"},
                ],
            },
        ).status_code == 200

        # Scan 3: update pkg-a -> 1.1.0, remove pkg-b, add pkg-c@3.0.0
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "s3"),
            json={
                "day": 3,
                "packages": [
                    {"package": "pkg-a", "version": "1.1.0"},
                    {"package": "pkg-c", "version": "3.0.0"},
                ],
            },
        ).status_code == 200

    # Restart and verify exact packages persisted
    app2 = create_app(db_path=str(db_file))
    with TestClient(app2) as c2:
        dep = c2.get("/deployments/d1", headers=auth("tok-ops")).json()["deployment"]
        assert dep["last_scan_day"] == 3
        assert dep["packages"] == [
            {"package": "pkg-a", "version": "1.1.0"},
            {"package": "pkg-c", "version": "3.0.0"},
        ]


def test_journal_replay_all_event_types_across_restart(tmp_path: Path) -> None:
    """Verify append-only WAL journal replays every mutation & refusal faithfully."""
    db_file = tmp_path / "journal_full.db"
    wal_file = tmp_path / "journal_full.db-wal"
    app = create_app(db_path=str(db_file))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=DEFAULT_RESET).status_code == 204
        assert not wal_file.exists() or wal_file.stat().st_size == 0

        # Releases (3 versions so exposure stays open on version bump then closes)
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            assert c.post(
                "/releases",
                headers=auth("tok-feed", f"j-rel-{ver}"),
                json={"package": "libx", "version": ver, "day": 1},
            ).status_code == 201

        # Advisory + scan opening exposure + scan updating version within range
        assert c.post(
            "/advisories",
            headers=auth("tok-feed", "j-adv-1"),
            json={
                "advisory_id": "ADV-J1",
                "package": "libx",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 92,
                "likelihood": 400,
                "day": 1,
            },
        ).status_code == 201
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "j-sc-1"),
            json={"day": 1, "packages": [{"package": "libx", "version": "1.0.0"}]},
        ).status_code == 200
        assert c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "j-sc-2"),
            json={"day": 2, "packages": [{"package": "libx", "version": "1.1.0"}]},
        ).status_code == 200

        # Exploited flag, deployment change, token rotation, plan, and persisted refusal
        assert c.post(
            "/advisories/ADV-J1/exploited",
            headers=auth("tok-feed", "j-exp-1"),
            json={"day": 3},
        ).status_code == 200
        assert c.post(
            "/deployments/d1/changes",
            headers=auth("tok-ops", "j-ch-1"),
            json={"day": 3, "criticality": 5, "windows": [0, 3, 5]},
        ).status_code == 200
        assert c.post(
            "/tokens",
            headers=auth("tok-ops", "j-tok-1"),
            json={"role": "feed", "token": "tok-feed-v2", "day": 3},
        ).status_code == 200
        assert c.post(
            "/plans",
            headers=auth("tok-ops", "j-plan-1"),
            json={"day": 3, "slots": 5},
        ).status_code == 201
        # Persisted stale_time refusal
        assert c.post(
            "/releases",
            headers=auth("tok-feed-v2", "j-refusal-1"),
            json={"package": "libx", "version": "3.0.0", "day": 1},
        ).status_code == 409

        exported_before = c.get("/_test/export").json()

    # Reopen from disk and assert byte-identical exported state & checksum
    app2 = create_app(db_path=str(db_file))
    with TestClient(app2) as c2:
        assert not wal_file.exists() or wal_file.stat().st_size == 0
        exported_after = c2.get("/_test/export").json()
        assert exported_after == exported_before
        # Replay persisted refusal after restart
        assert c2.post(
            "/releases",
            headers=auth("tok-feed-v2", "j-refusal-1"),
            json={"package": "libx", "version": "3.0.0", "day": 1},
        ).status_code == 409



