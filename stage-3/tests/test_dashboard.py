"""Tests for Stage-2 operations dashboard HTML/CSS/JS assets and backing API behavior."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.server import create_app

RESET_BODY = {
    "teams": [
        {"team_id": "t1", "token": "tok-t1"},
    ],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0]},
    ],
    "feed_token": "tok-feed",
    "scanner_token": "tok-scanner",
    "ops_token": "tok-ops",
}


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=str(tmp_path / "dash.db"))
    with TestClient(app) as c:
        assert c.post("/_test/reset", json=RESET_BODY).status_code == 204
        yield c


def test_dashboard_html_structure_and_offline_guarantee(client: TestClient) -> None:
    res = client.get("/dashboard")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert res.headers.get("cache-control") == "no-store"
    html = res.text

    # Zero external host references anywhere in HTML
    assert "http://" not in html
    assert "https://" not in html
    assert "//" not in re.sub(r"<!--.*?-->", "", html, flags=re.S)

    required_testids = [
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
    ]
    for tid in required_testids:
        assert f'data-testid="{tid}"' in html

    # Exactly 5 ecosystem options with required values
    eco_select_match = re.search(
        r'<select[^>]*data-testid="exposures-ecosystem"[^>]*>(.*?)</select>',
        html,
        flags=re.S,
    )
    assert eco_select_match is not None
    option_values = re.findall(r'<option\s+value="([^"]*)"', eco_select_match.group(1))
    assert option_values == ["", "plain", "wren", "heron", "crane"]

    # Local modular CSS & JS served via /static/
    assert 'href="/static/dashboard.css"' in html
    assert 'src="/static/dashboard.js"' in html


def test_dashboard_static_assets_offline_and_traversal_safe(client: TestClient) -> None:
    css = client.get("/static/dashboard.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert "http://" not in css.text and "https://" not in css.text

    js = client.get("/static/dashboard.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "http://" not in js.text and "https://" not in js.text
    for expected_token in [
        "/summary",
        "/exposures?limit=50",
        "exposure-",
        "-package",
        "-version",
        "-due",
        "-state",
        "exploited",
        "overdue",
        "open",
    ]:
        assert expected_token in js.text

    # Traversal and missing assets blocked
    assert client.get("/static/../server.py").status_code == 404
    assert client.get("/static/%2e%2e/server.py").status_code == 404
    assert client.get("/static/nonexistent.asset").status_code == 404


def test_dashboard_backing_endpoints_auth_and_filtering(client: TestClient) -> None:
    # Seed exposures across ecosystems
    for idx, (eco, pkg, ver) in enumerate(
        [
            ("plain", "liba", "1.0.0"),
            ("wren", "libb", "1.0.0-alpha.1"),
            ("heron", "libz", "1.0"),
            ("crane", "libc", "1.0-1"),
        ],
        start=1,
    ):
        assert (
            client.post(
                "/releases",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"rel-{idx}"},
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/advisories",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"adv-{idx}"},
                json={
                    "advisory_id": f"A{idx}",
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": ver, "fixed": None}],
                    "severity": 95 if idx == 1 else (75 if idx == 2 else 50),
                    "likelihood": 100,
                    "day": 0,
                },
            ).status_code
            == 201
        )

    assert (
        client.post(
            "/deployments/d1/scans",
            headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": "sc-1"},
            json={
                "day": 0,
                "packages": [
                    {"ecosystem": "plain", "package": "liba", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libb", "version": "1.0.0-alpha.1"},
                    {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                    {"ecosystem": "crane", "package": "libc", "version": "1.0-1"},
                ],
            },
        ).status_code
        == 200
    )

    # Non-ops tokens cannot read /summary
    assert client.get("/summary", headers={"Authorization": "Bearer tok-t1"}).status_code == 403
    assert client.get("/summary", headers={"Authorization": "Bearer tok-feed"}).status_code == 403
    assert client.get("/summary", headers={"Authorization": "Bearer bad-token"}).status_code == 401

    # Ops token sees summary + ecosystem-filtered exposures
    summary = client.get("/summary", headers={"Authorization": "Bearer tok-ops"}).json()
    assert summary["open_exposures"] == 4
    heron_exps = client.get(
        "/exposures?limit=50&ecosystem=heron",
        headers={"Authorization": "Bearer tok-ops"},
    ).json()["exposures"]
    assert len(heron_exps) == 1
    assert heron_exps[0]["ecosystem"] == "heron"
    assert heron_exps[0]["package"] == "libz"
