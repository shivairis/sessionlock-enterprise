"""Security boundaries and evidence freshness for the capstone prototype."""

import json
import re
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from tests.test_demo import demo_client, login
from app.assets import asset_url
from app.session_signals import activity_window
from app.models import AuditLog, User
from app.verification_artifacts import source_fingerprint


def test_workspace_activity_window_converts_utc_and_falls_back():
    tenant = SimpleNamespace(settings={"timezone": "Asia/Kolkata"})
    # 01:00 UTC is 06:30 in India, inside the documented activity window.
    window = activity_window(tenant, datetime(2026, 11, 18, 1))
    assert window == {"timezone": "Asia/Kolkata", "local_time": "06:30",
                      "outside": False, "window": "06:00–23:00"}
    assert activity_window(tenant, datetime(2026, 11, 18, 20))["outside"]
    tenant.settings = {"timezone": "invalid-zone"}
    assert activity_window(tenant)["timezone"] == "Asia/Kolkata"


def test_security_fingerprint_ignores_design_but_detects_security_changes(tmp_path):
    static = tmp_path / "demo_app/static"
    static.mkdir(parents=True)
    (static / "atelier.css").write_text("body {color: black}")
    (static / "atelier.js").write_text("/* decorative */")
    (static / "passkeys.js").write_text("/* security handler */")
    before = source_fingerprint(tmp_path, scope="security")
    project = source_fingerprint(tmp_path)
    (static / "atelier.css").write_text("body {color: gold}")
    (static / "atelier.js").write_text("/* new decorative animation */")
    assert source_fingerprint(tmp_path, scope="security") == before
    assert source_fingerprint(tmp_path) != project
    (static / "passkeys.js").write_text("/* changed security handler */")
    assert source_fingerprint(tmp_path, scope="security") != before


def test_asset_urls_are_content_addressed_and_confined(tmp_path, monkeypatch):
    from app import assets

    monkeypatch.setattr(assets, "STATIC", tmp_path)
    script = tmp_path / "verification.js"
    script.write_text("first")
    first = asset_url("verification.js")
    script.write_text("changed verification handler")
    assert asset_url("verification.js") != first
    with pytest.raises(ValueError):
        asset_url("../outside.js")


@pytest.mark.asyncio
async def test_browser_writes_reject_cross_scheme_and_malformed_origins(demo_client):
    client, _ = demo_client
    for origin in ("https://demo", "null", "http://demo/path", "http://[invalid"):
        response = await client.post("/login", headers={"Origin": origin},
                                     data={"email": "unknown@example.test", "password": "unused"})
        assert response.status_code == 403


@pytest.mark.asyncio
async def test_live_failed_auth_signal_uses_scoped_recent_evidence(demo_client):
    client, factory = demo_client
    await login(client, factory)
    for _ in range(2):
        await client.post("/login", data={"email": "admin@demo.com", "password": "incorrect"})
    with factory() as db:
        failures = db.query(AuditLog).filter_by(action="authentication_failed").all()
        assert len(failures) == 2
        assert all(row.details["method"] == "password" for row in failures)
        assert "incorrect" not in json.dumps([row.details for row in failures])
        failures[0].created_at = datetime.utcnow() - timedelta(minutes=6)
        db.commit()
    page = await client.get("/api/security/live")
    assert page.status_code == 200
    data = page.json()
    assert data["ml"]["signals"]["failed_auth_attempts"] == 1
    assert "failed_auth_attempts" in data["ml"]["measured_fields"]



@pytest.mark.asyncio
async def test_passkey_options_throttle_before_unbounded_challenges(demo_client):
    client, _ = demo_client
    replies = [await client.post("/api/passkeys/authenticate/options", headers={"Host": "localhost:8001"},
                                json={"email": "absent@example.test"}) for _ in range(13)]
    assert all(reply.status_code == 409 for reply in replies[:12])
    assert replies[-1].status_code == 429
    assert replies[-1].headers["Retry-After"] == "300"


@pytest.mark.asyncio
async def test_transfer_totp_guesses_are_rate_limited(demo_client):
    client, factory = demo_client
    await login(client, factory)
    result = await client.post("/transfer", data={"recipient": "review@example.test", "amount": "25.00"})
    reference = re.search(r'name="transfer_id" value="([^"]+)"', result.text)[1]
    for _ in range(12):
        reply = await client.post("/step-up", data={"transfer_id": reference, "method": "totp", "code": "bad"})
        assert reply.status_code == 400
    denied = await client.post("/step-up", data={"transfer_id": reference, "method": "totp", "code": "bad"})
    assert denied.status_code == 429
    assert denied.headers["Retry-After"] == "300"


@pytest.mark.asyncio
async def test_verification_report_requires_role_and_marks_changed_source(demo_client, tmp_path, monkeypatch):
    from app import verification

    client, factory = demo_client
    assert (await client.get("/api/verification/report")).status_code == 401
    await login(client, factory)
    path = tmp_path / "report.json"
    monkeypatch.setattr(verification, "REPORT_PATH", path)
    assert (await client.get("/verification")).status_code == 200
    assert (await client.get("/api/verification/report")).status_code == 404
    report = {"source_sha256": verification.source_fingerprint(), "stable_source": True,
              "exit_code": 0, "tests": 1, "failures": 0, "errors": 0, "skipped": 0,
              "finished_at": "2026-11-18T00:00:00Z", "duration_seconds": 1,
              "cases": [{"name": "test_session_enforcement", "status": "passed"}],
              "scope": "Disposable database", "limitations": ["Not a certification"]}
    path.write_text(json.dumps(report))
    assert (await client.get("/api/verification/report")).json()["status"] == "passed"
    assert "Checks passed for the current source" in (await client.get("/verification")).text
    security = {**report, "scope_id": "security", "source_sha256": verification.source_fingerprint(scope="security")}
    path.with_name("security-report.json").write_text(json.dumps(security))
    response = await client.get("/api/verification/report?scope=security")
    assert response.status_code == 200 and response.json()["status"] == "passed"
    assert response.json()["scope_id"] == "security"
    assert "Security checks passed for the current security source" in (
        await client.get("/verification?scope=security")).text
    assert (await client.get("/api/verification/report?scope=unknown")).status_code == 422
    report["source_sha256"] = "older-source"
    path.write_text(json.dumps(report))
    stale = await client.get("/api/verification/report")
    assert stale.json()["status"] == "needs_review" and not stale.json()["matches_current_source"]
    with factory() as db:
        db.query(User).filter_by(email="admin@demo.com").update({"is_active": False})
        db.commit()
    assert (await client.get("/api/verification/report")).status_code == 401
