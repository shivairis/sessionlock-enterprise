import re
from uuid import uuid4

import pytest

from tests.test_connected_websites import API, BASELINE, headers, register
from tests.test_demo import demo_client, login
from app.secret_storage import session_digest
from app.audit import verify_audit
from app.models import AuditLog, Session, Tenant
from app.policy import resolve_policy


async def draft(client, scope, **overrides):
    response = await client.get("/policies", params={"scope": scope})
    assert response.status_code == 200, response.text
    revision = re.search(r'name="revision" value="([a-f0-9]+)"', response.text)[1]
    return {
        "scope": scope, "revision": revision, "challenge": 32, "pause": 75, "revoke": 95,
        "relocation": "pause", "multi_signal": "revoke", "ip_change": "step_up", **overrides,
    }


@pytest.mark.asyncio
async def test_preview_and_rollback_website_override(demo_client, monkeypatch):
    client, factory = demo_client
    monkeypatch.setenv("SESSIONLOCK_NETWORK_INVENTORY", '{"192.0.2.0/24":{"country":"IN","asn":"AS64496"}}')
    await login(client, factory)
    site, key = await register(client, "Portal", "https://example.test")
    other, other_key = await register(client, "Payroll", "https://payroll.example.test")
    workspace = await draft(client, "workspace", challenge=20)
    assert (await client.post("/policies", data={**workspace, "operation": "publish"})).status_code == 303
    connected = await draft(client, "connected", ip_change="pause", device_change="revoke")
    assert (await client.post("/policies", data={**connected, "operation": "publish"})).status_code == 303
    local = await draft(client, site, ip_change="score", challenge=5, pause=10, revoke=20)
    preview = await client.post("/policies", data={**local, "operation": "preview"})
    assert preview.status_code == 200 and "Scenario preview" in preview.text and "SCORE REVOKE" in preview.text
    assert "Policy impact preview" in preview.text and "800 benign and 800 attack" in preview.text
    invalid = await client.post("/policies", data={**local, "pause": 5, "operation": "publish"})
    assert invalid.status_code == 422
    assert (await client.post("/policies", data={**local, "operation": "publish"})).status_code == 303
    assert (await client.post("/policies", data={**local, "operation": "publish"})).status_code == 409
    with factory() as db:
        tenant = db.query(Tenant).one()
        assert resolve_policy(tenant.settings, "workspace")[0]["challenge"] == .20
        assert resolve_policy(tenant.settings, other)[1] == "connected"
        assert resolve_policy(tenant.settings, site)[1] == site
        change = db.query(AuditLog).filter_by(resource_id=site, action="session_policy_published").one()

    async def check(key, status):
        auth = headers(key, uuid4().hex)
        assert (await client.post(API + "baseline", headers=auth, json=BASELINE)).status_code == 201
        response = await client.post(API + "check", headers=auth, json={**BASELINE, "ip": "192.0.2.82"})
        assert response.status_code == status, response.text
        return response.json()["decision"]

    assert (await check(key, 401))["rule"] == "SCORE_REVOKE"
    assert (await check(other_key, 423))["policy_scope"] == "connected"
    device_auth = headers(other_key, uuid4().hex)
    assert (await client.post(API + "baseline", headers=device_auth, json=BASELINE)).status_code == 201
    device = await client.post(API + "check", headers=device_auth, json={**BASELINE, "device": "new-registered-device"})
    assert device.status_code == 401 and device.json()["decision"]["rule"] == "DEVICE_CHANGE"
    latest = await draft(client, site)
    rollback = await client.post("/policies/rollback", data={"scope": site, "revision": latest["revision"], "change_id": change.id})
    assert rollback.status_code == 303
    assert (await check(key, 423))["policy_scope"] == "connected"
    with factory() as db:
        assert verify_audit(db, db.query(Tenant).one().id)["valid"]
    await client.get("/logout")
    await login(client, factory, "auditor")
    assert (await client.get("/policies")).status_code == 403
    assert (await client.post("/policies", data={**local, "operation": "publish"})).status_code == 403


@pytest.mark.asyncio
async def test_manual_session_hold_release_and_permanent_revocation(demo_client):
    client, factory = demo_client
    await login(client, factory)
    admin_token = client.cookies["session_token"]
    site, key = await register(client, "Portal", "https://example.test")
    auth = headers(key, uuid4().hex)
    external = await client.post(API + "baseline", headers=auth, json=BASELINE)
    website_action = f"/api/websites/{site}/sessions/{external.json()['id']}/"
    assert (await client.post(website_action + "pause")).json()["state"] == "held"
    assert (await client.post(API + "check", headers=auth, json=BASELINE)).status_code == 423
    replacement = {**BASELINE, "replacement": uuid4().hex}
    assert (await client.post(API + "recover", headers=auth, json=replacement)).status_code == 409
    assert (await client.post(website_action + "release")).json()["state"] == "paused"
    assert (await client.post(API + "recover", headers=auth, json=replacement)).status_code == 201
    assert (await client.post(website_action + "release")).status_code == 409
    successor_auth = headers(key, replacement["replacement"])
    checked = await client.post(API + "check", headers=successor_auth, json=BASELINE)
    successor_path = f"/api/websites/{site}/sessions/{checked.json()['id']}/revoke"
    assert (await client.post(successor_path)).json()["state"] == "revoked"
    assert (await client.post(API + "check", headers=successor_auth, json=BASELINE)).status_code == 401

    code = await login(client, factory, "operator")
    operator_token = client.cookies["session_token"]
    with factory() as db:
        target = db.query(Session).filter_by(session_token=session_digest(operator_token)).one().id
    admin_headers = {"Authorization": "Bearer " + admin_token}
    desk = "/policies/sessions"
    assert "operator@demo.com" in (await client.get(desk, headers=admin_headers)).text
    path = f"{desk}/{target}/"
    assert (await client.post(path + "pause", headers=admin_headers)).status_code == 303
    assert (await client.get("/api/security/live")).status_code == 423
    assert "administrator placed this session on hold" in (await client.get("/session/verify")).text
    assert (await client.post("/session/verify", data={"password": "operator123", "code": code})).status_code == 423
    assert (await client.post(path + "release", headers=admin_headers)).status_code == 303
    assert (await client.post("/session/verify", data={"password": "wrong", "code": code})).status_code == 403
    assert (await client.post("/session/verify", data={"password": "operator123", "code": code})).status_code == 303
    assert client.cookies["session_token"] != operator_token
    assert (await client.post(path + "release", headers=admin_headers)).status_code == 409
    with factory() as db:
        successor = db.query(Session).filter_by(session_token=session_digest(client.cookies["session_token"])).one().id
    assert (await client.post(f"{desk}/{successor}/revoke", headers=admin_headers)).status_code == 303
    assert (await client.get("/api/security/live")).status_code == 401


@pytest.mark.asyncio
async def test_workspace_score_policy_applies_to_live_drift(demo_client):
    client, factory = demo_client
    await login(client, factory)
    config = await draft(client, "workspace", ip_change="score", challenge=5, pause=10, revoke=20)
    assert (await client.post("/policies", data={**config, "operation": "publish"})).status_code == 303
    with factory() as db:
        db.query(Session).update({"ip_address": "192.0.2.10"})
        db.commit()
    assert (await client.get("/api/security/live")).status_code == 401
    with factory() as db:
        event = db.query(AuditLog).filter_by(action="session_risk_decision").one()
        assert event.details["rule"] == "SCORE_REVOKE"


@pytest.mark.asyncio
async def test_model_policy_challenges_from_live_observations(demo_client):
    from app.models import BiometricData, RequestObservation

    client, factory = demo_client
    authenticator = await login(client, factory)
    config = await draft(client, "workspace", challenge=65, restrict=75, pause=85,
                         revoke=97, ml_mode="step_up", ml_threshold=85)
    assert (await client.post("/policies", data={**config, "operation": "publish"})).status_code == 303
    baseline = {"dwell_times": [100] * 35, "flight_times": [50] * 35}
    assert (await client.post("/api/biometrics/enroll", json={"consent": True, "keystroke_features": baseline})).status_code == 200
    with factory() as db:
        session = db.query(Session).one()
        db.add_all([RequestObservation(id=str(uuid4()), session_id=session.id, tenant_id=session.tenant_id)
                    for _ in range(40)])
        db.add(BiometricData(id=str(uuid4()), session_id=session.id,
                             keystroke_features={"dwell_times": [140] * 12, "flight_times": [90] * 12}))
        db.commit()
    protected = await client.get("/transfer")
    assert protected.status_code == 303 and protected.headers["location"] == "/session/verify"
    assert (await client.get("/api/inspection/live")).status_code == 403
    with factory() as db:
        assert db.query(Session).one().status == "challenged"
        event = db.query(AuditLog).filter_by(action="session_risk_decision").one()
        assert event.details["rule"] == "ML_CORROBORATED_STEP_UP"
        assert event.details["source"] == "authenticated_session_observations"
    old_token = client.cookies["session_token"]
    recovered = await client.post("/session/verify", data={"password": "admin123", "code": authenticator})
    assert recovered.status_code == 303
    assert client.cookies["session_token"] != old_token
    assert (await client.get("/api/inspection/live")).status_code == 200
    assert (await client.get("/api/inspection/live", headers={"Authorization": "Bearer " + old_token})).status_code == 401


@pytest.mark.asyncio
async def test_connected_model_policy_challenges_site_session(demo_client):
    client, factory = demo_client
    await login(client, factory)
    site, key = await register(client, "Portal", "https://example.test")
    policy = await draft(client, site, challenge=65, restrict=75, pause=85,
                         revoke=97, ml_mode="step_up", ml_threshold=85)
    assert (await client.post("/policies", data={**policy, "operation": "publish"})).status_code == 303
    auth = headers(key, uuid4().hex)
    assert (await client.post(API + "baseline", headers=auth, json=BASELINE)).status_code == 201
    check = await client.post(API + "check", headers=auth, json={**BASELINE, "typing_ms": 179, "requests_per_minute": 43})
    assert check.status_code == 403
    assert check.json()["decision"]["rule"] == "ML_CORROBORATED_STEP_UP"
    assert check.json()["state"] == "challenged"
