import re
from uuid import uuid4

import pytest

from tests.test_demo import demo_client, login
from app.models import ConnectedWebsite, Tenant, User
from app.website_security import digest

API = "/api/integrations/v1/"
BASELINE = {"ip": "192.0.2.10", "device": "primary-device", "typing_ms": 100}


async def register(client, name, origin):
    response = await client.post("/websites", data={"name": name, "origin": origin})
    assert response.status_code == 200, response.text
    key = re.search(r"value=\"(slw_[A-Za-z0-9_-]+)\"", response.text)[1]
    site_id = re.search(r'href="/websites/([0-9a-f-]+)"', response.text)[1]
    assert response.headers["Cache-Control"] == "no-store"
    return site_id, key


def headers(key, ref):
    return {"Authorization": "Bearer " + key, "X-Session-Reference": ref}


@pytest.mark.asyncio
async def test_website_api_enforces_scoped_sessions_and_rotates_recovery(demo_client, monkeypatch):
    client, factory = demo_client
    monkeypatch.setenv("SESSIONLOCK_NETWORK_INVENTORY", '{"192.0.2.0/24":{"country":"IN","asn":"AS64496"},'
                                                       '"203.0.113.0/24":{"country":"SG","asn":"AS64497"}}')
    await login(client, factory)
    site, key = await register(client, "Employee portal", "https://portal.example.test")
    other, other_key = await register(client, "Payroll", "https://payroll.example.test")
    auth = headers(key, uuid4().hex)
    assert (await client.get(API + "health")).status_code == 401
    healthy = await client.get(API + "health", headers={"Authorization": "Bearer " + key})
    assert healthy.status_code == 200 and healthy.json()["origin"] == "https://portal.example.test"
    with factory() as db:
        assert db.get(ConnectedWebsite, site).key_digest == digest(key)
    assert (await client.post(API + "baseline", json=BASELINE)).status_code == 401
    assert (await client.post(API + "baseline", headers={**auth, "Origin": "http://demo"}, json=BASELINE)).status_code == 403
    capture = await client.post(API + "baseline", headers=auth, json=BASELINE)
    assert capture.status_code == 201, capture.text
    first = capture.json()["id"]
    assert (await client.post(API + "baseline", headers=auth, json=BASELINE)).status_code == 409
    assert (await client.post(API + "check", headers=headers(other_key, auth["X-Session-Reference"]),
                              json=BASELINE)).status_code == 404
    assert (await client.post(API + "check", headers=auth, json=BASELINE)).status_code == 200
    step = await client.post(API + "check", headers=auth, json={**BASELINE, "ip": "192.0.2.82"})
    assert step.status_code == 403 and step.json()["decision"]["rule"] == "IP_CHANGE"
    held = await client.post(API + "check", headers=auth, json=BASELINE)
    assert held.status_code == 403 and held.json()["decision"]["restriction_retained"]
    pause = await client.post(API + "check", headers=auth, json={**BASELINE, "ip": "203.0.113.44"})
    assert pause.status_code == 423 and pause.json()["decision"]["changes"] == ["IP", "Country", "ASN"]
    replacement = uuid4().hex
    recovered = await client.post(API + "recover", headers=auth,
                                  json={**BASELINE, "ip": "203.0.113.44", "replacement": replacement})
    assert recovered.status_code == 201 and recovered.json()["baseline"]["country"] == "SG"
    assert (await client.post(API + "check", headers=auth, json=BASELINE)).status_code == 401
    assert (await client.post(API + "recover", headers=auth,
                              json={**BASELINE, "replacement": uuid4().hex})).status_code == 409
    successor = headers(key, replacement)
    second = recovered.json()["id"]
    blocked = await client.post(API + "check", headers=successor,
                                 json={**BASELINE, "ip": "203.0.113.82", "device": "another-device", "typing_ms": 200})
    assert blocked.status_code == 401 and blocked.json()["decision"]["rule"] == "MULTI_SIGNAL_REVOKE"
    assert (await client.get(f"/api/websites/{other}/sessions/{first}")).status_code == 404
    evidence = await client.get(f"/websites/{site}/sessions/{second}/evidence")
    assert evidence.status_code == 200 and len(evidence.json()["events"]) == 2
    assert "attachment" in evidence.headers["content-disposition"]
    rotated = await client.post(f"/websites/{site}/key", data={"operation": "rotate"})
    assert rotated.status_code == 200 and key not in rotated.text
    assert (await client.post(API + "check", headers=successor, json=BASELINE)).status_code == 401
    new_key = re.search(r'value="(slw_[A-Za-z0-9_-]+)"', rotated.text)[1]
    assert (await client.post(f"/websites/{site}/key", data={"operation": "disable"})).status_code == 303
    denied = await client.post(API + "baseline", headers=headers(new_key, uuid4().hex), json=BASELINE)
    assert denied.status_code == 401


@pytest.mark.asyncio
async def test_practice_console_auditor_and_admin_permissions(demo_client):
    client, factory = demo_client
    await login(client, factory)
    r = await client.post("/websites/practice")
    assert r.status_code == 303
    url = r.headers["location"]
    assert "Send protected request" in (await client.get(url)).text
    api = "/api" + url
    seeded = (await client.get(api + "/sessions")).json()["sessions"]
    assert {row["state"] for row in seeded} == {"active", "challenged", "paused", "revoked"}
    capture = await client.post(api + "/practice", json={"profile": "ipv6"})
    assert capture.status_code == 201 and capture.json()["baseline"]["ip_version"] == 6
    ref = capture.json()["id"]
    await client.get("/logout")
    await login(client, factory, "auditor")
    assert "Send protected request" not in (await client.get(url)).text
    assert (await client.post(api + f"/sessions/{ref}/revoke")).status_code == 403
    assert (await client.post(api + "/practice", json={"profile": "mobile"})).status_code == 403
    assert (await client.post("/websites", data={"name": "Forbidden", "origin": "https://example.test"})).status_code == 403
    export = await client.get(url + f"/sessions/{ref}/evidence")
    assert export.status_code == 200 and export.json()["events"][0]["hash"]
    await client.get("/logout")
    await login(client, factory)
    assert (await client.post(api + f"/sessions/{ref}/revoke")).json()["state"] == "revoked"
    assert (await client.post(api + f"/practice/{ref}", json={"profile": "office"})).status_code == 401
    with factory() as db:
        db.add(Tenant(id="separate", name="Separate organization", slug="separate"))
        db.flush()
        db.query(User).filter_by(email="admin@demo.com").update({"tenant_id": "separate"})
        db.commit()
    assert (await client.get(url)).status_code == 404
    assert (await client.get(api + f"/sessions/{ref}")).status_code == 404


@pytest.mark.asyncio
async def test_dashboard_reports_live_connected_policy_events(demo_client):
    client, factory = demo_client
    await login(client, factory)
    site, key = await register(client, "Employee portal", "https://portal.example.test")
    before = (await client.get("/api/security/live?overview=true")).json()
    auth = headers(key, uuid4().hex)
    created = await client.post(API + "baseline", headers=auth, json=BASELINE)
    assert created.status_code == 201
    assert (await client.post(API + "check", headers=auth, json=BASELINE)).status_code == 200
    assert (await client.post(API + "check", headers=auth, json={**BASELINE, "ip": "192.0.2.82"})).status_code == 403
    overview = (await client.get("/api/security/live?overview=true")).json()
    assert overview["metrics"]["connected_sites"] == 1
    assert overview["outcomes"]["step_up"] == before["outcomes"]["step_up"] + 1
    assert sum(bucket["password"] for bucket in overview["sign_ins"]) == 1
    assert overview["metrics"]["restricted"] == before["metrics"]["restricted"] + 1
    assert sum(row["allowed"] for row in overview["trend"]) == sum(row["allowed"] for row in before["trend"]) + 1
    assert overview["events"][0]["source"] == "Employee portal"
    assert overview["events"][0]["url"] == f"/websites/{site}?session={created.json()['id']}"
    dashboard = await client.get("/dashboard")
    assert dashboard.status_code == 200
    assert all(title in dashboard.text for title in ("Policy activity", "Sign-in activity", "Enforcement outcomes"))
    await client.get("/logout")
    await login(client, factory, "auditor")
    personal = (await client.get("/api/security/live?overview=true")).json()
    assert personal["metrics"]["connected_sites"] == 0
    assert personal["outcomes"]["step_up"] == 0
    assert sum(bucket["password"] for bucket in personal["sign_ins"]) == 1
    assert all(event["source"] != "Employee portal" for event in personal["events"])
