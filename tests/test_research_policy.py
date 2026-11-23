"""Research policy uses the selected artifact through protected application entry points."""

import pytest

from tests.test_demo import demo_client, login
from tests.test_policy_studio import draft
from tests.test_connected_websites import API, BASELINE, headers, register
from app.models import AuditLog, BiometricData, BiometricProfile, Session
from app.policy import RULE_ACTIONS, decide
from app.intelligence import Signals


async def research_policy(client, scope):
    config = await draft(client, scope, challenge=72, restrict=90, pause=95, revoke=99,
                         scoring_mode="research", relocation="score", multi_signal="score",
                         ip_change="score", user_agent_change="score", device_change="score")
    result = await client.post("/policies", data={**config, "operation": "preview"})
    assert result.status_code == 200
    assert "Policy impact preview" in result.text
    assert (await client.post("/policies", data={**config, "operation": "publish"})).status_code == 303


@pytest.mark.asyncio
async def test_workspace_research_allows_benign_change_and_blocks_live_drift(demo_client):
    client, factory = demo_client
    code = await login(client, factory)
    await research_policy(client, "workspace")
    with factory() as db:
        session = db.query(Session).one()
        session.ip_address = "192.0.2.10"
        db.commit()
    live = await client.get("/api/security/live")
    assert live.status_code == 200
    assert live.json()["ml"]["model_version"] == "4.0.0"
    with factory() as db:
        session = db.query(Session).one()
        session.ip_address = "127.0.0.1"
        db.add(BiometricProfile(user_id=session.user_id, tenant_id=session.tenant_id, enabled=True,
            baseline={"means": [100, 50, 0], "stds": [10, 10, 10], "counts": [35, 35, 0]}))
        db.add(BiometricData(id="research-drift", session_id=session.id,
            keystroke_features={"dwell_times": [140] * 35, "flight_times": [90] * 35}))
        db.commit()
    assert (await client.get("/api/inspection/live")).status_code == 423
    assert (await client.get("/transfer")).headers["location"] == "/session/verify"
    with factory() as db:
        assert db.query(Session).one().status == "paused"
        event = db.query(AuditLog).filter_by(action="session_risk_decision").one()
        assert event.details["model_version"] == "4.0.0"
        assert len(event.details["model_artifact_sha256"]) == 64
    token = client.cookies["session_token"]
    assert (await client.post("/session/verify", data={"password": "admin123", "code": code})).status_code == 303
    assert client.cookies["session_token"] != token
    assert (await client.get("/api/inspection/live")).status_code == 200


@pytest.mark.asyncio
async def test_connected_research_uses_same_model_and_decision(demo_client):
    client, factory = demo_client
    await login(client, factory)
    site, key = await register(client, "Research portal", "https://research.example.test")
    await research_policy(client, site)
    auth = headers(key, "research-session-reference")
    assert (await client.post(API + "baseline", headers=auth, json=BASELINE)).status_code == 201
    benign = await client.post(API + "check", headers=auth, json={**BASELINE, "ip": "192.0.2.82"})
    assert benign.status_code == 200
    drift = await client.post(API + "check", headers=auth, json={**BASELINE, "typing_ms": 180})
    assert drift.status_code == 423
    assert drift.json()["decision"]["model"]["model_version"] == "4.0.0"


def test_probability_alone_cannot_revoke_in_research_mode():
    policy = {"score_method": "model", "challenge": .72, "restrict": .90, "revoke": .95,
              "score_revoke": .99, "rules": dict.fromkeys(RULE_ACTIONS, "score")}
    assert decide(Signals(), .999, policy).action == "pause"
    assert decide(Signals(new_network=1, biometric_deviation=.9), .999, policy).action == "revoke"
    assert decide(Signals(new_network=1), .001, {**policy, "rules": RULE_ACTIONS}).action == "step_up"


@pytest.mark.asyncio
async def test_research_model_lab_and_report_are_access_controlled(demo_client):
    client, factory = demo_client
    assert (await client.get("/api/intelligence/research")).status_code == 401
    await login(client, factory, "analyst")
    report = await client.get("/api/intelligence/research")
    assert report.status_code == 200
    assert report.json()["risk"]["candidate"]["version"] == "4.0.0"
    page = await client.get("/intelligence")
    assert page.status_code == 200 and "Withheld scenario evaluation" in page.text
    result = await client.post("/api/intelligence/analyze", json={"risk_model": "4.0.0", "biometric_deviation": .8})
    assert result.status_code == 200 and result.json()["model_version"] == "4.0.0"
