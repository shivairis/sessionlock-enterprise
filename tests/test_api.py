"""Tests for REST API."""

import pytest
from httpx import AsyncClient, ASGITransport
from asgi_lifespan import LifespanManager
from sessionlock.api.main import app


@pytest.fixture
async def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSIONLOCK_API_KEY", "isolated-risk-api-test-secret")
    async with LifespanManager(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                               headers={"Authorization": "Bearer isolated-risk-api-test-secret"}) as ac:
            yield ac


@pytest.mark.asyncio
async def test_health_endpoint(client):
    """Test health check endpoint."""
    response = await client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"


@pytest.mark.asyncio
async def test_risk_api_requires_key_for_declared_tenant(client, monkeypatch):
    from sessionlock.api.auth import tenant_key

    path = "/api/v1/risk/assess"
    payload = {"tenant_id": "one", "user_id": "user", "session_id": "session", "ip": "192.0.2.7", "user_agent": "Test"}
    key = tenant_key("isolated-risk-api-test-secret", "one")
    auth = {"Authorization": "Bearer " + key}
    assert (await client.post(path, json=payload)).status_code == 401
    assert (await client.post(path, headers=auth, json={**payload, "tenant_id": "two"})).status_code == 401
    assert (await client.post(path, headers=auth, json=payload, params={"tenant_id": "two"})).status_code == 403
    implicit_tenant = {key: value for key, value in payload.items() if key != "tenant_id"}
    assert (await client.post(path, headers=auth, json=implicit_tenant, params={"tenant_id": "one"})).status_code == 403
    assert (await client.post(path, headers=auth, json=payload)).status_code == 200
    monkeypatch.delenv("SESSIONLOCK_API_KEY")
    assert (await client.post(path, headers=auth, json=payload)).status_code == 503


@pytest.mark.asyncio
async def test_risk_assess_endpoint(client):
    """Test risk assessment endpoint."""
    payload = {
        "user_id": "test_user",
        "tenant_id": "default",
        "session_id": "test_session",
        "ip": "192.168.1.1",
        "user_agent": "Mozilla/5.0",
        "sensitivity": "standard",
    }
    
    response = await client.post("/api/v1/risk/assess", json=payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "action" in data
    assert data["action"] in ["allow", "step_up", "revoke", "alert"]
    assert "risk_score" in data
    assert "reason" in data
    assert "session_id" in data


@pytest.mark.asyncio
async def test_risk_assess_with_biometrics(client):
    """Test risk assessment with biometrics."""
    payload = {
        "user_id": "test_user",
        "tenant_id": "default",
        "session_id": "test_session_bio",
        "ip": "192.168.1.1",
        "user_agent": "Mozilla/5.0",
        "sensitivity": "high",
        "biometrics": {
            "keystrokes": [
                {"dwell_time": 100, "flight_time": 50, "timestamp": 1000},
                {"dwell_time": 110, "flight_time": 55, "timestamp": 1150},
            ],
            "mouse": [
                {"x": 100, "y": 100, "velocity": 10, "acceleration": 2, "timestamp": 1000},
            ],
            "touch": [],
        },
    }
    
    response = await client.post("/api/v1/risk/assess", json=payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "risk_score" in data
    assert "biometric_score" in data["risk_score"]


@pytest.mark.asyncio
async def test_session_verify_endpoint(client):
    """Test session step-up verification."""
    # First create a session by assessing risk
    assess_payload = {
        "user_id": "test_user",
        "tenant_id": "default",
        "session_id": "test_session_verify",
        "ip": "192.168.1.1",
        "user_agent": "Mozilla/5.0",
        "sensitivity": "standard",
    }
    await client.post("/api/v1/risk/assess", json=assess_payload)
    
    # Now verify with TOTP
    params = {
        "user_id": "test_user",
        "tenant_id": "default",
        "totp_code": "123456",
    }
    
    response = await client.post("/api/v1/sessions/test_session_verify/verify", params=params)
    # May return 404 if session doesn't exist, but should not 500
    assert response.status_code == 501


@pytest.mark.asyncio
async def test_biometrics_collect_endpoint(client):
    """Test biometric collection endpoint."""
    payload = {
        "user_id": "test_user",
        "tenant_id": "default",
        "session_id": "test_session",
        "keystrokes": [{"dwell_time": 100, "flight_time": 50, "timestamp": 1000}],
        "mouse": [],
        "touch": [],
    }
    
    response = await client.post("/api/v1/biometrics/collect", json=payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "status" in data


@pytest.mark.asyncio
async def test_threat_check_endpoint(client):
    """Test threat intelligence check endpoint."""
    payload = {
        "ip": "8.8.8.8",
        "tenant_id": "default",
    }
    
    response = await client.post("/api/v1/threat/check", json=payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "ip" in data
    assert "risk_score" in data
    assert "categories" in data


@pytest.mark.asyncio
async def test_analytics_summary_endpoint(client):
    """Test analytics summary endpoint."""
    response = await client.get("/api/v1/analytics/summary")
    assert response.status_code == 200
    
    data = response.json()
    assert "total_sessions" in data
    assert "active_sessions" in data


@pytest.mark.asyncio
async def test_export_events_endpoint(client):
    """Test event export endpoint."""
    response = await client.get("/api/v1/export/events?format=csv&tenant_id=default")
    assert response.status_code == 200
    
    data = response.json()
    assert "format" in data
    assert "data" in data
    assert "rows" in data
    assert data["format"] == "csv"


@pytest.mark.asyncio
async def test_model_status_endpoint(client):
    """Test model status endpoint."""
    response = await client.get("/api/v1/models/status")
    assert response.status_code == 200
    
    data = response.json()
    assert "behavioral_profiler" in data
    assert "anomaly_detector" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
