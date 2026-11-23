"""SessionLock Python SDK client."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx
from pydantic import BaseModel


class RiskAssessment(BaseModel):
    action: str
    risk_score: Dict
    reason: str
    requires_totp: bool
    session_id: str


class SessionContext(BaseModel):
    session_id: str
    user_id: str
    tenant_id: str
    ip: str
    user_agent: str
    risk_score: float
    decisions: List[Dict]


class BiometricData(BaseModel):
    keystrokes: List[Dict] = []
    mouse: List[Dict] = []
    touch: List[Dict] = []


class SessionLockClient:
    """Client for SessionLock API."""
    
    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str = None,
        timeout: float = 30.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.client = httpx.AsyncClient(
            timeout=timeout,
            headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
        )
    
    async def assess_risk(
        self,
        user_id: str,
        session_id: str,
        context: Dict,
        biometrics: BiometricData = None,
        tenant_id: str = "default",
    ) -> RiskAssessment:
        """Assess risk for a session."""
        payload = {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "session_id": session_id,
            **context,
        }
        
        if biometrics:
            payload["biometrics"] = biometrics.model_dump()
        
        resp = await self.client.post(f"{self.base_url}/api/v1/risk/assess", json=payload)
        resp.raise_for_status()
        return RiskAssessment(**resp.json())
    
    async def verify_step_up(
        self,
        session_id: str,
        user_id: str,
        totp_code: str,
        tenant_id: str = "default",
    ) -> Dict:
        """Verify step-up challenge."""
        resp = await self.client.post(
            f"{self.base_url}/api/v1/sessions/{session_id}/verify",
            json={"user_id": user_id, "tenant_id": tenant_id, "totp_code": totp_code},
        )
        resp.raise_for_status()
        return resp.json()
    
    async def get_session(self, session_id: str, tenant_id: str = "default") -> SessionContext:
        """Get session details."""
        resp = await self.client.get(f"{self.base_url}/api/v1/sessions/{session_id}")
        resp.raise_for_status()
        return SessionContext(**resp.json())
    
    async def collect_biometrics(
        self,
        user_id: str,
        session_id: str,
        biometrics: BiometricData,
        tenant_id: str = "default",
    ) -> Dict:
        """Collect biometric data."""
        payload = {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "session_id": session_id,
            **biometrics.model_dump(),
        }
        resp = await self.client.post(f"{self.base_url}/api/v1/biometrics/collect", json=payload)
        resp.raise_for_status()
        return resp.json()
    
    async def check_threat(self, ip: str, tenant_id: str = "default") -> Dict:
        """Check IP against threat intelligence."""
        resp = await self.client.post(
            f"{self.base_url}/api/v1/threat/check",
            json={"ip": ip, "tenant_id": tenant_id},
        )
        resp.raise_for_status()
        return resp.json()
    
    async def get_analytics(self, tenant_id: str = "default") -> Dict:
        """Get analytics summary."""
        resp = await self.client.get(f"{self.base_url}/api/v1/analytics/summary")
        resp.raise_for_status()
        return resp.json()
    
    async def export_events(self, tenant_id: str = "default", format: str = "csv") -> Dict:
        """Export events."""
        resp = await self.client.get(
            f"{self.base_url}/api/v1/export/events",
            params={"tenant_id": tenant_id, "format": format},
        )
        resp.raise_for_status()
        return resp.json()
    
    async def close(self):
        await self.client.aclose()
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, *args):
        await self.close()