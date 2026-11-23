import httpx
import os
from typing import Optional, Dict, Any
from dataclasses import dataclass
from sessionlock.api.auth import tenant_key

SESSIONLOCK_API_URL = os.getenv("SESSIONLOCK_API_URL", "http://localhost:8000")


@dataclass
class RiskScore:
    combined_score: float
    heuristic_score: float
    behavioral_score: float
    threat_score: float
    biometric_score: float
    confidence: float
    threshold: float
    exceeds_threshold: bool
    anomalies: list[Dict[str, Any]]
    threat_details: Optional[Dict] = None
    biometric_details: Optional[Dict] = None
    profile_stats: Optional[Dict] = None


@dataclass
class RiskAssessment:
    session_id: str
    risk_score: RiskScore
    action: str
    reason: str
    requires_totp: bool
    step_up_methods: list[str] = None
    
    def __post_init__(self):
        if self.step_up_methods is None:
            self.step_up_methods = ["totp"] if self.requires_totp else []


class SessionLockClient:
    def __init__(self, api_url: str = SESSIONLOCK_API_URL, api_key: Optional[str] = None):
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key or os.getenv("SESSIONLOCK_API_KEY")
        self.client = httpx.AsyncClient(timeout=5.0)
    
    def _headers(self, tenant_id: str = "default") -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        key = self.api_key or os.getenv("SESSIONLOCK_API_KEY")
        if key:
            headers["Authorization"] = "Bearer " + tenant_key(key, tenant_id)
        return headers
    
    async def close(self):
        await self.client.aclose()
    
    async def assess_risk(
        self,
        session_id: str,
        tenant_id: str,
        user_id: str,
        ip_address: str,
        user_agent: str,
        action: str,
        resource: str,
        metadata: Optional[Dict] = None
    ) -> RiskAssessment:
        payload = {
            "session_id": session_id,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "ip": ip_address,
            "user_agent": user_agent,
            "action": action,
            "metadata": metadata or {},
            "sensitivity": "high" if resource == "funds" else "low",
        }
        resp = await self.client.post(
            f"{self.api_url}/api/v1/risk/assess",
            json=payload,
            headers=self._headers(tenant_id)
        )
        resp.raise_for_status()
        data = resp.json()
        return RiskAssessment(
            session_id=data["session_id"],
            risk_score=RiskScore(**data["risk_score"]),
            action=data["action"],
            reason=data["reason"],
            requires_totp=data.get("requires_totp", False),
            step_up_methods=data.get("step_up_methods", ["totp"] if data.get("requires_totp") else [])
        )
    
    async def verify_step_up(
        self,
        session_id: str,
        method: str,
        code: str
    ) -> Dict[str, Any]:
        payload = {
            "session_id": session_id,
            "method": method,
            "code": code
        }
        resp = await self.client.post(
            f"{self.api_url}/api/v1/risk/step-up/verify",
            json=payload,
            headers=self._headers()
        )
        resp.raise_for_status()
        return resp.json()
    
    async def submit_biometrics(
        self,
        session_id: str,
        keystroke_features: Optional[Dict] = None,
        mouse_features: Optional[Dict] = None,
        touch_features: Optional[Dict] = None,
        user_id: str = "",
        tenant_id: str = "default"
    ) -> Dict[str, Any]:
        payload = {
            "session_id": session_id,
            "user_id": user_id,
            "tenant_id": tenant_id,
            "keystrokes": [{"dwell_time": d, "flight_time": f} for d, f in __import__("itertools").zip_longest((keystroke_features or {}).get("dwell_times", []), (keystroke_features or {}).get("flight_times", []), fillvalue=0)],
            "mouse": [{"velocity": v} for v in (mouse_features or {}).get("velocities", [])],
            "touch": [{"pressure": v} for v in (touch_features or {}).get("pressures", [])]
        }
        resp = await self.client.post(
            f"{self.api_url}/api/v1/biometrics/collect",
            json=payload,
            headers=self._headers(tenant_id)
        )
        resp.raise_for_status()
        return resp.json()
    
    async def check_threat_intel(self, ip: str) -> Dict[str, Any]:
        resp = await self.client.post(
            f"{self.api_url}/api/v1/threat/check",
            json={"ip": ip},
            headers=self._headers()
        )
        resp.raise_for_status()
        return resp.json()
    
    async def get_model_status(self) -> Dict[str, Any]:
        resp = await self.client.get(
            f"{self.api_url}/api/v1/models/status",
            headers=self._headers()
        )
        resp.raise_for_status()
        return resp.json()
    
    async def get_analytics(self, tenant_id: str, hours: int = 24) -> Dict[str, Any]:
        resp = await self.client.get(
            f"{self.api_url}/api/v1/analytics/summary",
            params={"tenant_id": tenant_id, "hours": hours},
            headers=self._headers(tenant_id)
        )
        resp.raise_for_status()
        return resp.json()


sessionlock_client = SessionLockClient()