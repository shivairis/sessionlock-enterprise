"""Additional API routes for SessionLock."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from sessionlock.core import RiskScore
from sessionlock.threat_intel import ThreatIntelAggregator

router = APIRouter()


# Mock data for demo
MOCK_TENANTS = {
    "default": {"id": "default", "name": "Default Tenant", "user_count": 1000},
    "tenant_a": {"id": "tenant_a", "name": "Tenant A", "user_count": 500},
    "tenant_b": {"id": "tenant_b", "name": "Tenant B", "user_count": 2000},
}


class TenantResponse(BaseModel):
    id: str
    name: str
    user_count: int


class ThreatCheckRequest(BaseModel):
    ip: str
    tenant_id: str = "default"


class ThreatCheckResponse(BaseModel):
    ip: str
    risk_score: float
    confidence: float
    categories: List[str]
    sources: List[str]
    is_mock: bool


@router.get("/tenants", response_model=List[TenantResponse])
async def list_tenants():
    return list(MOCK_TENANTS.values())


@router.get("/tenants/{tenant_id}", response_model=TenantResponse)
async def get_tenant(tenant_id: str):
    if tenant_id not in MOCK_TENANTS:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return MOCK_TENANTS[tenant_id]


@router.post("/threat/check", response_model=ThreatCheckResponse)
async def check_threat(request: ThreatCheckRequest):
    """Check IP against threat intelligence."""
    from sessionlock.api.main import threat_intel
    
    if not threat_intel:
        raise HTTPException(status_code=503, detail="Threat intelligence unavailable")
    
    result = await threat_intel.check_ip(request.ip)
    if not result:
        return ThreatCheckResponse(
            ip=request.ip,
            risk_score=0.0,
            confidence=0.0,
            categories=[],
            sources=[],
            is_mock=False,
        )
    
    return ThreatCheckResponse(
        ip=result.ip,
        risk_score=result.risk_score,
        confidence=result.confidence,
        categories=result.categories,
        sources=result.sources,
        is_mock=result.is_mock,
    )


@router.get("/threat/blocklist")
async def get_blocklist(tenant_id: str = "default"):
    """Get current blocklist for tenant."""
    # In real app, fetch from tenant_isolation
    return {
        "tenant_id": tenant_id,
        "source": "synthetic_demo",
        "blocklist": [
            {"ip": "192.168.1.100", "reason": "credential_stuffing", "added_at": 1234567890},
            {"ip": "10.0.0.50", "reason": "session_hijack", "added_at": 1234567900},
        ],
    }


@router.post("/threat/blocklist")
async def add_to_blocklist(
    tenant_id: str,
    ip: str,
    reason: str,
    risk_score: float = 0.9,
):
    """Add IP to tenant blocklist."""
    # In real app, update local blocklist provider
    raise HTTPException(501, "Persistent blocklist provider is not configured")


@router.get("/analytics/summary")
async def analytics_summary(tenant_id: str = "default", hours: int = Query(24, ge=1, le=720)):
    from sessionlock.api.main import session_manager, audit_log
    import time
    sessions = [s for s in session_manager.sessions.values() if s.tenant_id == tenant_id]
    events = audit_log.get_events(tenant_id, limit=10000)
    recent = [e for e in events if e.timestamp >= time.time() - hours * 3600]
    assessments = [e for e in recent if e.event_type == "risk_assessment"]
    scores = [e.data.get("risk_score", 0) for e in assessments]
    return {"tenant_id": tenant_id, "source": "local_records", "hours": hours,
            "total_sessions": len(sessions), "active_sessions": sum(not s.revoked for s in sessions),
            "assessments": len(assessments),
            "step_ups_24h": sum(e.data.get("action") == "step_up" for e in assessments),
            "revokes_24h": sum(e.data.get("action") == "revoke" for e in assessments),
            "avg_risk_score": sum(scores) / len(scores) if scores else 0,
            "threat_intel_mode": "mock"}


@router.get("/analytics/risk-trend")
async def risk_trend(
    tenant_id: str = "default",
    hours: int = 24,
    interval: str = "1h",
):
    """Get risk score trend for charting."""
    import random
    import time
    
    now = time.time()
    points = []
    for i in range(hours):
        ts = now - (hours - i) * 3600
        points.append({
            "timestamp": ts,
            "avg_risk": round(0.1 + random.random() * 0.15, 3),
            "step_ups": random.randint(0, 5),
            "revokes": random.randint(0, 1),
        })
    
    return {"tenant_id": tenant_id, "interval": interval, "data": points, "source": "synthetic_demo"}


@router.get("/analytics/attack-heatmap")
async def attack_heatmap(tenant_id: str = "default", hours: int = 24):
    """Get geographic attack heatmap data."""
    import random
    
    countries = ["US", "CN", "RU", "BR", "IN", "DE", "FR", "GB", "JP", "KR", "NL", "CA"]
    data = []
    for c in countries:
        data.append({
            "country": c,
            "attacks": random.randint(0, 50),
            "risk_score": round(random.random() * 0.5, 2),
        })
    
    return {"tenant_id": tenant_id, "hours": hours, "data": data, "source": "synthetic_demo"}


@router.get("/export/events")
async def export_events(
    tenant_id: str = "default",
    start_time: float = None,
    end_time: float = None,
    format: str = "csv",
):
    """Export events for forensic analysis."""
    from sessionlock.api.main import audit_log
    import csv, io, json
    events = audit_log.get_events(tenant_id, limit=10000)
    events = [e.to_dict() for e in events if (start_time is None or e.timestamp >= start_time) and (end_time is None or e.timestamp <= end_time)]
    if format == "json":
        return {"format": format, "data": events, "rows": len(events)}
    if format != "csv":
        raise HTTPException(400, "Supported formats: csv, json")
    output = io.StringIO()
    fields = ["timestamp", "actor_id", "resource_id", "event_type", "data"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for event in events:
        writer.writerow({**event, "data": json.dumps(event["data"], sort_keys=True)})
    return {"format": format, "data": output.getvalue(), "rows": len(events)}


@router.get("/models/status")
async def model_status(tenant_id: str = "default"):
    """Get ML model status."""
    from sessionlock.api.main import behavioral_profiler, profile_store
    
    return {
        "behavioral_profiler": {
            "profiles_loaded": len(behavioral_profiler.profiles) if behavioral_profiler else 0,
            "min_observations": 50,
        },
        "anomaly_detector": {
            "status": "collecting" if behavioral_profiler and behavioral_profiler.profiles else "no_profiles",
            "last_trained": None,
        },
    }


@router.post("/models/retrain")
async def retrain_models(tenant_id: str = "default"):
    """Trigger model retraining."""
    raise HTTPException(501, "No training worker configured")