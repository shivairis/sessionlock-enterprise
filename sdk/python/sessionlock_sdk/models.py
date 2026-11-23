"""SessionLock SDK models."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RiskScoreComponents(BaseModel):
    combined_score: float
    heuristic_score: float
    behavioral_score: float
    threat_score: float
    biometric_score: float
    confidence: float
    threshold: float
    exceeds_threshold: bool
    anomalies: List[Dict[str, Any]]
    threat_details: Optional[Dict] = None
    biometric_details: Optional[Dict] = None
    profile_stats: Dict = {}


class RiskAssessment(BaseModel):
    action: str
    risk_score: RiskScoreComponents
    reason: str
    requires_totp: bool
    session_id: str


class SessionContext(BaseModel):
    session_id: str
    user_id: str
    tenant_id: str
    created_at: float
    last_activity: float
    ip: str
    asn: str
    country: str
    user_agent: str
    ua_fingerprint: str
    tls_channel: str
    tls_fingerprint: str
    sensitivity: str
    action: str
    decisions: List[Dict] = []
    risk_scores: List[Dict] = []
    biometric_features: Dict = {}
    verified_signals: Dict[str, int] = {}
    step_up_count: int = 0
    revoked: bool = False


class BiometricData(BaseModel):
    keystrokes: List[Dict] = Field(default_factory=list)
    mouse: List[Dict] = Field(default_factory=list)
    touch: List[Dict] = Field(default_factory=list)


class ThreatIntelResult(BaseModel):
    ip: str
    risk_score: float
    confidence: float
    categories: List[str]
    sources: List[str]
    is_mock: bool = False


class AnalyticsSummary(BaseModel):
    total_sessions: int
    active_sessions: int
    step_ups_24h: int
    revokes_24h: int
    threat_hits_24h: int
    biometric_anomalies_24h: int
    avg_risk_score: float
    top_attack_types: Dict[str, int]


class ModelStatus(BaseModel):
    behavioral_profiler: Dict
    anomaly_detector: Dict