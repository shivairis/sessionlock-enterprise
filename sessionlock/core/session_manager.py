"""Session context management: tracks session state, context, decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime
import time


@dataclass
class SessionContext:
    """Complete session context for risk assessment."""
    session_id: str
    user_id: str
    tenant_id: str
    created_at: float
    last_activity: float
    
    # Network context
    ip: str = ""
    asn: str = ""
    country: str = ""
    
    # Device context
    user_agent: str = ""
    ua_fingerprint: str = ""
    tls_channel: str = ""
    tls_fingerprint: str = ""
    
    # Behavioral context
    sensitivity: str = "low"
    action: str = ""
    
    # Decision history
    decisions: List[Dict] = field(default_factory=list)
    risk_scores: List[Dict] = field(default_factory=list)
    
    # Biometrics
    biometric_features: Dict = field(default_factory=dict)
    
    # Verification state
    verified_signals: Dict[str, int] = field(default_factory=dict)
    step_up_count: int = 0
    revoked: bool = False
    
    def to_dict(self) -> Dict:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "created_at": self.created_at,
            "last_activity": self.last_activity,
            "ip": self.ip,
            "asn": self.asn,
            "country": self.country,
            "user_agent": self.user_agent,
            "ua_fingerprint": self.ua_fingerprint,
            "tls_channel": self.tls_channel,
            "tls_fingerprint": self.tls_fingerprint,
            "sensitivity": self.sensitivity,
            "action": self.action,
            "decisions": self.decisions,
            "risk_scores": self.risk_scores,
            "biometric_features": self.biometric_features,
            "verified_signals": self.verified_signals,
            "step_up_count": self.step_up_count,
            "revoked": self.revoked,
        }
    
    @property
    def duration(self) -> float:
        return time.time() - self.created_at
    
    @property
    def idle_time(self) -> float:
        return time.time() - self.last_activity


class SessionManager:
    """Manages session lifecycle and context."""
    
    def __init__(
        self,
        idle_timeout: int = 900,  # 15 min
        absolute_timeout: int = 28800,  # 8 hours
        max_events: int = 100,
    ):
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout
        self.max_events = max_events
        
        self.sessions: Dict[str, SessionContext] = {}
        self.user_sessions: Dict[str, List[str]] = {}
    
    def create_session(
        self,
        session_id: str,
        user_id: str,
        tenant_id: str,
        context: Dict[str, Any],
    ) -> SessionContext:
        """Create new session with initial context."""
        now = time.time()
        session = SessionContext(
            session_id=session_id,
            user_id=user_id,
            tenant_id=tenant_id,
            created_at=now,
            last_activity=now,
            ip=context.get("ip", ""),
            asn=context.get("asn", ""),
            country=context.get("country", ""),
            user_agent=context.get("user_agent", ""),
            tls_channel=context.get("tls_channel", ""),
            sensitivity=context.get("sensitivity", "low"),
        )
        session.ua_fingerprint = self._fingerprint_ua(session.user_agent)
        session.tls_fingerprint = self._fingerprint_tls(session.tls_channel)
        
        self.sessions[session_id] = session
        if user_id not in self.user_sessions:
            self.user_sessions[user_id] = []
        self.user_sessions[user_id].append(session_id)
        
        return session
    
    def _fingerprint_ua(self, ua: str) -> str:
        import hashlib
        return hashlib.sha256(ua[:200].encode()).hexdigest()[:16]
    
    def _fingerprint_tls(self, tls: str) -> str:
        import hashlib
        return hashlib.sha256(tls.encode()).hexdigest()[:16]
    
    def get_session(self, session_id: str) -> Optional[SessionContext]:
        return self.sessions.get(session_id)
    
    def get_user_sessions(self, user_id: str) -> List[SessionContext]:
        session_ids = self.user_sessions.get(user_id, [])
        return [self.sessions[sid] for sid in session_ids if sid in self.sessions]
    
    def update_context(self, session_id: str, context: Dict[str, Any]) -> Optional[SessionContext]:
        """Update session context with new request info."""
        session = self.sessions.get(session_id)
        if not session:
            return None
        
        now = time.time()
        session.last_activity = now
        
        # Track context changes
        old_ip = session.ip
        old_ua = session.user_agent
        
        if "ip" in context:
            session.ip = context["ip"]
        if "asn" in context:
            session.asn = context["asn"]
        if "country" in context:
            session.country = context["country"]
        if "user_agent" in context:
            session.user_agent = context["user_agent"]
            session.ua_fingerprint = self._fingerprint_ua(session.user_agent)
        if "tls_channel" in context:
            session.tls_channel = context["tls_channel"]
            session.tls_fingerprint = self._fingerprint_tls(session.tls_channel)
        if "sensitivity" in context:
            session.sensitivity = context["sensitivity"]
        if "action" in context:
            session.action = context["action"]
        
        return session
    
    def record_decision(
        self,
        session_id: str,
        decision: str,
        risk_score: Dict,
        sensitivity: str = "low",
    ):
        """Record decision in session history."""
        session = self.sessions.get(session_id)
        if not session:
            return
        
        session.decisions.append({
            "timestamp": time.time(),
            "decision": decision,
            "sensitivity": sensitivity,
            "risk_score": risk_score.get("combined_score", 0),
        })
        
        session.risk_scores.append(risk_score)
        
        # Trim history
        if len(session.decisions) > self.max_events:
            session.decisions = session.decisions[-self.max_events:]
            session.risk_scores = session.risk_scores[-self.max_events:]
        
        if decision.lower() == "step_up":
            session.step_up_count += 1
        elif decision.lower() == "revoke":
            session.revoked = True
    
    def record_biometrics(self, session_id: str, features: Dict):
        session = self.sessions.get(session_id)
        if session:
            session.biometric_features = features
    
    def verify_signal(self, session_id: str, signal: str):
        """Mark a signal as verified (after successful step-up)."""
        session = self.sessions.get(session_id)
        if session:
            session.verified_signals[signal] = session.verified_signals.get(signal, 0) + 1
    
    def is_expired(self, session_id: str) -> bool:
        session = self.sessions.get(session_id)
        if not session:
            return True
        
        now = time.time()
        if session.idle_time > self.idle_timeout:
            return True
        if session.duration > self.absolute_timeout:
            return True
        if session.revoked:
            return True
        return False
    
    def cleanup_expired(self) -> int:
        """Remove expired sessions. Returns count removed."""
        expired = [sid for sid, s in self.sessions.items() if self.is_expired(sid)]
        for sid in expired:
            user_id = self.sessions[sid].user_id
            del self.sessions[sid]
            if user_id in self.user_sessions:
                self.user_sessions[user_id] = [s for s in self.user_sessions[user_id] if s != sid]
        return len(expired)
    
    def revoke_session(self, session_id: str) -> bool:
        session = self.sessions.get(session_id)
        if session:
            session.revoked = True
            return True
        return False
    
    def revoke_all_user_sessions(self, user_id: str) -> int:
        count = 0
        for sid in self.user_sessions.get(user_id, []):
            if self.revoke_session(sid):
                count += 1
        return count