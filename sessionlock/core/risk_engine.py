"""Unified risk engine: combines heuristic, behavioral, threat intel, biometrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from time import localtime

import numpy as np

from sessionlock.ml.behavioral_profiler import BehavioralProfiler
from sessionlock.threat_intel import ThreatIntelAggregator, ThreatIntelResult


@dataclass
class RiskScore:
    """Complete risk assessment with explainable breakdown."""
    combined_score: float  # 0-1 final score
    heuristic_score: float
    behavioral_score: float
    threat_score: float
    biometric_score: float
    confidence: float
    threshold: float
    exceeds_threshold: bool
    anomalies: List[Dict[str, Any]]
    threat_details: Optional[ThreatIntelResult] = None
    biometric_details: Optional[Dict] = None
    profile_stats: Dict = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return {
            "combined_score": self.combined_score,
            "heuristic_score": self.heuristic_score,
            "behavioral_score": self.behavioral_score,
            "threat_score": self.threat_score,
            "biometric_score": self.biometric_score,
            "confidence": self.confidence,
            "threshold": self.threshold,
            "exceeds_threshold": self.exceeds_threshold,
            "anomalies": self.anomalies,
            "threat_details": self.threat_details.to_dict() if self.threat_details else None,
            "biometric_details": self.biometric_details,
            "profile_stats": self.profile_stats,
        }


class RiskEngine:
    """Unified risk scoring combining all signals."""
    
    # Weights for score fusion (must sum to 1.0)
    WEIGHTS = {
        "heuristic": 0.25,
        "behavioral": 0.30,
        "threat": 0.25,
        "biometric": 0.20,
    }
    
    def __init__(
        self,
        behavioral_profiler: Optional[BehavioralProfiler] = None,
        threat_intel: Optional[ThreatIntelAggregator] = None,
        step_up_threshold: float = 0.3,
        revoke_threshold: float = 0.7,
        enable_biometrics: bool = True,
        enable_threat_intel: bool = True,
    ):
        self.behavioral_profiler = behavioral_profiler or BehavioralProfiler()
        self.threat_intel = threat_intel
        self.step_up_threshold = step_up_threshold
        self.revoke_threshold = revoke_threshold
        self.enable_biometrics = enable_biometrics
        self.enable_threat_intel = enable_threat_intel
        
        # Heuristic weights (matching original SessionLock)
        self.ip_weight = 0.6
        self.ua_weight = 0.4
        
        # User baselines for heuristic
        self.user_baselines: Dict[str, Dict] = {}
    
    def learn_baseline(self, user_id: str, context: Dict[str, Any]):
        """Update user baseline from observed context."""
        if user_id not in self.user_baselines:
            self.user_baselines[user_id] = {
                "ips": set(),
                "asns": set(),
                "countries": set(),
                "ua_fps": set(),
                "tls_fps": set(),
                "active_hours": set(),
                "active_days": set(),
            }
        
        baseline = self.user_baselines[user_id]
        baseline["ips"].add(context.get("ip", ""))
        baseline["asns"].add(context.get("asn", ""))
        baseline["countries"].add(context.get("country", ""))
        
        ua_fp = self._fingerprint_ua(context.get("user_agent", ""))
        baseline["ua_fps"].add(ua_fp)
        
        tls_fp = self._fingerprint_tls(context.get("tls_channel", ""))
        baseline["tls_fps"].add(tls_fp)
        
        from time import localtime
        now = localtime()
        baseline["active_hours"].add(now.tm_hour)
        baseline["active_days"].add(now.tm_wday)
    
    def _fingerprint_ua(self, ua: str) -> str:
        import hashlib
        return hashlib.sha256(ua[:200].encode()).hexdigest()[:16]
    
    def _fingerprint_tls(self, tls: str) -> str:
        import hashlib
        return hashlib.sha256(tls.encode()).hexdigest()[:16]
    
    def compute_heuristic_score(self, user_id: str, context: Dict[str, Any]) -> tuple:
        """Compute heuristic risk score (0-1) and anomalies."""
        baseline = self.user_baselines.get(user_id)
        if not baseline:
            return 0.4, [{"type": "cold_start", "severity": "medium"}]
        
        score = 0.0
        anomalies = []
        
        ip = context.get("ip", "")
        if ip not in baseline["ips"]:
            score += self.ip_weight
            anomalies.append({"type": "new_ip", "signal": "ip", "value": ip, "severity": "high"})
        
        ua_fp = self._fingerprint_ua(context.get("user_agent", ""))
        if ua_fp not in baseline["ua_fps"]:
            score += self.ua_weight
            anomalies.append({"type": "new_device", "signal": "user_agent", "severity": "high"})
        
        asn = context.get("asn", "")
        if asn not in baseline["asns"]:
            score += 0.15
            anomalies.append({"type": "new_asn", "signal": "asn", "value": asn, "severity": "medium"})
        
        country = context.get("country", "")
        if country not in baseline["countries"]:
            score += 0.2
            anomalies.append({"type": "new_country", "signal": "country", "value": country, "severity": "high"})
        
        tls_fp = self._fingerprint_tls(context.get("tls_channel", ""))
        if tls_fp not in baseline["tls_fps"]:
            score += 0.1
            anomalies.append({"type": "new_tls", "signal": "tls_channel", "severity": "medium"})
        
        hour = localtime().tm_hour
        if hour not in baseline["active_hours"]:
            score += 0.05
            anomalies.append({"type": "unusual_hour", "signal": "time", "value": hour, "severity": "low"})
        
        day = localtime().tm_wday
        if day not in baseline["active_days"]:
            score += 0.05
            anomalies.append({"type": "unusual_day", "signal": "time", "value": day, "severity": "low"})
        
        return min(1.0, score), anomalies
    
    async def assess_risk(
        self,
        user_id: str,
        context: Dict[str, Any],
        biometric_features: Optional[Dict] = None,
        heuristic_score: Optional[float] = None,
    ) -> RiskScore:
        """Complete risk assessment combining all signals."""
        
        # 1. Heuristic score
        if heuristic_score is None:
            heuristic_score, heuristic_anomalies = self.compute_heuristic_score(user_id, context)
        else:
            heuristic_anomalies = []
        
        # 2. Behavioral profiler score
        behavioral_result = self.behavioral_profiler.score_context(
            account_key=user_id,
            context=context,
            current_decision="ALLOW",
            heuristic_score=heuristic_score,
        )
        behavioral_score = behavioral_result.get("combined_score", 0.0)
        behavioral_anomalies = behavioral_result.get("anomalies", [])
        profile_stats = behavioral_result.get("profile_stats", {})
        confidence = behavioral_result.get("confidence", 0.0)
        threshold = behavioral_result.get("threshold", 0.7)
        
        # 3. Threat intelligence
        threat_score = 0.0
        threat_details = None
        if self.enable_threat_intel and self.threat_intel:
            ip = context.get("ip", "")
            threat_details = await self.threat_intel.check_ip(ip)
            threat_score = threat_details.risk_score if threat_details else 0.0
        
        # 4. Biometrics
        biometric_score = 0.0
        biometric_details = None
        if self.enable_biometrics and biometric_features:
            biometric_score = self._score_biometrics(biometric_features)
            biometric_details = biometric_features
        
        # 5. Fuse scores
        combined = (
            self.WEIGHTS["heuristic"] * heuristic_score +
            self.WEIGHTS["behavioral"] * behavioral_score +
            self.WEIGHTS["threat"] * threat_score +
            self.WEIGHTS["biometric"] * biometric_score
        )
        
        all_anomalies = heuristic_anomalies + behavioral_anomalies
        if threat_score > 0.5:
            all_anomalies.append({"type": "threat_intel_hit", "severity": "high", "score": threat_score})
        if biometric_score > 0.5:
            all_anomalies.append({"type": "biometric_anomaly", "severity": "high", "score": biometric_score})
        
        return RiskScore(
            combined_score=round(combined, 4),
            heuristic_score=round(heuristic_score, 4),
            behavioral_score=round(behavioral_score, 4),
            threat_score=round(threat_score, 4),
            biometric_score=round(biometric_score, 4),
            confidence=confidence,
            threshold=threshold,
            exceeds_threshold=combined > threshold,
            anomalies=all_anomalies,
            threat_details=threat_details,
            biometric_details=biometric_details,
            profile_stats=profile_stats,
        )
    
    def _score_biometrics(self, features: Dict) -> float:
        """Score biometric anomaly (0-1)."""
        score = 0.0
        
        # Keystroke anomaly
        if features.get("keystroke_anomaly", 0) > 0.7:
            score += 0.4
        
        # Mouse anomaly
        if features.get("mouse_anomaly", 0) > 0.7:
            score += 0.3
        
        # Touch anomaly
        if features.get("touch_anomaly", 0) > 0.7:
            score += 0.2
        
        # Behavioral consistency
        if features.get("consistency_score", 1.0) < 0.3:
            score += 0.1
        
        return min(1.0, score)
    
    def update_profiler(
        self,
        user_id: str,
        context: Dict[str, Any],
        decision: str,
        sensitivity: str = "low",
        session_duration: Optional[float] = None,
        inter_request_time: Optional[float] = None,
    ):
        """Update behavioral profiler with new observation."""
        self.behavioral_profiler.update_from_context(
            account_key=user_id,
            context=context,
            decision=decision,
            sensitivity=sensitivity,
            session_duration=session_duration,
            inter_request_time=inter_request_time,
        )
        # Also update heuristic baseline
        self.learn_baseline(user_id, context)


# Backward compatibility - RiskAssessment is used by API/tests
RiskAssessment = RiskScore