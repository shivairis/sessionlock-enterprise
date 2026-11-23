"""Behavioral profiler for user behavior modeling."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import json
import time
import hashlib
import numpy as np
from collections import defaultdict


@dataclass
class BehavioralProfile:
    """User behavioral profile."""
    user_id: str
    tenant_id: str
    keystroke_features: Dict[str, float] = field(default_factory=dict)
    mouse_features: Dict[str, float] = field(default_factory=dict)
    touch_features: Dict[str, float] = field(default_factory=dict)
    sample_count: int = 0
    last_updated: float = field(default_factory=time.time)
    created_at: float = field(default_factory=time.time)
    
    def to_dict(self) -> Dict:
        return {
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "keystroke_features": self.keystroke_features,
            "mouse_features": self.mouse_features,
            "touch_features": self.touch_features,
            "sample_count": self.sample_count,
            "last_updated": self.last_updated,
            "created_at": self.created_at,
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> "BehavioralProfile":
        return cls(**data)


class BehavioralProfiler:
    """Profiles user behavior for anomaly detection."""
    
    def __init__(self, tenant_isolation=None):
        self.tenant_isolation = tenant_isolation
        self.profiles: Dict[str, BehavioralProfile] = {}
        self._profile_versions: Dict[str, int] = defaultdict(int)
    
    def _get_profile_key(self, tenant_id: str, user_id: str) -> str:
        return f"{tenant_id}:{user_id}"
    
    async def get_profile(self, tenant_id: str, user_id: str) -> Optional[BehavioralProfile]:
        """Get user's behavioral profile."""
        key = self._get_profile_key(tenant_id, user_id)
        
        if key in self.profiles:
            return self.profiles[key]
        
        # Try to load from tenant isolation
        if self.tenant_isolation:
            data = await self.tenant_isolation.get_behavioral_profile(tenant_id, user_id)
            if data:
                profile = BehavioralProfile.from_dict(data)
                self.profiles[key] = profile
                return profile
        
        return None
    
    async def update_profile(
        self,
        tenant_id: str,
        user_id: str,
        keystroke_features: Dict = None,
        mouse_features: Dict = None,
        touch_features: Dict = None,
    ) -> BehavioralProfile:
        """Update user's behavioral profile with new samples."""
        key = self._get_profile_key(tenant_id, user_id)
        
        if key not in self.profiles:
            self.profiles[key] = BehavioralProfile(
                user_id=user_id,
                tenant_id=tenant_id,
            )
        
        profile = self.profiles[key]
        
        # Update features using exponential moving average
        alpha = 0.3
        
        if keystroke_features:
            for k, v in keystroke_features.items():
                if k in profile.keystroke_features:
                    profile.keystroke_features[k] = (
                        alpha * v + (1 - alpha) * profile.keystroke_features[k]
                    )
                else:
                    profile.keystroke_features[k] = v
        
        if mouse_features:
            for k, v in mouse_features.items():
                if k in profile.mouse_features:
                    profile.mouse_features[k] = (
                        alpha * v + (1 - alpha) * profile.mouse_features[k]
                    )
                else:
                    profile.mouse_features[k] = v
        
        if touch_features:
            for k, v in touch_features.items():
                if k in profile.touch_features:
                    profile.touch_features[k] = (
                        alpha * v + (1 - alpha) * profile.touch_features[k]
                    )
                else:
                    profile.touch_features[k] = v
        
        profile.sample_count += 1
        profile.last_updated = time.time()
        self._profile_versions[key] += 1
        
        # Persist to tenant isolation
        if self.tenant_isolation:
            await self.tenant_isolation.store_behavioral_profile(tenant_id, user_id, profile.to_dict())
        
        return profile
    
    def compute_anomaly_score(
        self,
        current_features: Dict,
        profile: BehavioralProfile,
        feature_type: str,
    ) -> float:
        """Compute anomaly score for current features vs profile."""
        if feature_type == "keystroke":
            profile_features = profile.keystroke_features
        elif feature_type == "mouse":
            profile_features = profile.mouse_features
        elif feature_type == "touch":
            profile_features = profile.touch_features
        else:
            return 0.0
        
        if not profile_features or not current_features:
            return 0.0
        
        # Compute Mahalanobis-like distance
        scores = []
        for k, v in current_features.items():
            if k in profile_features:
                mean = profile_features[k]
                # Use a simple std estimate based on sample count
                std = max(abs(mean) * 0.1, 1.0)  # Minimum std of 1.0
                if std > 0:
                    z_score = abs(v - mean) / std
                    # Convert to 0-1 score
                    score = min(z_score / 5.0, 1.0)  # 5 sigma = max anomaly
                    scores.append(score)
        
        if not scores:
            return 0.0
        
        return np.mean(scores)
    
    def get_profile_stats(self, tenant_id: str, user_id: str) -> Dict:
        """Get profile statistics."""
        profile = self.profiles.get(self._get_profile_key(tenant_id, user_id))
        if not profile:
            return {"sample_count": 0, "has_keystroke": False, "has_mouse": False, "has_touch": False}
        
        return {
            "sample_count": profile.sample_count,
            "has_keystroke": bool(profile.keystroke_features),
            "has_mouse": bool(profile.mouse_features),
            "has_touch": bool(profile.touch_features),
            "last_updated": profile.last_updated,
            "version": self._profile_versions.get(self._get_profile_key(tenant_id, user_id), 0),
        }
    
    async def load_all_profiles(self, tenant_id: str):
        """Load all profiles for a tenant."""
        if self.tenant_isolation:
            profiles_data = await self.tenant_isolation.get_all_behavioral_profiles(tenant_id)
            for data in profiles_data:
                profile = BehavioralProfile.from_dict(data)
                key = self._get_profile_key(tenant_id, data["user_id"])
                self.profiles[key] = profile
    
    def score_context(
        self,
        account_key: str,
        context: Dict,
        current_decision: str = "ALLOW",
        heuristic_score: float = 0.0,
    ) -> Dict:
        """Score a context against the behavioral profile (backward compatible)."""
        # For now, return a basic response
        profile_key = self._get_profile_key(context.get("tenant_id", "default"), account_key)
        profile = self.profiles.get(profile_key)
        
        if not profile:
            return {
                "combined_score": 0.0,
                "anomalies": [{"type": "cold_start", "severity": "medium"}],
                "profile_stats": {"sample_count": 0},
                "confidence": 0.0,
                "threshold": 0.7,
            }
        
        # Compute anomaly scores for each feature type
        scores = []
        anomalies = []
        
        for feature_type in ["keystroke", "mouse", "touch"]:
            current = context.get(f"{feature_type}_features", {})
            if current:
                score = self.compute_anomaly_score(current, profile, feature_type)
                scores.append(score)
                if score > 0.5:
                    anomalies.append({"type": f"{feature_type}_anomaly", "severity": "high", "score": score})
        
        combined = np.mean(scores) if scores else 0.0
        
        return {
            "combined_score": combined,
            "anomalies": anomalies,
            "profile_stats": self.get_profile_stats(context.get("tenant_id", "default"), account_key),
            "confidence": min(1.0, profile.sample_count / 100.0),
            "threshold": 0.7,
        }


class BehavioralProfileStore:
    """Store for behavioral profiles (backward compatible)."""
    
    def __init__(self, db_path: str):
        self.db_path = db_path


# Backward compatibility alias
BehavioralProfiler = BehavioralProfiler