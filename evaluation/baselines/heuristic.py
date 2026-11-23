"""Heuristic-only baseline matching SessionLock policy logic."""

from __future__ import annotations

from typing import Optional

import numpy as np
import pandas as pd

from .base import BaselineModel


class HeuristicBaseline(BaselineModel):
    """Heuristic baseline: IP weight 0.6, UA weight 0.4, step-up on country/ASN/TLS change."""
    
    def __init__(
        self,
        ip_weight: float = 0.6,
        ua_weight: float = 0.4,
        step_up_threshold: float = 0.3,
        revoke_threshold: float = 0.7,
        **kwargs,
    ):
        super().__init__("heuristic", **kwargs)
        self.ip_weight = ip_weight
        self.ua_weight = ua_weight
        self.step_up_threshold = step_up_threshold
        self.revoke_threshold = revoke_threshold
        
        # Learned baselines per user
        self.user_baselines: dict = {}
    
    def fit(self, X: pd.DataFrame, y: Optional[pd.Series] = None) -> "HeuristicBaseline":
        """Learn user baselines from benign training data."""
        # Only use benign samples for baseline
        if y is not None:
            X_benign = X[y == 0]
        else:
            X_benign = X
        
        for user_id, group in X_benign.groupby("user_id"):
            self.user_baselines[user_id] = {
                "ips": set(group["ip"].unique()),
                "asns": set(group["asn"].unique()),
                "countries": set(group["country"].unique()),
                "ua_fps": set(group["ua_fingerprint"].unique()),
                "tls_fps": set(group["tls_fingerprint"].unique()),
                "active_hours": set(group["hour"].unique()),
                "active_days": set(group["day_of_week"].unique()),
            }
        
        self.is_fitted = True
        return self
    
    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Compute heuristic risk score per event."""
        if not self.is_fitted:
            return np.zeros(len(X))
        
        # Column-at-a-time iteration is several times faster than iterrows()
        # and keeps the full-dataset run practical.
        users = X["user_id"].to_numpy()
        ips = X["ip"].to_numpy()
        asns = X["asn"].to_numpy()
        countries = X["country"].to_numpy()
        uas = X["ua_fingerprint"].to_numpy()
        tlss = X["tls_fingerprint"].to_numpy()
        hours = X["hour"].to_numpy()
        days = X["day_of_week"].to_numpy()
        
        scores = np.zeros(len(X), dtype=float)
        for i in range(len(X)):
            baseline = self.user_baselines.get(users[i])
            if baseline is None:
                scores[i] = 0.4
                continue
            score = 0.0
            if ips[i] not in baseline["ips"]:
                score += self.ip_weight
            if uas[i] not in baseline["ua_fps"]:
                score += self.ua_weight
            if asns[i] not in baseline["asns"]:
                score += 0.15
            if countries[i] not in baseline["countries"]:
                score += 0.2
            if tlss[i] not in baseline["tls_fps"]:
                score += 0.1
            if hours[i] not in baseline["active_hours"]:
                score += 0.05
            if days[i] not in baseline["active_days"]:
                score += 0.05
            scores[i] = min(1.0, score)
        
        return scores