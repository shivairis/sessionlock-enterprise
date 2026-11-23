"""Local Outlier Factor (LOF) baseline for unsupervised anomaly detection."""

from __future__ import annotations

from typing import Optional

import numpy as np
import pandas as pd
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from .base import BaselineModel


class LOFBaseline(BaselineModel):
    """Local Outlier Factor for session anomaly detection."""
    
    def __init__(
        self,
        n_neighbors: int = 20,
        contamination: float = 0.1,
        novelty: bool = True,
        **kwargs,
    ):
        super().__init__("lof", **kwargs)
        self.n_neighbors = n_neighbors
        self.contamination = contamination
        self.novelty = novelty
        
        self.model: Optional[LocalOutlierFactor] = None
        self.scaler = StandardScaler()
        self.feature_cols: list = []
        self.freq_maps: dict = {}
        # See IsolationForestBaseline: calibrate once at fit time so batches
        # stay comparable.
        self._center: Optional[float] = None
        self._scale: Optional[float] = None
    
    def _prepare_features(self, X: pd.DataFrame, fit: bool = False) -> np.ndarray:
        """Extract numerical features for LOF."""
        df = X.copy()
        
        # Frequency encoding
        for col in ["ip", "asn", "country", "ua_fingerprint", "tls_fingerprint"]:
            if fit:
                freq = df[col].value_counts() / len(df)
                self.freq_maps[col] = freq
            else:
                freq = self.freq_maps.get(col, {})
            df[f"{col}_freq"] = df[col].map(freq).fillna(0)
        
        # Drop non-feature columns after frequency encoding
        drop_cols = ["user_id", "tenant_id", "session_id", "timestamp", 
                     "ip", "asn", "country", "user_agent", "ua_fingerprint", 
                     "tls_channel", "tls_fingerprint", "decision",
                     "label", "attack_type", "attack_signal"]
        df = df.drop(columns=[c for c in drop_cols if c in df.columns], errors="ignore")
        
        num_features = [
            "hour", "day_of_week", "inter_request_time", "session_duration",
            "ip_freq", "asn_freq", "country_freq", "ua_fingerprint_freq", "tls_fingerprint_freq",
        ]
        
        # One-hot for sensitivity
        if "sensitivity" in df.columns:
            sens_dummies = pd.get_dummies(df["sensitivity"], prefix="sens")
            df = pd.concat([df, sens_dummies], axis=1)
            num_features.extend(sens_dummies.columns.tolist())
            df = df.drop(columns=["sensitivity"])
        
        # One-hot for decision
        if "decision" in df.columns:
            dec_dummies = pd.get_dummies(df["decision"], prefix="dec")
            df = pd.concat([df, dec_dummies], axis=1)
            num_features.extend(dec_dummies.columns.tolist())
            df = df.drop(columns=["decision"])
        
        if fit:
            self.feature_cols = num_features
        else:
            # Ensure test has same columns as train
            for col in self.feature_cols:
                if col not in df.columns:
                    df[col] = 0
            # Keep only feature columns in correct order
            df = df[self.feature_cols]
        
        return df.fillna(0).values
    
    def fit(self, X: pd.DataFrame, y: Optional[pd.Series] = None) -> "LOFBaseline":
        """Fit on benign data only (novelty detection mode)."""
        if y is not None:
            X_train = X[y == 0]
        else:
            X_train = X
        
        X_features = self._prepare_features(X_train, fit=True)
        X_scaled = self.scaler.fit_transform(X_features)
        
        self.model = LocalOutlierFactor(
            n_neighbors=self.n_neighbors,
            contamination=self.contamination,
            novelty=self.novelty,
            n_jobs=-1,
        )
        self.model.fit(X_scaled)
        self._calibrate(X_scaled)
        self.is_fitted = True
        return self
    
    def _raw_scores(self, X_scaled: np.ndarray) -> np.ndarray:
        if self.novelty:
            # Higher = more anomalous
            return -self.model.decision_function(X_scaled)
        return -self.model.negative_outlier_factor_
    
    def _calibrate(self, X_scaled: np.ndarray) -> None:
        raw = self._raw_scores(X_scaled)
        self._center = float(np.median(raw))
        q75, q25 = np.percentile(raw, [75, 25])
        iqr_scale = (q75 - q25) / 1.349
        self._scale = float(max(iqr_scale, np.std(raw), 1e-9))
    
    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Return anomaly scores (0-1, higher = more anomalous)."""
        if not self.is_fitted or self.model is None:
            return np.zeros(len(X))
        
        X_features = self._prepare_features(X, fit=False)
        X_scaled = self.scaler.transform(X_features)
        raw_scores = self._raw_scores(X_scaled)
        z = (raw_scores - self._center) / self._scale
        return 1.0 / (1.0 + np.exp(-np.clip(z, -60, 60)))