"""Supervised Random Forest baseline (requires labeled data)."""

from __future__ import annotations

from typing import Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder

from .base import BaselineModel


class SupervisedRFBaseline(BaselineModel):
    """Supervised Random Forest for session anomaly detection."""
    
    def __init__(
        self,
        n_estimators: int = 300,
        max_depth: int = 15,
        min_samples_split: int = 10,
        min_samples_leaf: int = 5,
        class_weight: str = "balanced",
        random_state: int = 42,
        **kwargs,
    ):
        super().__init__("supervised_rf", **kwargs)
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.class_weight = class_weight
        self.random_state = random_state
        
        self.model: Optional[RandomForestClassifier] = None
        self.encoders: dict = {}
        self.feature_cols: list = []
    
    def _prepare_features(self, X: pd.DataFrame, fit_encoders: bool = False) -> np.ndarray:
        """Encode features for Random Forest."""
        df = X.copy()
        
        # Drop non-feature columns. `decision` is the console's own outcome and
        # is therefore leakage: REVOKE/STEP_UP imply label=1. Keep it out so the
        # reported score reflects observable session context only.
        drop_cols = ["user_id", "tenant_id", "session_id", "timestamp", 
                     "user_agent", "tls_channel", "decision",
                     "label", "attack_type", "attack_signal"]
        df = df.drop(columns=[c for c in drop_cols if c in df.columns], errors="ignore")
        
        # Label encode high-cardinality categoricals
        for col in ["ip", "asn", "country", "ua_fingerprint", "tls_fingerprint"]:
            if col not in df.columns:
                continue
            if fit_encoders or col not in self.encoders:
                le = LabelEncoder()
                df[col] = le.fit_transform(df[col].astype(str))
                self.encoders[col] = le
            else:
                # Handle unseen labels
                le = self.encoders[col]
                df[col] = df[col].astype(str).map(
                    lambda x: le.transform([x])[0] if x in le.classes_ else -1
                )
        
        # Numerical features
        num_features = [
            "ip", "asn", "country", "ua_fingerprint", "tls_fingerprint",
            "hour", "day_of_week", "inter_request_time", "session_duration",
        ]
        
        # One-hot for sensitivity
        if "sensitivity" in df.columns:
            sens_dummies = pd.get_dummies(df["sensitivity"], prefix="sens")
            df = pd.concat([df, sens_dummies], axis=1)
            num_features.extend(sens_dummies.columns.tolist())
            df = df.drop(columns=["sensitivity"])
        
        if fit_encoders:
            self.feature_cols = num_features
        else:
            # Ensure test has same columns as train
            for col in self.feature_cols:
                if col not in df.columns:
                    df[col] = -1
            # Keep only feature columns in correct order
            df = df[self.feature_cols]
        
        return df.fillna(-1).values
    
    def fit(self, X: pd.DataFrame, y: pd.Series) -> "SupervisedRFBaseline":
        """Fit supervised model (requires labels)."""
        if y is None:
            raise ValueError("SupervisedRFBaseline requires labels (y) for training")
        
        X_features = self._prepare_features(X, fit_encoders=True)
        
        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            min_samples_split=self.min_samples_split,
            min_samples_leaf=self.min_samples_leaf,
            class_weight=self.class_weight,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(X_features, y)
        self.is_fitted = True
        return self
    
    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Return probability of attack class (0-1)."""
        if not self.is_fitted or self.model is None:
            return np.zeros(len(X))
        
        X_features = self._prepare_features(X, fit_encoders=False)
        
        # Return probability of class 1 (attack)
        probas = self.model.predict_proba(X_features)
        if probas.shape[1] == 2:
            return probas[:, 1]
        return np.zeros(len(X))