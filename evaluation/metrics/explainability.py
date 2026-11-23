"""Explainability metrics: SHAP feature importance."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

import numpy as np
import pandas as pd


@dataclass
class ExplainabilityMetrics:
    """Container for explainability metrics."""
    
    feature_importance: Dict[str, float]
    shap_values: Optional[np.ndarray] = None
    top_features: List[Tuple[str, float]] = None
    
    def __post_init__(self):
        if self.top_features is None and self.feature_importance:
            self.top_features = sorted(
                self.feature_importance.items(),
                key=lambda x: x[1],
                reverse=True,
            )[:20]
    
    @classmethod
    def compute_shap(
        cls,
        model: object,
        X: pd.DataFrame,
        feature_names: List[str],
        sample_size: int = 500,
    ) -> "ExplainabilityMetrics":
        """Compute SHAP values for model explanations."""
        try:
            import shap
        except ImportError:
            return cls(feature_importance={}, shap_values=None)
        
        # Sample for speed
        if len(X) > sample_size:
            X_sample = X.sample(sample_size, random_state=42)
        else:
            X_sample = X
        
        # Create explainer based on model type
        if hasattr(model, "predict_proba"):
            explainer = shap.Explainer(model.predict_proba, X_sample)
        else:
            explainer = shap.Explainer(model.predict, X_sample)
        
        shap_values = explainer(X_sample)
        
        # Mean absolute SHAP per feature
        if hasattr(shap_values, "values"):
            vals = shap_values.values
            if len(vals.shape) == 3:  # Multi-class
                vals = np.mean(np.abs(vals[:, :, 1]), axis=0)
            else:
                vals = np.mean(np.abs(vals), axis=0)
        else:
            vals = np.mean(np.abs(shap_values), axis=0)
        
        feature_importance = dict(zip(feature_names, vals))
        
        return cls(
            feature_importance=feature_importance,
            shap_values=vals,
        )
    
    @classmethod
    def compute_permutation(
        cls,
        model: object,
        X: pd.DataFrame,
        y: np.ndarray,
        metric_fn: callable,
        n_repeats: int = 10,
    ) -> "ExplainabilityMetrics":
        """Permutation importance as fallback."""
        from sklearn.inspection import permutation_importance
        
        result = permutation_importance(
            model, X, y, n_repeats=n_repeats, random_state=42, n_jobs=-1
        )
        
        feature_importance = dict(zip(X.columns, result.importances_mean))
        
        return cls(feature_importance=feature_importance)
    
    def to_dict(self) -> Dict:
        return {
            "feature_importance": self.feature_importance,
            "top_features": self.top_features,
        }