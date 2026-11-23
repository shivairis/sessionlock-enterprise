"""Abstract base class for all baseline models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd


class BaselineModel(ABC):
    """Abstract interface for all baseline models."""
    
    def __init__(self, name: str, **kwargs):
        self.name = name
        self.is_fitted = False
        self.feature_names: List[str] = []
        self.params = kwargs
    
    @abstractmethod
    def fit(self, X: pd.DataFrame, y: Optional[pd.Series] = None) -> "BaselineModel":
        """Fit the model on training data."""
        pass
    
    @abstractmethod
    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Return anomaly scores (0-1, higher = more anomalous)."""
        pass
    
    def predict(self, X: pd.DataFrame, threshold: float = 0.5) -> np.ndarray:
        """Binary predictions based on threshold."""
        return (self.score(X) > threshold).astype(int)
    
    def get_params(self) -> Dict[str, Any]:
        return {"name": self.name, **self.params}
    
    def set_params(self, **params) -> "BaselineModel":
        self.params.update(params)
        return self