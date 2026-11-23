"""Detection metrics: F1, AUC-PR, Precision@k, etc."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import (
    auc,
    average_precision_score,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)


@dataclass
class DetectionMetrics:
    """Container for all detection metrics."""
    
    f1: float
    auc_roc: float
    auc_pr: float
    precision_at_k: Dict[int, float]
    recall_at_k: Dict[int, float]
    precision: float
    recall: float
    threshold_used: float
    
    @classmethod
    def compute(
        cls,
        y_true: np.ndarray,
        y_scores: np.ndarray,
        threshold: float = 0.5,
        k_values: List[int] = None,
    ) -> "DetectionMetrics":
        """Compute all metrics from scores and labels."""
        if k_values is None:
            k_values = [10, 50, 100, 500, 1000]
        
        y_pred = (y_scores > threshold).astype(int)
        
        # Basic metrics
        f1 = f1_score(y_true, y_pred, zero_division=0)
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        
        # AUC metrics
        try:
            auc_roc = roc_auc_score(y_true, y_scores)
        except ValueError:
            auc_roc = 0.0
        
        try:
            auc_pr = average_precision_score(y_true, y_scores)
        except ValueError:
            auc_pr = 0.0
        
        # Precision@k and Recall@k
        precision_at_k = {}
        recall_at_k = {}
        
        # Sort by score descending
        sorted_indices = np.argsort(y_scores)[::-1]
        y_true_sorted = y_true[sorted_indices]
        
        total_positives = y_true.sum()
        
        for k in k_values:
            if k <= len(y_true):
                top_k = y_true_sorted[:k]
                tp_k = top_k.sum()
                precision_at_k[k] = tp_k / k if k > 0 else 0.0
                recall_at_k[k] = tp_k / total_positives if total_positives > 0 else 0.0
        
        return cls(
            f1=f1,
            auc_roc=auc_roc,
            auc_pr=auc_pr,
            precision_at_k=precision_at_k,
            recall_at_k=recall_at_k,
            precision=precision,
            recall=recall,
            threshold_used=threshold,
        )
    
    def to_dict(self) -> Dict:
        return {
            "f1": self.f1,
            "auc_roc": self.auc_roc,
            "auc_pr": self.auc_pr,
            "precision": self.precision,
            "recall": self.recall,
            "threshold_used": self.threshold_used,
            "precision_at_k": self.precision_at_k,
            "recall_at_k": self.recall_at_k,
        }
    
    @staticmethod
    def find_optimal_threshold(
        y_true: np.ndarray,
        y_scores: np.ndarray,
        metric: str = "f1",
    ) -> Tuple[float, float]:
        """Find threshold that maximizes F1 or other metric."""
        from sklearn.metrics import precision_recall_curve
        
        precision, recall, thresholds = precision_recall_curve(y_true, y_scores)
        
        if metric == "f1":
            f1_scores = 2 * (precision * recall) / (precision + recall + 1e-10)
            best_idx = np.argmax(f1_scores)
            return thresholds[best_idx] if best_idx < len(thresholds) else 0.5, f1_scores[best_idx]
        elif metric == "precision":
            best_idx = np.argmax(precision[:-1])  # Last element is 1.0 at threshold=0
            return thresholds[best_idx] if best_idx < len(thresholds) else 0.5, precision[best_idx]
        elif metric == "recall":
            best_idx = np.argmax(recall[:-1])
            return thresholds[best_idx] if best_idx < len(thresholds) else 0.5, recall[best_idx]
        
        return 0.5, 0.0