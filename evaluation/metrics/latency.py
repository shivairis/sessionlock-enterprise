"""Latency metrics: p50, p99, cold-start detection delay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

import numpy as np


@dataclass
class LatencyMetrics:
    """Container for latency metrics."""
    
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    std_ms: float
    cold_start_delays: Dict[str, float]  # user_id -> delay in seconds
    cold_start_mean: float
    cold_start_p95: float
    
    @classmethod
    def compute(
        cls,
        latencies_ms: np.ndarray,
        cold_start_delays: Optional[Dict[str, float]] = None,
    ) -> "LatencyMetrics":
        """Compute latency metrics from timing data."""
        if len(latencies_ms) == 0:
            return cls(
                p50_ms=0.0, p95_ms=0.0, p99_ms=0.0,
                mean_ms=0.0, std_ms=0.0,
                cold_start_delays={}, cold_start_mean=0.0, cold_start_p95=0.0,
            )
        
        latencies = np.array(latencies_ms)
        
        metrics = cls(
            p50_ms=float(np.percentile(latencies, 50)),
            p95_ms=float(np.percentile(latencies, 95)),
            p99_ms=float(np.percentile(latencies, 99)),
            mean_ms=float(np.mean(latencies)),
            std_ms=float(np.std(latencies)),
            cold_start_delays=cold_start_delays or {},
            cold_start_mean=0.0,
            cold_start_p95=0.0,
        )
        
        if cold_start_delays:
            delays = np.array(list(cold_start_delays.values()))
            metrics.cold_start_mean = float(np.mean(delays))
            metrics.cold_start_p95 = float(np.percentile(delays, 95))
        
        return metrics
    
    def to_dict(self) -> Dict:
        return {
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "mean_ms": self.mean_ms,
            "std_ms": self.std_ms,
            "cold_start_mean": self.cold_start_mean,
            "cold_start_p95": self.cold_start_p95,
        }


class LatencyTracker:
    """Track inference latencies during evaluation."""
    
    def __init__(self):
        self.latencies: List[float] = []
        self.cold_starts: Dict[str, float] = {}
        self.user_first_seen: Dict[str, float] = {}
    
    def record(self, user_id: str, latency_ms: float, is_first_event: bool = False):
        self.latencies.append(latency_ms)
        if is_first_event:
            self.cold_starts[user_id] = latency_ms / 1000.0  # Convert to seconds
    
    def get_metrics(self) -> LatencyMetrics:
        return LatencyMetrics.compute(
            np.array(self.latencies),
            self.cold_starts,
        )