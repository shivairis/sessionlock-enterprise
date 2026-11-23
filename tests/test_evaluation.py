"""Tests for evaluation pipeline."""

import pytest
import pandas as pd
import numpy as np
from evaluation.datasets.generate_synthetic import build_dataset
from evaluation.baselines.heuristic import HeuristicBaseline
from evaluation.baselines.isolation_forest import IsolationForestBaseline
from evaluation.baselines.lof import LOFBaseline
from evaluation.baselines.supervised_rf import SupervisedRFBaseline
from evaluation.metrics.detection import DetectionMetrics
from evaluation.metrics.latency import LatencyMetrics


@pytest.fixture
def sample_data():
    """Generate small sample dataset for testing."""
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.parquet', delete=False) as f:
        output_path = f.name
    df = build_dataset(num_users=10, num_tenants=2, sessions_per_user=5, attack_ratio=0.3, seed=42, output_path=output_path)
    return df


def test_synthetic_data_generation(sample_data):
    """Test synthetic data generator produces valid data."""
    assert len(sample_data) > 0
    assert "label" in sample_data.columns
    assert sample_data["label"].dtype in (int, float)
    assert set(sample_data["attack_type"].unique()).issubset({
        "benign", "credential_stuffing", "session_hijack",
        "ip_rotation", "ua_spoofing", "insider_threat", "behavioral_mimicry"
    })


def test_synthetic_data_features(sample_data):
    """Test synthetic data has all required base features."""
    required_features = [
        "user_id", "tenant_id", "session_id", "timestamp", "ip", "asn",
        "country", "user_agent", "ua_fingerprint", "tls_channel",
        "tls_fingerprint", "hour", "day_of_week", "inter_request_time",
        "session_duration", "sensitivity", "decision", "label",
        "attack_type", "attack_signal",
    ]
    
    for feature in required_features:
        assert feature in sample_data.columns, f"Missing feature: {feature}"


def test_heuristic_baseline(sample_data):
    """Test heuristic baseline."""
    model = HeuristicBaseline()
    model.fit(sample_data)
    
    scores = model.score(sample_data)
    assert len(scores) == len(sample_data)
    assert all(0 <= s <= 1 for s in scores)


def test_isolation_forest_baseline(sample_data):
    """Test Isolation Forest baseline."""
    model = IsolationForestBaseline(contamination=0.1, random_state=42)
    model.fit(sample_data)
    
    scores = model.score(sample_data)
    assert len(scores) == len(sample_data)
    assert all(0 <= s <= 1 for s in scores)


def test_lof_baseline(sample_data):
    """Test LOF baseline."""
    model = LOFBaseline(n_neighbors=5, contamination=0.1)
    model.fit(sample_data)
    
    scores = model.score(sample_data)
    assert len(scores) == len(sample_data)
    assert all(0 <= s <= 1 for s in scores)


def test_supervised_rf_baseline(sample_data):
    """Test Supervised Random Forest baseline."""
    model = SupervisedRFBaseline(n_estimators=10, random_state=42)
    y = sample_data["label"].astype(int)
    model.fit(sample_data, y)
    
    scores = model.score(sample_data)
    assert len(scores) == len(sample_data)
    assert all(0 <= s <= 1 for s in scores)


def test_metrics_f1():
    """Test F1 score computation."""
    y_true = np.array([0, 0, 1, 1, 0, 1, 0, 1])
    y_scores = np.array([0.1, 0.2, 0.8, 0.7, 0.3, 0.9, 0.15, 0.6])
    
    metrics = DetectionMetrics.compute(y_true, y_scores, threshold=0.5)
    assert 0 <= metrics.f1 <= 1


def test_metrics_auc_pr():
    """Test AUC-PR computation."""
    y_true = np.array([0, 0, 1, 1, 0, 1, 0, 1])
    y_scores = np.array([0.1, 0.2, 0.8, 0.7, 0.3, 0.9, 0.15, 0.6])
    
    metrics = DetectionMetrics.compute(y_true, y_scores)
    assert 0 <= metrics.auc_pr <= 1


def test_metrics_precision_at_k():
    """Test Precision@K computation."""
    y_true = np.array([0, 0, 1, 1, 0, 1, 0, 1])
    y_scores = np.array([0.1, 0.2, 0.8, 0.7, 0.3, 0.9, 0.15, 0.6])
    
    metrics = DetectionMetrics.compute(y_true, y_scores, k_values=[2, 4])
    
    p_at_2 = metrics.precision_at_k[2]
    p_at_4 = metrics.precision_at_k[4]
    
    assert 0 <= p_at_2 <= 1
    assert 0 <= p_at_4 <= 1


def test_metrics_latency():
    """Test latency percentile computation."""
    latencies = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
    
    metrics = LatencyMetrics.compute(np.array(latencies))
    
    assert metrics.p50_ms == 55  # median of 50, 60
    assert metrics.p95_ms >= 90
    assert metrics.p99_ms >= 99


if __name__ == "__main__":
    pytest.main([__file__, "-v"])