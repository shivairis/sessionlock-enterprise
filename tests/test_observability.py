"""Tests for observability components."""

import pytest
from sessionlock.observability.metrics import SessionLockMetrics, get_metrics
from sessionlock.observability.logging import setup_logging, get_logger
from sessionlock.observability.tracing import setup_tracing, get_tracer


def test_metrics_initialization():
    """Test metrics initialization."""
    metrics = SessionLockMetrics()
    assert metrics is not None
    assert hasattr(metrics, 'request_latency')
    assert hasattr(metrics, 'risk_assessments')
    assert hasattr(metrics, 'step_ups')
    assert hasattr(metrics, 'revokes')
    assert hasattr(metrics, 'threat_hits')
    assert hasattr(metrics, 'biometric_samples')
    assert hasattr(metrics, 'model_inference')
    assert hasattr(metrics, 'active_sessions')
    assert hasattr(metrics, 'risk_score')
    assert hasattr(metrics, 'risk_component_score')


def test_metrics_singleton():
    """Test metrics singleton."""
    m1 = get_metrics()
    m2 = get_metrics()
    assert m1 is m2


def test_metrics_recording():
    """Test recording metrics."""
    metrics = SessionLockMetrics()
    
    # Record request latency
    metrics.request_latency.labels(method="POST", endpoint="/api/v1/risk/assess").observe(0.1)
    
    # Record risk assessment
    metrics.risk_assessments.labels(tenant_id="default", action="allow", source="api").inc()
    metrics.risk_assessments.labels(tenant_id="default", action="step_up", source="api").inc()
    
    # Record step up
    metrics.step_ups.labels(tenant_id="default", trigger="high_risk").inc()
    
    # Record revoke
    metrics.revokes.labels(tenant_id="default", reason="threat_intel").inc()
    
    # Record threat hit
    metrics.threat_hits.labels(tenant_id="default", category="malware").inc()
    
    # Record biometric sample
    metrics.biometric_samples.labels(tenant_id="default", type="keystroke").inc()
    
    # Record model inference
    metrics.model_inference.labels(model="behavioral", tenant_id="default").observe(0.05)
    
    # Set active sessions
    metrics.active_sessions.labels(tenant_id="default").set(100)
    
    # Record risk score
    metrics.risk_score.labels(tenant_id="default").observe(0.3)
    
    # Record component score
    metrics.risk_component_score.labels(tenant_id="default", component="heuristic").observe(0.1)


def test_logging_setup():
    """Test logging setup."""
    logger = setup_logging(level="DEBUG", json_format=True)
    assert logger is not None
    
    logger2 = get_logger("test_module")
    assert logger2 is not None


def test_tracing_setup():
    """Test tracing setup."""
    # Should not raise even without collector
    tracer = setup_tracing("test_service", "http://localhost:4317")
    assert tracer is not None
    
    tracer2 = get_tracer("test_module")
    assert tracer2 is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])