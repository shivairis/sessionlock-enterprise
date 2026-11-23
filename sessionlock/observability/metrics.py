"""Prometheus metrics for SessionLock."""

from __future__ import annotations

from prometheus_client import Counter, Histogram, Gauge, CollectorRegistry, generate_latest
from typing import Dict, Any


# Custom registry for multi-process support
REGISTRY = CollectorRegistry()


# Request metrics
REQUEST_COUNT = Counter(
    "sessionlock_requests_total",
    "Total number of requests",
    ["method", "endpoint", "status"],
    registry=REGISTRY,
)

REQUEST_LATENCY = Histogram(
    "sessionlock_request_latency_seconds",
    "Request latency in seconds",
    ["method", "endpoint"],
    buckets=[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0],
    registry=REGISTRY,
)

# Risk assessment metrics
RISK_ASSESSMENT_COUNT = Counter(
    "sessionlock_risk_assessments_total",
    "Total risk assessments",
    ["tenant_id", "action", "source"],
    registry=REGISTRY,
)

RISK_SCORE = Histogram(
    "sessionlock_risk_score",
    "Risk score distribution",
    ["tenant_id"],
    buckets=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
    registry=REGISTRY,
)

RISK_COMPONENT_SCORE = Histogram(
    "sessionlock_risk_component_score",
    "Individual risk component scores",
    ["tenant_id", "component"],
    buckets=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
    registry=REGISTRY,
)

# Session metrics
ACTIVE_SESSIONS = Gauge(
    "sessionlock_active_sessions",
    "Number of active sessions",
    ["tenant_id"],
    registry=REGISTRY,
)

SESSION_DURATION = Histogram(
    "sessionlock_session_duration_seconds",
    "Session duration in seconds",
    ["tenant_id"],
    buckets=[60, 300, 600, 1800, 3600, 7200, 14400, 28800],
    registry=REGISTRY,
)

# Threat intelligence metrics
THREAT_CHECK_COUNT = Counter(
    "sessionlock_threat_checks_total",
    "Total threat intelligence checks",
    ["tenant_id", "provider", "result"],
    registry=REGISTRY,
)

THREAT_HITS = Counter(
    "sessionlock_threat_hits_total",
    "Threat intelligence hits",
    ["tenant_id", "category"],
    registry=REGISTRY,
)

# Biometrics metrics
BIOMETRIC_SCORE = Histogram(
    "sessionlock_biometric_score",
    "Biometric anomaly score",
    ["tenant_id", "type"],
    buckets=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
    registry=REGISTRY,
)

BIOMETRIC_SAMPLES = Counter(
    "sessionlock_biometric_samples_total",
    "Biometric samples collected",
    ["tenant_id", "type"],
    registry=REGISTRY,
)

# ML metrics
MODEL_INFERENCE_LATENCY = Histogram(
    "sessionlock_model_inference_latency_seconds",
    "ML model inference latency",
    ["model", "tenant_id"],
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5],
    registry=REGISTRY,
)

MODEL_TRAINING_COUNT = Counter(
    "sessionlock_model_training_total",
    "Model training runs",
    ["model", "status"],
    registry=REGISTRY,
)

# Business metrics
STEP_UP_COUNT = Counter(
    "sessionlock_step_ups_total",
    "Step-up authentications required",
    ["tenant_id", "trigger"],
    registry=REGISTRY,
)

REVOKE_COUNT = Counter(
    "sessionlock_revokes_total",
    "Session revocations",
    ["tenant_id", "reason"],
    registry=REGISTRY,
)

FALSE_POSITIVE_REPORTS = Counter(
    "sessionlock_false_positives_total",
    "Reported false positives",
    ["tenant_id"],
    registry=REGISTRY,
)

# SLO metrics
SLO_DETECTION_RATE = Gauge(
    "sessionlock_slo_detection_rate",
    "Attack detection rate (SLO target > 0.95)",
    ["tenant_id"],
    registry=REGISTRY,
)

SLO_LATENCY_P99 = Gauge(
    "sessionlock_slo_latency_p99_ms",
    "P99 latency in ms (SLO target < 100ms)",
    ["tenant_id"],
    registry=REGISTRY,
)

SLO_AVAILABILITY = Gauge(
    "sessionlock_slo_availability",
    "Service availability (SLO target > 0.999)",
    ["tenant_id"],
    registry=REGISTRY,
)

# Aliases for backward compatibility
RISK_ASSESSMENTS = RISK_ASSESSMENT_COUNT
STEP_UPS = STEP_UP_COUNT
REVOKES = REVOKE_COUNT
MODEL_INFERENCE = MODEL_INFERENCE_LATENCY

# Aggregate all metrics for easy access
SESSIONLOCK_METRICS = {
    "request_count": REQUEST_COUNT,
    "request_latency": REQUEST_LATENCY,
    "risk_assessment_count": RISK_ASSESSMENT_COUNT,
    "risk_score": RISK_SCORE,
    "risk_component_score": RISK_COMPONENT_SCORE,
    "active_sessions": ACTIVE_SESSIONS,
    "session_duration": SESSION_DURATION,
    "threat_check_count": THREAT_CHECK_COUNT,
    "threat_hits": THREAT_HITS,
    "biometric_score": BIOMETRIC_SCORE,
    "biometric_samples": BIOMETRIC_SAMPLES,
    "model_inference_latency": MODEL_INFERENCE_LATENCY,
    "model_training_count": MODEL_TRAINING_COUNT,
    "step_up_count": STEP_UP_COUNT,
    "revoke_count": REVOKE_COUNT,
    "false_positive_reports": FALSE_POSITIVE_REPORTS,
    "slo_detection_rate": SLO_DETECTION_RATE,
    "slo_latency_p99": SLO_LATENCY_P99,
    "slo_availability": SLO_AVAILABILITY,
}


def setup_metrics(app=None):
    """Setup metrics exposition (for FastAPI/Flask)."""
    if app:
        # Add /metrics endpoint
        from fastapi.responses import Response
        
        @app.get("/metrics")
        async def metrics():
            return Response(
                content=generate_latest(REGISTRY),
                media_type="text/plain; version=0.0.4; charset=utf-8",
            )
    
    return REGISTRY


def record_request(method: str, endpoint: str, status: int, latency: float):
    REQUEST_COUNT.labels(method=method, endpoint=endpoint, status=status).inc()
    REQUEST_LATENCY.labels(method=method, endpoint=endpoint).observe(latency)


def record_risk_assessment(tenant_id: str, action: str, source: str, score: float, components: Dict[str, float]):
    RISK_ASSESSMENT_COUNT.labels(tenant_id=tenant_id, action=action, source=source).inc()
    RISK_SCORE.labels(tenant_id=tenant_id).observe(score)
    for comp, val in components.items():
        RISK_COMPONENT_SCORE.labels(tenant_id=tenant_id, component=comp).observe(val)


def record_threat_check(tenant_id: str, provider: str, result: str, hit: bool = False, category: str = None):
    THREAT_CHECK_COUNT.labels(tenant_id=tenant_id, provider=provider, result=result).inc()
    if hit and category:
        THREAT_HITS.labels(tenant_id=tenant_id, category=category).inc()


def record_biometric(tenant_id: str, bio_type: str, score: float):
    BIOMETRIC_SCORE.labels(tenant_id=tenant_id, type=bio_type).observe(score)
    BIOMETRIC_SAMPLES.labels(tenant_id=tenant_id, type=bio_type).inc()


class SessionLockMetrics:
    """Wrapper class for SessionLock metrics (backward compatible)."""
    
    def __init__(self):
        self.request_latency = REQUEST_LATENCY
        self.risk_assessments = RISK_ASSESSMENT_COUNT
        self.step_ups = STEP_UP_COUNT
        self.revokes = REVOKE_COUNT
        self.threat_hits = THREAT_HITS
        self.biometric_samples = BIOMETRIC_SAMPLES
        self.model_inference = MODEL_INFERENCE_LATENCY
        self.active_sessions = ACTIVE_SESSIONS
        self.risk_score = RISK_SCORE
        self.risk_component_score = RISK_COMPONENT_SCORE


# Singleton instance
_metrics_instance = None

def get_metrics() -> SessionLockMetrics:
    """Get singleton metrics instance."""
    global _metrics_instance
    if _metrics_instance is None:
        _metrics_instance = SessionLockMetrics()
    return _metrics_instance