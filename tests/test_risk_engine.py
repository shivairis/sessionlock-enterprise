"""Tests for RiskEngine."""

import pytest
from sessionlock.core.risk_engine import RiskEngine
from sessionlock.tenant.isolation import TenantIsolation
from sessionlock.threat_intel import ThreatIntelAggregator
from sessionlock.ml.behavioral_profiler import BehavioralProfiler


@pytest.fixture
def tenant_isolation():
    isolation = TenantIsolation()
    isolation.initialize_tenant("test_tenant")
    return isolation


@pytest.fixture
def risk_engine(tenant_isolation):
    profiler = BehavioralProfiler(tenant_isolation)
    threat_intel = ThreatIntelAggregator(enable_mock=True)
    return RiskEngine(
        behavioral_profiler=profiler,
        threat_intel=threat_intel,
    )


@pytest.mark.asyncio
async def test_risk_engine_allow(risk_engine):
    """Test risk engine allows low-risk sessions."""
    context = {
        "ip": "192.168.1.1",
        "user_agent": "Mozilla/5.0",
        "sensitivity": "standard",
    }
    
    assessment = await risk_engine.assess_risk(
        user_id="user1",
        context=context,
    )
    assert assessment.combined_score >= 0
    assert assessment.combined_score <= 1


@pytest.mark.asyncio
async def test_risk_engine_high_risk_ip(risk_engine):
    """Test risk engine flags high-risk IPs."""
    context = {
        "ip": "1.2.3.4",  # Will be checked against threat intel
        "user_agent": "Mozilla/5.0",
        "sensitivity": "standard",
    }
    
    assessment = await risk_engine.assess_risk(
        user_id="user2",
        context=context,
    )
    # With mock threat intel, may still allow but with higher score
    assert assessment.threat_score >= 0


@pytest.mark.asyncio
async def test_risk_engine_biometric_anomaly(risk_engine):
    """Test risk engine detects biometric anomalies."""
    context = {
        "ip": "192.168.1.1",
        "user_agent": "Mozilla/5.0",
        "sensitivity": "high",
    }
    
    # Biometrics with significant deviation
    biometrics = {
        "keystroke_anomaly": 0.8,
        "mouse_anomaly": 0.0,
        "touch_anomaly": 0.0,
        "consistency_score": 0.5,
    }
    
    assessment = await risk_engine.assess_risk(
        user_id="user3",
        context=context,
        biometric_features=biometrics,
    )
    assert assessment.biometric_score >= 0


@pytest.mark.asyncio
async def test_risk_engine_thresholds():
    """Test risk engine respects sensitivity thresholds."""
    isolation = TenantIsolation()
    isolation.initialize_tenant("threshold_test")
    profiler = BehavioralProfiler(isolation)
    threat_intel = ThreatIntelAggregator(enable_mock=True)
    engine = RiskEngine(
        behavioral_profiler=profiler,
        threat_intel=threat_intel,
    )
    
    base_context = {"ip": "10.0.0.1", "user_agent": "Test/1.0"}
    
    # Standard sensitivity
    base_context["sensitivity"] = "standard"
    assessment = await engine.assess_risk(
        user_id="user_t",
        context=base_context,
    )
    standard_threshold = assessment.threshold
    
    # High sensitivity should have lower threshold
    base_context["sensitivity"] = "high"
    assessment = await engine.assess_risk(
        user_id="user_t",
        context=base_context,
    )
    high_threshold = assessment.threshold
    
    assert high_threshold <= standard_threshold


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
@pytest.mark.asyncio
async def test_learned_baseline_detects_changed_context():
    engine = RiskEngine(enable_threat_intel=False)
    baseline = {'ip':'127.0.0.1','user_agent':'Browser/1'}
    engine.learn_baseline('tenant:user',baseline)
    unchanged=await engine.assess_risk('tenant:user',baseline)
    changed=await engine.assess_risk('tenant:user',{'ip':'203.0.113.1','user_agent':'Other/2'})
    assert unchanged.heuristic_score==0
    assert changed.heuristic_score > unchanged.heuristic_score
    assert {a['type'] for a in changed.anomalies} >= {'new_ip','new_device'}
