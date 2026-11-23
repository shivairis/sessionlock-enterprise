"""Tests for attack simulator."""

import pytest
from attacks.simulator import AttackSimulator, SCENARIOS, AttackScenario


def test_scenarios_defined():
    """Test all scenarios are defined."""
    assert len(SCENARIOS) == 6
    expected = [
        "credential_stuffing",
        "session_hijack",
        "ip_rotation",
        "ua_spoofing",
        "insider_threat",
        "behavioral_mimicry",
    ]
    for name in expected:
        assert name in SCENARIOS
        assert isinstance(SCENARIOS[name], AttackScenario)


def test_scenario_structure():
    """Test scenario structure."""
    for name, scenario in SCENARIOS.items():
        assert scenario.name == name
        assert scenario.description
        assert isinstance(scenario.steps, list)
        assert len(scenario.steps) > 0
        
        for step in scenario.steps:
            assert "action" in step
            assert scenario.expected_detection in ["step_up", "revoke", "alert"]


@pytest.mark.asyncio
async def test_simulator_initialization():
    """Test simulator initialization."""
    simulator = AttackSimulator("http://localhost:8000")
    assert simulator.base_url == "http://localhost:8000"
    await simulator.close()


@pytest.mark.asyncio
async def test_simulator_invalid_scenario():
    """Test simulator with invalid scenario."""
    simulator = AttackSimulator("http://localhost:8000")
    
    with pytest.raises(ValueError):
        await simulator.run_scenario("invalid_scenario")
    
    await simulator.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])