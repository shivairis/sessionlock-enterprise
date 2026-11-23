"""Regression tests for the hardened biometrics and threat-intel paths."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo_app"))

from app.live_security import profile_deviation, summarize_features
from sessionlock.threat_intel.aggregator import ThreatIntelAggregator
from sessionlock.threat_intel.providers import LocalBlocklistProvider, MockProvider

import pytest

from tests.test_demo import demo_client, login  # noqa: F401  (pytest fixtures)


class Profile:
    """Minimal stand-in for a stored BiometricProfile row."""

    def __init__(self, baseline):
        self.baseline = baseline


def test_digraph_is_recorded_as_a_fourth_channel():
    body = {
        "keystroke_features": {
            "dwell_times": [100, 110, 90],
            "flight_times": [50, 60, 55],
            "digraph_times": [120, 130, 125],
        },
        "mouse_features": {"velocities": []},
    }
    summary = summarize_features(body)
    assert len(summary["means"]) == 4
    assert summary["counts"][3] == 3
    assert 119 < summary["means"][3] < 131


def test_legacy_three_channel_baseline_still_scores():
    """Baselines enrolled before the digraph channel existed must keep working."""
    profile = Profile({"means": [100, 50, 0], "stds": [10, 10, 10], "counts": [40, 40, 40]})
    body = {
        "keystroke_features": {
            "dwell_times": [100, 102, 99],
            "flight_times": [50, 51, 49],
            "digraph_times": [120, 121, 119],
        },
        "mouse_features": {"velocities": []},
    }
    value = profile_deviation(profile, body)
    assert value is not None
    assert 0 <= value <= 1


def test_threat_intel_reports_its_mode_without_silent_mocks():
    unavailable = ThreatIntelAggregator(providers=[], enable_mock=False)
    local = ThreatIntelAggregator(providers=[LocalBlocklistProvider("/nonexistent.json")], enable_mock=False)
    simulated = ThreatIntelAggregator(providers=[MockProvider()], enable_mock=False)

    assert unavailable.describe()["mode"] == "unavailable"
    assert local.describe()["mode"] == "local"
    assert simulated.describe()["mode"] == "simulated"
    assert simulated.describe()["providers"] == ["MockProvider"]


@pytest.mark.asyncio
async def test_biometrics_page_reports_per_user_verification_evidence(demo_client):  # noqa: F811
    client, factory = demo_client
    await login(client, factory)
    page = await client.get("/biometrics")
    assert page.status_code == 200
    assert "Equal error rate" in page.text
    assert "Different typist flagged" in page.text
    assert "Measured separation, not a guess" in page.text
