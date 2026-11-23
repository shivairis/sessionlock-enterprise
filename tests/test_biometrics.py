"""Tests for BiometricsProcessor."""

import pytest
from sessionlock.core.biometrics import BiometricsProcessor, BiometricFeatures


@pytest.fixture
def biometrics_processor():
    return BiometricsProcessor(min_samples_for_scoring=5)


def test_keystroke_processing(biometrics_processor):
    """Test keystroke event processing."""
    user_id = "test_user"
    keystrokes = [
        {"dwell_time": 100, "flight_time": 50, "timestamp": 1000},
        {"dwell_time": 120, "flight_time": 60, "timestamp": 1150},
        {"dwell_time": 90, "flight_time": 40, "timestamp": 1270},
        {"dwell_time": 110, "flight_time": 55, "timestamp": 1400},
        {"dwell_time": 105, "flight_time": 45, "timestamp": 1520},
    ]
    
    for ks in keystrokes:
        features = biometrics_processor.process_keystroke(user_id, ks)
    
    # After enough samples, we should have features
    assert isinstance(features, BiometricFeatures)
    assert features.mean_dwell_time > 0
    assert features.mean_flight_time > 0


def test_mouse_processing(biometrics_processor):
    """Test mouse event processing."""
    user_id = "test_user"
    mouse_events = [
        {"x": 100, "y": 100, "velocity": 10, "acceleration": 2, "timestamp": 1000},
        {"x": 150, "y": 120, "velocity": 15, "acceleration": 3, "timestamp": 1050},
        {"x": 200, "y": 150, "velocity": 12, "acceleration": 1, "timestamp": 1100},
        {"x": 250, "y": 180, "velocity": 18, "acceleration": 4, "timestamp": 1150},
        {"x": 300, "y": 200, "velocity": 14, "acceleration": 2, "timestamp": 1200},
    ]
    
    for ms in mouse_events:
        features = biometrics_processor.process_mouse(user_id, ms)
    
    assert isinstance(features, BiometricFeatures)
    assert features.mean_velocity > 0


def test_touch_processing(biometrics_processor):
    """Test touch event processing."""
    user_id = "test_user"
    touch_events = [
        {"pressure": 0.5, "duration": 100, "swipe_velocity": 50, "timestamp": 1000},
        {"pressure": 0.6, "duration": 120, "swipe_velocity": 60, "timestamp": 1150},
        {"pressure": 0.4, "duration": 90, "swipe_velocity": 40, "timestamp": 1270},
        {"pressure": 0.55, "duration": 110, "swipe_velocity": 55, "timestamp": 1390},
        {"pressure": 0.45, "duration": 95, "swipe_velocity": 45, "timestamp": 1500},
    ]
    
    for ts in touch_events:
        features = biometrics_processor.process_touch(user_id, ts)
    
    assert isinstance(features, BiometricFeatures)
    assert features.mean_pressure > 0


def test_empty_biometrics(biometrics_processor):
    """Test handling of empty biometric data."""
    user_id = "test_user_empty"
    features = biometrics_processor.get_features(user_id)
    
    assert isinstance(features, BiometricFeatures)
    assert features.sample_count == 0
    assert features.consistency_score == 1.0


def test_anomaly_detection(biometrics_processor):
    """Test anomaly detection against baseline."""
    user_id = "test_user_anomaly"
    
    # Build baseline with normal typing
    normal_keystrokes = [
        {"dwell_time": 100, "flight_time": 50, "timestamp": i * 100 + 1000}
        for i in range(20)
    ]
    for ks in normal_keystrokes:
        biometrics_processor.process_keystroke(user_id, ks)
    
    # Update baseline
    biometrics_processor.update_baseline(user_id)
    
    # Now test with anomalous typing (much slower)
    anomalous_keystrokes = [
        {"dwell_time": 300, "flight_time": 200, "timestamp": i * 100 + 3000}
        for i in range(20)
    ]
    for ks in anomalous_keystrokes:
        features = biometrics_processor.process_keystroke(user_id, ks)
    
    # Should detect anomaly
    assert features.keystroke_anomaly > 0.5


def test_baseline_update(biometrics_processor):
    """Test profile update with exponential moving average."""
    user_id = "test_user_baseline"
    
    # Initial normal typing
    normal_keystrokes = [
        {"dwell_time": 100, "flight_time": 50, "timestamp": i * 100 + 1000}
        for i in range(20)
    ]
    for ks in normal_keystrokes:
        biometrics_processor.process_keystroke(user_id, ks)
    
    biometrics_processor.update_baseline(user_id)
    baseline_dwell = biometrics_processor.user_baselines[user_id].mean_dwell_time
    
    # Now faster typing
    fast_keystrokes = [
        {"dwell_time": 80, "flight_time": 40, "timestamp": i * 100 + 3000}
        for i in range(20)
    ]
    for ks in fast_keystrokes:
        biometrics_processor.process_keystroke(user_id, ks)
    
    biometrics_processor.update_baseline(user_id)
    new_dwell = biometrics_processor.user_baselines[user_id].mean_dwell_time
    
    # Baseline should move towards new features
    assert new_dwell < baseline_dwell
    assert new_dwell > 80


def test_reset_user(biometrics_processor):
    """Test resetting user buffers."""
    user_id = "test_user_reset"
    
    # Add some data
    keystrokes = [
        {"dwell_time": 100, "flight_time": 50, "timestamp": i * 100 + 1000}
        for i in range(10)
    ]
    for ks in keystrokes:
        biometrics_processor.process_keystroke(user_id, ks)
    
    # Verify data exists
    features = biometrics_processor.get_features(user_id)
    assert features.sample_count > 0
    
    # Reset
    biometrics_processor.reset_user(user_id)
    
    # Verify data is gone
    features = biometrics_processor.get_features(user_id)
    assert features.sample_count == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])