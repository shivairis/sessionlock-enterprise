"""Biometrics processor: converts raw frontend events to anomaly scores."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import numpy as np


@dataclass
class BiometricFeatures:
    """Processed biometric features for scoring."""
    # Keystroke dynamics
    keystroke_anomaly: float = 0.0
    mean_dwell_time: float = 0.0
    mean_flight_time: float = 0.0
    typing_rhythm_cv: float = 0.0  # Coefficient of variation
    
    # Mouse dynamics
    mouse_anomaly: float = 0.0
    mean_velocity: float = 0.0
    velocity_cv: float = 0.0
    acceleration_cv: float = 0.0
    jitter_score: float = 0.0
    
    # Touch dynamics
    touch_anomaly: float = 0.0
    mean_pressure: float = 0.0
    mean_duration: float = 0.0
    swipe_velocity_cv: float = 0.0
    
    # Overall
    consistency_score: float = 1.0
    sample_count: int = 0
    
    def to_dict(self) -> Dict:
        return {
            "keystroke_anomaly": self.keystroke_anomaly,
            "mean_dwell_time": self.mean_dwell_time,
            "mean_flight_time": self.mean_flight_time,
            "typing_rhythm_cv": self.typing_rhythm_cv,
            "mouse_anomaly": self.mouse_anomaly,
            "mean_velocity": self.mean_velocity,
            "velocity_cv": self.velocity_cv,
            "acceleration_cv": self.acceleration_cv,
            "jitter_score": self.jitter_score,
            "touch_anomaly": self.touch_anomaly,
            "mean_pressure": self.mean_pressure,
            "mean_duration": self.mean_duration,
            "swipe_velocity_cv": self.swipe_velocity_cv,
            "consistency_score": self.consistency_score,
            "sample_count": self.sample_count,
        }


class BiometricsProcessor:
    """Processes raw biometric events into anomaly features."""
    
    def __init__(
        self,
        window_size: int = 100,
        min_samples_for_scoring: int = 10,
    ):
        self.window_size = window_size
        self.min_samples = min_samples_for_scoring
        
        # Per-user buffers
        self.keystroke_buffers: Dict[str, deque] = {}
        self.mouse_buffers: Dict[str, deque] = {}
        self.touch_buffers: Dict[str, deque] = {}
        
        # User baselines (learned over time)
        self.user_baselines: Dict[str, BiometricFeatures] = {}
    
    def process_keystroke(self, user_id: str, event: Dict) -> BiometricFeatures:
        """Process keystroke event: {key, dwell_time, flight_time, timestamp}."""
        if user_id not in self.keystroke_buffers:
            self.keystroke_buffers[user_id] = deque(maxlen=self.window_size)
        
        buffer = self.keystroke_buffers[user_id]
        buffer.append({
            "dwell": event.get("dwell_time", 0),
            "flight": event.get("flight_time", 0),
            "timestamp": event.get("timestamp", 0),
        })
        
        return self._compute_features(user_id)
    
    def process_mouse(self, user_id: str, event: Dict) -> BiometricFeatures:
        """Process mouse event: {x, y, velocity, acceleration, timestamp}."""
        if user_id not in self.mouse_buffers:
            self.mouse_buffers[user_id] = deque(maxlen=self.window_size)
        
        buffer = self.mouse_buffers[user_id]
        buffer.append({
            "x": event.get("x", 0),
            "y": event.get("y", 0),
            "velocity": event.get("velocity", 0),
            "acceleration": event.get("acceleration", 0),
            "timestamp": event.get("timestamp", 0),
        })
        
        return self._compute_features(user_id)
    
    def process_touch(self, user_id: str, event: Dict) -> BiometricFeatures:
        """Process touch event: {pressure, duration, swipe_velocity, timestamp}."""
        if user_id not in self.touch_buffers:
            self.touch_buffers[user_id] = deque(maxlen=self.window_size)
        
        buffer = self.touch_buffers[user_id]
        buffer.append({
            "pressure": event.get("pressure", 0),
            "duration": event.get("duration", 0),
            "swipe_velocity": event.get("swipe_velocity", 0),
            "timestamp": event.get("timestamp", 0),
        })
        
        return self._compute_features(user_id)
    
    def _compute_features(self, user_id: str) -> BiometricFeatures:
        """Compute aggregate features from all buffers."""
        features = BiometricFeatures()
        
        # Keystroke features
        ks_buffer = self.keystroke_buffers.get(user_id, deque())
        if len(ks_buffer) >= self.min_samples:
            dwells = [e["dwell"] for e in ks_buffer if e["dwell"] > 0]
            flights = [e["flight"] for e in ks_buffer if e["flight"] > 0]
            
            if dwells:
                features.mean_dwell_time = np.mean(dwells)
                features.typing_rhythm_cv = np.std(dwells) / (np.mean(dwells) + 1e-10)
            if flights:
                features.mean_flight_time = np.mean(flights)
            
            # Anomaly: compare to baseline
            baseline = self.user_baselines.get(user_id)
            if baseline and baseline.mean_dwell_time > 0:
                dwell_diff = abs(features.mean_dwell_time - baseline.mean_dwell_time) / baseline.mean_dwell_time
                rhythm_diff = abs(features.typing_rhythm_cv - baseline.typing_rhythm_cv) / (baseline.typing_rhythm_cv + 1e-10)
                features.keystroke_anomaly = min(1.0, (dwell_diff + rhythm_diff) / 2)
        
        # Mouse features
        ms_buffer = self.mouse_buffers.get(user_id, deque())
        if len(ms_buffer) >= self.min_samples:
            velocities = [e["velocity"] for e in ms_buffer if e["velocity"] > 0]
            accelerations = [e["acceleration"] for e in ms_buffer if e["acceleration"] > 0]
            
            if velocities:
                features.mean_velocity = np.mean(velocities)
                features.velocity_cv = np.std(velocities) / (np.mean(velocities) + 1e-10)
            if accelerations:
                features.acceleration_cv = np.std(accelerations) / (np.mean(accelerations) + 1e-10)
            
            # Jitter: high-frequency direction changes
            positions = [(e["x"], e["y"]) for e in ms_buffer]
            if len(positions) > 2:
                angles = []
                for i in range(2, len(positions)):
                    v1 = np.array(positions[i-1]) - np.array(positions[i-2])
                    v2 = np.array(positions[i]) - np.array(positions[i-1])
                    if np.linalg.norm(v1) > 0 and np.linalg.norm(v2) > 0:
                        cos_angle = np.dot(v1, v2) / (np.linalg.norm(v1) * np.linalg.norm(v2))
                        cos_angle = np.clip(cos_angle, -1, 1)
                        angles.append(np.arccos(cos_angle))
                if angles:
                    features.jitter_score = np.mean(angles) / np.pi  # Normalize
            
            baseline = self.user_baselines.get(user_id)
            if baseline and baseline.mean_velocity > 0:
                vel_diff = abs(features.mean_velocity - baseline.mean_velocity) / baseline.mean_velocity
                cv_diff = abs(features.velocity_cv - baseline.velocity_cv) / (baseline.velocity_cv + 1e-10)
                features.mouse_anomaly = min(1.0, (vel_diff + cv_diff + features.jitter_score) / 3)
        
        # Touch features
        tc_buffer = self.touch_buffers.get(user_id, deque())
        if len(tc_buffer) >= self.min_samples:
            pressures = [e["pressure"] for e in tc_buffer if e["pressure"] > 0]
            durations = [e["duration"] for e in tc_buffer if e["duration"] > 0]
            swipe_vels = [e["swipe_velocity"] for e in tc_buffer if e["swipe_velocity"] > 0]
            
            if pressures:
                features.mean_pressure = np.mean(pressures)
            if durations:
                features.mean_duration = np.mean(durations)
            if swipe_vels:
                features.swipe_velocity_cv = np.std(swipe_vels) / (np.mean(swipe_vels) + 1e-10)
            
            baseline = self.user_baselines.get(user_id)
            if baseline and baseline.mean_pressure > 0:
                press_diff = abs(features.mean_pressure - baseline.mean_pressure) / baseline.mean_pressure
                dur_diff = abs(features.mean_duration - baseline.mean_duration) / (baseline.mean_duration + 1e-10)
                features.touch_anomaly = min(1.0, (press_diff + dur_diff) / 2)
        
        # Overall consistency
        anomalies = [features.keystroke_anomaly, features.mouse_anomaly, features.touch_anomaly]
        active_anomalies = [a for a in anomalies if a > 0]
        if active_anomalies:
            features.consistency_score = 1.0 - np.mean(active_anomalies)
        else:
            features.consistency_score = 1.0
        
        features.sample_count = len(ks_buffer) + len(ms_buffer) + len(tc_buffer)
        
        return features
    
    def update_baseline(self, user_id: str):
        """Update user baseline from current buffers (call periodically)."""
        features = self._compute_features(user_id)
        if features.sample_count >= self.min_samples * 3:
            self.user_baselines[user_id] = features
    
    def get_features(self, user_id: str) -> BiometricFeatures:
        """Get current features for a user."""
        return self._compute_features(user_id)
    
    def reset_user(self, user_id: str):
        """Reset all buffers for a user (e.g., after verified step-up)."""
        self.keystroke_buffers.pop(user_id, None)
        self.mouse_buffers.pop(user_id, None)
        self.touch_buffers.pop(user_id, None)