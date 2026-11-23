#!/usr/bin/env python3
"""Synthetic Data Generator for SessionLock Evaluation.

Generates labeled Parquet datasets with controllable attack injections
matching the BehavioralProfiler feature schema exactly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from tqdm import tqdm


@dataclass
class AttackConfig:
    """Configuration for a specific attack type."""
    name: str
    probability: float
    ip_rotation_rate: float = 0.0
    ua_spoof_rate: float = 0.0
    behavioral_drift_rate: float = 0.0
    credential_stuffing_burst: int = 1
    session_hijack_prob: float = 0.0
    insider_anomaly_magnitude: float = 0.0


@dataclass
class UserProfile:
    """Synthetic user behavioral profile."""
    user_id: str
    tenant_id: str
    base_ips: List[str]
    base_asns: List[str]
    base_countries: List[str]
    base_uas: List[str]
    base_tls: List[str]
    active_hours: List[int]
    active_days: List[int]
    session_duration_mean: float
    session_duration_std: float
    inter_request_mean: float
    inter_request_std: float
    sensitivity_dist: Dict[str, float]
    step_up_prob: float
    created_at: float


ATTACK_CONFIGS = {
    "credential_stuffing": AttackConfig(
        name="credential_stuffing",
        probability=0.15,
        ip_rotation_rate=0.8,
        ua_spoof_rate=0.6,
        credential_stuffing_burst=50,
    ),
    "session_hijack": AttackConfig(
        name="session_hijack",
        probability=0.10,
        ip_rotation_rate=0.3,
        ua_spoof_rate=0.4,
        session_hijack_prob=0.9,
    ),
    "insider_threat": AttackConfig(
        name="insider_threat",
        probability=0.08,
        behavioral_drift_rate=0.5,
        insider_anomaly_magnitude=0.7,
    ),
    "ip_rotation": AttackConfig(
        name="ip_rotation",
        probability=0.12,
        ip_rotation_rate=0.9,
        ua_spoof_rate=0.2,
    ),
    "ua_spoofing": AttackConfig(
        name="ua_spoofing",
        probability=0.10,
        ua_spoof_rate=0.85,
        ip_rotation_rate=0.1,
    ),
    "behavioral_drift": AttackConfig(
        name="behavioral_drift",
        probability=0.10,
        behavioral_drift_rate=0.6,
        insider_anomaly_magnitude=0.4,
    ),
}

BENIGN_CONFIG = AttackConfig(name="benign", probability=0.35)

COMMON_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]

COMMON_TLS = [
    "HTTP/1.1",
    "HTTP/2:TLS_AES_256_GCM_SHA384",
    "HTTP/2:TLS_CHACHA20_POLY1305_SHA256",
    "HTTP/3:TLS_AES_128_GCM_SHA256",
]

COMMON_ASNS = [
    ("AS15169", "Google LLC", "US"),
    ("AS16509", "Amazon.com Inc.", "US"),
    ("AS13335", "Cloudflare Inc.", "US"),
    ("AS8075", "Microsoft Corporation", "US"),
    ("AS32934", "Facebook Inc.", "US"),
    ("AS14061", "DigitalOcean LLC", "US"),
    ("AS24940", "Hetzner Online GmbH", "DE"),
    ("AS60068", "CDN77", "GB"),
    ("AS209242", "Cloudflare London", "GB"),
    ("AS37963", "Alibaba Cloud", "CN"),
]

COMMON_COUNTRIES = ["US", "GB", "DE", "FR", "JP", "SG", "AU", "CA", "BR", "IN"]


def fingerprint_ua(ua: str) -> str:
    """Create stable fingerprint from User-Agent (matches BehavioralProfiler)."""
    return hashlib.sha256(ua[:200].encode()).hexdigest()[:16]


def fingerprint_tls(tls: str) -> str:
    """Create fingerprint from TLS channel string (matches BehavioralProfiler)."""
    return hashlib.sha256(tls.encode()).hexdigest()[:16]


def generate_user_profiles(
    num_users: int,
    num_tenants: int,
    seed: int,
) -> List[UserProfile]:
    """Generate synthetic user behavioral profiles."""
    rng = np.random.default_rng(seed)
    profiles = []
    
    for i in range(num_users):
        tenant_id = f"tenant_{rng.integers(0, num_tenants)}"
        num_base_ips = rng.integers(1, 4)
        num_base_uas = rng.integers(1, 3)
        
        base_ips = [f"192.168.{rng.integers(1, 255)}.{rng.integers(1, 255)}" for _ in range(num_base_ips)]
        base_asns = [rng.choice(COMMON_ASNS)[0] for _ in range(num_base_ips)]
        base_countries = [rng.choice(COMMON_COUNTRIES) for _ in range(num_base_ips)]
        base_uas = rng.choice(COMMON_UAS, size=num_base_uas, replace=False).tolist()
        base_tls = rng.choice(COMMON_TLS, size=rng.integers(1, 3), replace=False).tolist()
        
        # Active hours: biased toward business hours with some variance
        active_hours = list(range(max(0, 8 - rng.integers(0, 4)), min(24, 18 + rng.integers(0, 4))))
        active_days = list(range(0, 5))  # Mon-Fri, maybe weekend
        if rng.random() < 0.3:
            active_days.extend([5, 6])
        
        profiles.append(UserProfile(
            user_id=f"user_{i:05d}",
            tenant_id=tenant_id,
            base_ips=base_ips,
            base_asns=base_asns,
            base_countries=base_countries,
            base_uas=base_uas,
            base_tls=base_tls,
            active_hours=active_hours,
            active_days=active_days,
session_duration_mean=max(60, rng.normal(1800, 600)),
        session_duration_std=max(10, rng.normal(300, 100)),
        inter_request_mean=max(0.5, rng.normal(5.0, 2.0)),
        inter_request_std=max(0.1, rng.normal(2.0, 1.0)),
            sensitivity_dist={"low": 0.6, "medium": 0.3, "high": 0.1},
            step_up_prob=rng.beta(1, 20),  # Low probability
            created_at=time.time() - rng.integers(86400 * 30, 86400 * 365),  # 30 days to 1 year ago
        ))
    
    return profiles


def generate_session_events(
    profile: UserProfile,
    session_id: str,
    start_time: float,
    attack_type: Optional[str],
    rng: np.random.Generator,
) -> List[Dict[str, Any]]:
    """Generate events for a single session."""
    events = []
    attack_config = ATTACK_CONFIGS.get(attack_type, BENIGN_CONFIG) if attack_type else BENIGN_CONFIG
    
    # Session duration
    duration = max(60, rng.normal(profile.session_duration_mean, profile.session_duration_std))
    num_requests = max(1, int(duration / max(1, rng.normal(profile.inter_request_mean, profile.inter_request_std))))
    
    # Pick base signals for this session
    base_ip_idx = rng.integers(0, len(profile.base_ips))
    base_ua_idx = rng.integers(0, len(profile.base_uas))
    base_tls_idx = rng.integers(0, len(profile.base_tls))
    
    current_ip = profile.base_ips[base_ip_idx]
    current_asn = profile.base_asns[base_ip_idx]
    current_country = profile.base_countries[base_ip_idx]
    current_ua = profile.base_uas[base_ua_idx]
    current_tls = profile.base_tls[base_tls_idx]
    
    session_start = start_time
    last_request_time = session_start
    
    for req_idx in range(num_requests):
        timestamp = last_request_time + max(0.1, rng.normal(profile.inter_request_mean, profile.inter_request_std))
        inter_request_time = timestamp - last_request_time
        last_request_time = timestamp
        
        # Apply attack mutations
        is_attack = False
        attack_signal = None
        
        if attack_type:
            # IP Rotation
            if attack_config.ip_rotation_rate > 0 and rng.random() < attack_config.ip_rotation_rate:
                current_ip = f"10.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
                current_asn = rng.choice(COMMON_ASNS)[0]
                current_country = rng.choice(COMMON_COUNTRIES)
                is_attack = True
                attack_signal = "ip"
            
            # UA Spoofing
            if attack_config.ua_spoof_rate > 0 and rng.random() < attack_config.ua_spoof_rate:
                current_ua = rng.choice(COMMON_UAS)
                is_attack = True
                attack_signal = attack_signal or "user_agent"
            
            # Behavioral Drift (timing, active hours)
            if attack_config.behavioral_drift_rate > 0 and rng.random() < attack_config.behavioral_drift_rate:
                # Drift to unusual hour
                timestamp = timestamp + rng.normal(0, 3600 * attack_config.insider_anomaly_magnitude)
                is_attack = True
                attack_signal = attack_signal or "time"
            
            # Session Hijack (sudden IP+UA change mid-session)
            if attack_config.session_hijack_prob > 0 and req_idx > num_requests // 2 and rng.random() < attack_config.session_hijack_prob:
                current_ip = f"172.16.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
                current_asn = rng.choice(COMMON_ASNS)[0]
                current_country = rng.choice(COMMON_COUNTRIES)
                current_ua = rng.choice(COMMON_UAS)
                is_attack = True
                attack_signal = "session_hijack"
            
            # Credential Stuffing (burst requests)
            if attack_type == "credential_stuffing" and req_idx < attack_config.credential_stuffing_burst:
                inter_request_time = max(0.1, rng.exponential(0.5))
                timestamp = last_request_time + inter_request_time
        
        # Sensitivity
        sensitivity = rng.choice(
            list(profile.sensitivity_dist.keys()),
            p=list(profile.sensitivity_dist.values())
        )
        
        # Decision (simulate policy)
        decision = "ALLOW"
        if is_attack and rng.random() < 0.7:
            decision = "STEP_UP"
        if is_attack and attack_type in ("session_hijack", "credential_stuffing") and rng.random() < 0.3:
            decision = "REVOKE"
        
        hour = time.localtime(timestamp).tm_hour
        day = time.localtime(timestamp).tm_wday
        
        event = {
            "user_id": profile.user_id,
            "tenant_id": profile.tenant_id,
            "session_id": session_id,
            "timestamp": timestamp,
            "ip": current_ip,
            "asn": current_asn,
            "country": current_country,
            "user_agent": current_ua,
            "ua_fingerprint": fingerprint_ua(current_ua),
            "tls_channel": current_tls,
            "tls_fingerprint": fingerprint_tls(current_tls),
            "hour": hour,
            "day_of_week": day,
            "inter_request_time": inter_request_time,
            "session_duration": duration if req_idx == num_requests - 1 else 0,
            "sensitivity": sensitivity,
            "decision": decision,
            "label": 1 if is_attack else 0,
            "attack_type": attack_type if is_attack else "benign",
            "attack_signal": attack_signal,
        }
        events.append(event)
    
    return events


def build_dataset(
    num_users: int,
    num_tenants: int,
    sessions_per_user: int,
    attack_ratio: float,
    seed: int,
    output_path: str,
) -> pd.DataFrame:
    """Build the complete synthetic dataset."""
    rng = np.random.default_rng(seed)
    
    print(f"Generating {num_users} users across {num_tenants} tenants...")
    profiles = generate_user_profiles(num_users, num_tenants, seed)
    
    all_events = []
    attack_types = list(ATTACK_CONFIGS.keys())
    
    for profile in tqdm(profiles, desc="Generating sessions"):
        for sess_idx in range(sessions_per_user):
            session_id = f"{profile.user_id}_sess_{sess_idx:04d}"
            start_time = profile.created_at + rng.integers(0, 86400 * 30) + sess_idx * 86400
            
            # Determine if this session has an attack
            if rng.random() < attack_ratio:
                probs = np.array([c.probability for c in ATTACK_CONFIGS.values()])
                probs = probs / probs.sum()
                attack_type = rng.choice(attack_types, p=probs)
            else:
                attack_type = None
            
            events = generate_session_events(profile, session_id, start_time, attack_type, rng)
            all_events.extend(events)
    
    df = pd.DataFrame(all_events)
    
    # Ensure column order matches BehavioralProfiler feature expectations
    feature_columns = [
        "user_id", "tenant_id", "session_id", "timestamp",
        "ip", "asn", "country", "user_agent", "ua_fingerprint",
        "tls_channel", "tls_fingerprint", "hour", "day_of_week",
        "inter_request_time", "session_duration", "sensitivity",
        "decision", "label", "attack_type", "attack_signal",
    ]
    df = df[feature_columns]
    
    # Write Parquet
    table = pa.Table.from_pandas(df)
    pq.write_table(table, output_path, compression="snappy")
    
    print(f"Dataset written to {output_path}")
    print(f"Total events: {len(df)}")
    print(f"Attack events: {df['label'].sum()} ({df['label'].mean()*100:.1f}%)")
    print(f"Attack type distribution:\n{df[df['label']==1]['attack_type'].value_counts()}")
    
    return df


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic SessionLock dataset")
    parser.add_argument("--users", type=int, default=1000, help="Number of users")
    parser.add_argument("--tenants", type=int, default=10, help="Number of tenants")
    parser.add_argument("--sessions", type=int, default=20, help="Sessions per user")
    parser.add_argument("--attack-ratio", type=float, default=0.3, help="Fraction of sessions with attacks")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--output", type=str, default="data/synthetic.parquet", help="Output Parquet path")
    args = parser.parse_args()
    
    import os
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    
    build_dataset(
        num_users=args.users,
        num_tenants=args.tenants,
        sessions_per_user=args.sessions,
        attack_ratio=args.attack_ratio,
        seed=args.seed,
        output_path=args.output,
    )


if __name__ == "__main__":
    main()