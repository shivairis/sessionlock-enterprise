"""Replay inputs and policy comparison over a fixed presentation corpus."""
from app.intelligence import Signals, analyze
from app.policy import decide

SCENARIOS = {
    "normal": ("Normal session", "192.0.2.10", "192.0.2.10", 0, 18, .10, 0),
    "network": ("Legitimate IP change", "192.0.2.10", "198.51.100.20", 0, 24, .14, 0),
    "relocation": ("IP, country and ASN change", "192.0.2.10", "203.0.113.45", 0, 25, .12, 0),
    "user_agent": ("Browser user-agent override", "192.0.2.10", "192.0.2.10", 0, 24, .12, 0),
    "device": ("New device", "192.0.2.10", "192.0.2.10", 1, 30, .24, 0),
    "drift": ("Behavioral drift", "192.0.2.10", "192.0.2.10", 0, 43, .79, 0),
    "rotation": ("IP rotation and request burst", "192.0.2.10", "203.0.113.61", 0, 170, .34, 3),
    "hijack": ("Suspected session hijack", "192.0.2.10", "203.0.113.77", 1, 141, .89, 4),
}

def assess_scenario(key, policy):
    name, baseline_ip, observed_ip, device, rate, drift, failures = SCENARIOS[key]
    signals = Signals(new_network=int(baseline_ip != observed_ip), new_device=int(device or key == "user_agent"),
                      requests_per_minute=rate, biometric_deviation=drift, failed_auth_attempts=failures)
    model = analyze(signals, policy.get("risk_model", "3.1.0"))
    relocated = key == "relocation"
    decision = decide(signals, model["risk_probability"], policy, country_changed=relocated, asn_changed=relocated, user_agent_changed=key == "user_agent", device_changed=device,
                      ml_anomalous=model["anomalous"])
    network = {"country_changed": relocated, "asn_changed": relocated, "baseline_country": "IN", "observed_country": "DE" if relocated else "IN",
               "baseline_asn": "AS64512", "observed_asn": "AS64513" if relocated else "AS64512"}
    return {"name": name, "baseline_ip": baseline_ip, "observed_ip": observed_ip,
            "signals": signals.model_dump(), "network_context": network, "changes": decision.changes, "rule": decision.rule, "engine": 2, "model": model, "action": decision.action,
            "score": decision.score, "reason": decision.reason, "version": policy["version"]}
