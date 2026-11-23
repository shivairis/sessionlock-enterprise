"""Attack simulator for red-team testing and evaluation."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx
from tqdm import tqdm


@dataclass
class AttackScenario:
    """Definition of an attack scenario."""
    name: str
    description: str
    target_user: str
    target_tenant: str
    steps: List[Dict[str, Any]]
    expected_detection: str  # "step_up", "revoke", "alert"


# Predefined attack scenarios
SCENARIOS = {
    "credential_stuffing": AttackScenario(
        name="credential_stuffing",
        description="Rapid login attempts from rotating IPs with different UAs",
        target_user="user_00001",
        target_tenant="default",
        steps=[
            {"action": "login", "ip_rotate": True, "ua_rotate": True, "burst": 50, "delay_range": (0.1, 0.5)},
        ],
        expected_detection="revoke",
    ),
    "session_hijack": AttackScenario(
        name="session_hijack",
        description="Steal session cookie, use from different IP/device",
        target_user="user_00002",
        target_tenant="default",
        steps=[
            {"action": "normal", "duration": 300},  # Normal session
            {"action": "hijack", "new_ip": True, "new_ua": True, "immediate": True},
        ],
        expected_detection="revoke",
    ),
    "ip_rotation": AttackScenario(
        name="ip_rotation",
        description="Gradual IP rotation to evade detection",
        target_user="user_00003",
        target_tenant="default",
        steps=[
            {"action": "rotate_ip", "interval": 60, "count": 10, "same_ua": True},
        ],
        expected_detection="step_up",
    ),
    "ua_spoofing": AttackScenario(
        name="ua_spoofing",
        description="Rapid User-Agent switching",
        target_user="user_00004",
        target_tenant="default",
        steps=[
            {"action": "rotate_ua", "interval": 10, "count": 20, "same_ip": True},
        ],
        expected_detection="step_up",
    ),
    "insider_threat": AttackScenario(
        name="insider_threat",
        description="Legitimate user accessing unusual resources at unusual times",
        target_user="user_00005",
        target_tenant="default",
        steps=[
            {"action": "anomalous_access", "unusual_hour": True, "unusual_resource": True, "count": 5},
        ],
        expected_detection="step_up",
    ),
    "behavioral_mimicry": AttackScenario(
        name="behavioral_mimicry",
        description="Attacker mimics victim's typing/mouse patterns",
        target_user="user_00006",
        target_tenant="default",
        steps=[
            {"action": "mimic_biometrics", "target_user": "user_00001", "accuracy": 0.8},
        ],
        expected_detection="step_up",
    ),
}


class AttackSimulator:
    """Simulates attacks against SessionLock API."""
    
    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        tenant_id: str = "default",
    ):
        self.base_url = base_url
        self.tenant_id = tenant_id
        self.client = httpx.AsyncClient(timeout=30.0)
        self.results: List[Dict] = []
    
    async def run_scenario(self, scenario_name: str, repetitions: int = 1) -> List[Dict]:
        """Run a specific attack scenario."""
        scenario = SCENARIOS.get(scenario_name)
        if not scenario:
            raise ValueError(f"Unknown scenario: {scenario_name}")
        
        results = []
        for rep in range(repetitions):
            print(f"Running {scenario_name} (rep {rep+1}/{repetitions})...")
            result = await self._execute_scenario(scenario)
            result["repetition"] = rep
            results.append(result)
        
        self.results.extend(results)
        return results
    
    async def _execute_scenario(self, scenario: AttackScenario) -> Dict:
        """Execute a single scenario."""
        start_time = time.time()
        detections = []
        
        for step in scenario.steps:
            action = step["action"]
            
            if action == "login":
                await self._simulate_credential_stuffing(scenario, step, detections)
            elif action == "normal":
                await self._simulate_normal_session(scenario, step, detections)
            elif action == "hijack":
                await self._simulate_hijack(scenario, step, detections)
            elif action == "rotate_ip":
                await self._simulate_ip_rotation(scenario, step, detections)
            elif action == "rotate_ua":
                await self._simulate_ua_rotation(scenario, step, detections)
            elif action == "anomalous_access":
                await self._simulate_anomalous_access(scenario, step, detections)
            elif action == "mimic_biometrics":
                await self._simulate_biometric_mimicry(scenario, step, detections)
        
        duration = time.time() - start_time
        
        return {
            "scenario": scenario.name,
            "target_user": scenario.target_user,
            "duration_s": duration,
            "detections": detections,
            "expected": scenario.expected_detection,
            "detected": any(d["action"] in ("step_up", "revoke") for d in detections),
        }
    
    async def _make_risk_request(
        self,
        user_id: str,
        session_id: str,
        context: Dict,
        biometrics: Dict = None,
    ) -> Dict:
        """Make risk assessment request."""
        payload = {
            "user_id": user_id,
            "tenant_id": self.tenant_id,
            "session_id": session_id,
            **context,
        }
        
        if biometrics:
            payload["biometrics"] = biometrics
        
        resp = await self.client.post(f"{self.base_url}/api/v1/risk/assess", json=payload)
        return resp.json()
    
    def _random_ip(self) -> str:
        return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
    
    def _random_ua(self) -> str:
        uas = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
        ]
        return random.choice(uas)
    
    async def _simulate_credential_stuffing(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_attack_{int(time.time())}"
        for i in range(step["burst"]):
            context = {
                "ip": self._random_ip() if step.get("ip_rotate") else "192.168.1.1",
                "user_agent": self._random_ua() if step.get("ua_rotate") else "Mozilla/5.0",
                "asn": f"AS{random.randint(10000, 99999)}",
                "country": random.choice(["US", "CN", "RU", "BR"]),
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "high",
                "action": "login",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(random.uniform(*step.get("delay_range", (0.1, 0.5))))
    
    async def _simulate_normal_session(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_normal_{int(time.time())}"
        for i in range(20):
            context = {
                "ip": "192.168.1.1",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "asn": "AS15169",
                "country": "US",
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "low",
                "action": "view",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(5)
    
    async def _simulate_hijack(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_hijack_{int(time.time())}"
        # First, establish normal session
        for i in range(5):
            context = {
                "ip": "192.168.1.1",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "asn": "AS15169",
                "country": "US",
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "low",
                "action": "view",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(2)
        
        # Then hijack
        context = {
            "ip": self._random_ip(),
            "user_agent": self._random_ua(),
            "asn": f"AS{random.randint(10000, 99999)}",
            "country": random.choice(["CN", "RU", "BR"]),
            "tls_channel": "HTTP/1.1",
            "sensitivity": "high",
            "action": "admin_action",
        }
        result = await self._make_risk_request(scenario.target_user, session_id, context)
        detections.append({"step": "hijack", "action": result["action"], "score": result["risk_score"]["combined_score"]})
    
    async def _simulate_ip_rotation(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_iprot_{int(time.time())}"
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        for i in range(step["count"]):
            context = {
                "ip": self._random_ip(),
                "user_agent": ua,
                "asn": f"AS{random.randint(10000, 99999)}",
                "country": random.choice(["US", "GB", "DE", "FR"]),
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "medium",
                "action": "api_call",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(step["interval"])
    
    async def _simulate_ua_rotation(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_uarot_{int(time.time())}"
        ip = "192.168.1.1"
        for i in range(step["count"]):
            context = {
                "ip": ip,
                "user_agent": self._random_ua(),
                "asn": "AS15169",
                "country": "US",
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "medium",
                "action": "api_call",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(step["interval"])
    
    async def _simulate_anomalous_access(self, scenario, step, detections):
        session_id = f"{scenario.target_user}_insider_{int(time.time())}"
        for i in range(step["count"]):
            context = {
                "ip": "192.168.1.1",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "asn": "AS15169",
                "country": "US",
                "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
                "sensitivity": "high",
                "action": "admin_panel" if step.get("unusual_resource") else "view",
            }
            result = await self._make_risk_request(scenario.target_user, session_id, context)
            detections.append({"step": i, "action": result["action"], "score": result["risk_score"]["combined_score"]})
            await asyncio.sleep(10)
    
    async def _simulate_biometric_mimicry(self, scenario, step, detections):
        """Simulate biometric mimicry attack."""
        session_id = f"{scenario.target_user}_mimic_{int(time.time())}"
        
        # Generate synthetic biometrics mimicking target
        biometrics = {
            "keystrokes": [
                {"dwell_time": 80 + random.uniform(-10, 10), "flight_time": 120 + random.uniform(-20, 20), "timestamp": time.time()}
                for _ in range(20)
            ],
            "mouse": [
                {"x": random.randint(0, 1920), "y": random.randint(0, 1080), "velocity": 500, "acceleration": 100, "timestamp": time.time()}
                for _ in range(20)
            ],
            "touch": [],
        }
        
        context = {
            "ip": "192.168.1.1",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "asn": "AS15169",
            "country": "US",
            "tls_channel": "HTTP/2:TLS_AES_256_GCM_SHA384",
            "sensitivity": "high",
            "action": "sensitive_action",
        }
        
        result = await self._make_risk_request(
            scenario.target_user, session_id, context, biometrics
        )
        detections.append({"step": "mimic", "action": result["action"], "score": result["risk_score"]["combined_score"]})
    
    async def run_all_scenarios(self, repetitions: int = 1) -> Dict:
        """Run all attack scenarios."""
        all_results = {}
        for name in SCENARIOS:
            results = await self.run_scenario(name, repetitions)
            all_results[name] = results
        return all_results
    
    def print_summary(self):
        """Print attack simulation summary."""
        print("\n" + "="*60)
        print("ATTACK SIMULATION SUMMARY")
        print("="*60)
        for r in self.results:
            detected = "✓ DETECTED" if r["detected"] else "✗ MISSED"
            print(f"{r['scenario']:25s} | Expected: {r['expected']:8s} | {detected} | Duration: {r['duration_s']:.1f}s")
    
    async def close(self):
        await self.client.aclose()


async def main():
    import argparse
    parser = argparse.ArgumentParser(description="SessionLock Attack Simulator")
    parser.add_argument("--url", default="http://localhost:8000", help="API base URL")
    parser.add_argument("--scenario", choices=list(SCENARIOS.keys()) + ["all"], default="all")
    parser.add_argument("--reps", type=int, default=1, help="Repetitions per scenario")
    args = parser.parse_args()
    
    simulator = AttackSimulator(args.url)
    
    try:
        if args.scenario == "all":
            await simulator.run_all_scenarios(args.reps)
        else:
            await simulator.run_scenario(args.scenario, args.reps)
        simulator.print_summary()
    finally:
        await simulator.close()


if __name__ == "__main__":
    asyncio.run(main())