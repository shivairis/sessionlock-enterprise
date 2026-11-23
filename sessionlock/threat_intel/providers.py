"""Threat intelligence provider implementations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx


@dataclass
class ThreatIntelResult:
    """Result from a single provider."""
    ip: str
    risk_score: float  # 0-1
    confidence: float  # 0-1
    categories: List[str]
    raw_data: Dict[str, Any]
    is_mock: bool = False


class ThreatIntelProvider(ABC):
    """Abstract base for threat intel providers."""
    
    @abstractmethod
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        pass


class MockProvider(ThreatIntelProvider):
    """Mock provider for demo/eval - returns realistic scores for configured IPs."""
    
    def __init__(self, malicious_ips: set = None, benign_ips: set = None):
        self.malicious_ips = malicious_ips or set()
        self.benign_ips = benign_ips or set()
        
        # Predefined threat categories for realism
        self.threat_categories = [
            "tor_exit", "vpn_proxy", "botnet", "scanner", "spam",
            "malware_c2", "phishing", "brute_force", "exploit", "suspicious"
        ]
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        import random
        
        is_malicious = ip in self.malicious_ips
        is_benign = ip in self.benign_ips
        
        if is_malicious:
            # High confidence malicious
            return ThreatIntelResult(
                ip=ip,
                risk_score=0.9 + random.random() * 0.1,
                confidence=0.85 + random.random() * 0.1,
                categories=random.sample(self.threat_categories, k=random.randint(2, 4)),
                raw_data={"source": "mock", "simulated": True},
                is_mock=True,
            )
        elif is_benign:
            # Low risk benign
            return ThreatIntelResult(
                ip=ip,
                risk_score=random.random() * 0.1,
                confidence=0.9,
                categories=[],
                raw_data={"source": "mock", "simulated": True},
                is_mock=True,
            )
        else:
            # Unknown IP - return None (no opinion)
            return None


class AbuseIPDBProvider(ThreatIntelProvider):
    """AbuseIPDB API provider."""
    
    def __init__(self, api_key: str, confidence_threshold: int = 75):
        self.api_key = api_key
        self.confidence_threshold = confidence_threshold
        self.client = httpx.AsyncClient(timeout=10.0, base_url="https://api.abuseipdb.com/api/v2")
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        try:
            resp = await self.client.get(
                "/check",
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json()["data"]
            
            abuse_score = data.get("abuseConfidenceScore", 0) / 100.0
            if abuse_score < self.confidence_threshold / 100:
                return None
            
            return ThreatIntelResult(
                ip=ip,
                risk_score=abuse_score,
                confidence=min(1.0, abuse_score * 1.2),
                categories=data.get("categories", []),
                raw_data=data,
            )
        except Exception:
            return None


class CrowdSecProvider(ThreatIntelProvider):
    """CrowdSec CTI API provider."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.client = httpx.AsyncClient(timeout=10.0, base_url="https://cti.api.crowdsec.net/v2")
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        try:
            resp = await self.client.get(
                f"/smoke/{ip}",
                headers={"x-api-key": self.api_key},
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            data = resp.json()
            
            # CrowdSec returns behaviors
            behaviors = data.get("behaviors", [])
            if not behaviors:
                return None
            
            # Score based on behavior severity
            severity_map = {"low": 0.3, "medium": 0.6, "high": 0.9}
            max_severity = max((severity_map.get(b.get("severity", "low"), 0.3) for b in behaviors), default=0)
            
            return ThreatIntelResult(
                ip=ip,
                risk_score=max_severity,
                confidence=0.8,
                categories=[b.get("name", "") for b in behaviors],
                raw_data=data,
            )
        except Exception:
            return None


class AlienVaultOTXProvider(ThreatIntelProvider):
    """AlienVault OTX API provider."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.client = httpx.AsyncClient(timeout=10.0, base_url="https://otx.alienvault.com/api/v1")
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        try:
            resp = await self.client.get(
                f"/indicators/IPv4/{ip}/general",
                headers={"X-OTX-API-KEY": self.api_key},
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            data = resp.json()
            
            pulse_info = data.get("pulse_info", {})
            pulses = pulse_info.get("pulses", [])
            if not pulses:
                return None
            
            # Score based on pulse count and tags
            risk_score = min(1.0, len(pulses) * 0.15)
            
            tags = set()
            for pulse in pulses:
                tags.update(pulse.get("tags", []))
            
            return ThreatIntelResult(
                ip=ip,
                risk_score=risk_score,
                confidence=0.75,
                categories=list(tags),
                raw_data=data,
            )
        except Exception:
            return None


class LocalBlocklistProvider(ThreatIntelProvider):
    """Local JSON/YAML blocklist provider."""
    
    def __init__(self, blocklist_path: str):
        self.blocklist_path = blocklist_path
        self.blocklist: Dict[str, Dict] = {}
        self._load()
    
    def _load(self):
        import json
        try:
            with open(self.blocklist_path, "r") as f:
                data = json.load(f)
                for entry in data.get("blocklist", []):
                    self.blocklist[entry["ip"]] = entry
        except Exception:
            pass
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        entry = self.blocklist.get(ip)
        if not entry:
            return None
        
        return ThreatIntelResult(
            ip=ip,
            risk_score=entry.get("risk_score", 0.9),
            confidence=entry.get("confidence", 0.95),
            categories=entry.get("categories", ["blocklist"]),
            raw_data=entry,
        )