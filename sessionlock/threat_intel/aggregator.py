"""Threat intelligence aggregator with multiple providers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .providers import ThreatIntelProvider, MockProvider


@dataclass
class ThreatIntelResult:
    """Result from threat intelligence check."""
    ip: str
    risk_score: float  # 0-1
    confidence: float  # 0-1
    categories: List[str]
    sources: List[str]
    raw_data: Dict[str, Any]
    is_mock: bool = False
    
    def to_dict(self) -> Dict:
        return {
            "ip": self.ip,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "categories": self.categories,
            "sources": self.sources,
            "raw_data": self.raw_data,
            "is_mock": self.is_mock,
        }


class ThreatIntelAggregator:
    """Aggregates threat intelligence from multiple providers."""
    
    def __init__(
        self,
        providers: List[ThreatIntelProvider] = None,
        enable_mock: bool = True,
        mock_malicious_ips: List[str] = None,
        cache_ttl: int = 3600,
    ):
        self.providers = providers or []
        self.enable_mock = enable_mock
        self.mock_malicious_ips = set(mock_malicious_ips or [
            "192.168.1.100", "10.0.0.50", "172.16.0.10",  # Demo IPs
            "185.220.101.1", "185.220.101.2",  # Known Tor exits (example)
        ])
        self.cache_ttl = cache_ttl
        self._cache: Dict[str, tuple] = {}  # ip -> (result, timestamp)
        
        if enable_mock:
            self.providers.append(MockProvider(self.mock_malicious_ips))
    
    def add_provider(self, provider: ThreatIntelProvider):
        self.providers.append(provider)

    def describe(self) -> Dict[str, Any]:
        """Non-secret view of what is actually answering threat lookups.

        ``mode`` is one of:
          live        - at least one real reputation provider is configured
          local       - only the operator-maintained blocklist is configured
          simulated   - MockProvider is enabled (demo only, always labelled)
          unavailable - no provider can answer
        """
        names = [provider.__class__.__name__ for provider in self.providers]
        if any(isinstance(provider, MockProvider) for provider in self.providers):
            mode = "simulated"
        elif any(name not in {"LocalBlocklistProvider"} for name in names):
            mode = "live"
        elif names:
            mode = "local"
        else:
            mode = "unavailable"
        return {"mode": mode, "providers": names, "cache_seconds": self.cache_ttl}
    
    async def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        """Check IP against all providers, return aggregated result."""
        # Check cache
        import time
        now = time.time()
        if ip in self._cache:
            result, timestamp = self._cache[ip]
            if now - timestamp < self.cache_ttl:
                return result
        
        # Query all providers
        results = []
        for provider in self.providers:
            try:
                result = await provider.check_ip(ip)
                if result:
                    results.append(result)
            except Exception:
                continue
        
        if not results:
            return None
        
        # Aggregate: max risk score, weighted confidence
        max_risk = max(r.risk_score for r in results)
        total_confidence = sum(r.confidence for r in results)
        avg_confidence = total_confidence / len(results)
        
        all_categories = set()
        all_sources = set()
        raw_data = {}
        
        for r in results:
            all_categories.update(r.categories)
            all_sources.add(r.__class__.__name__)
            raw_data[r.__class__.__name__] = r.raw_data
        
        aggregated = ThreatIntelResult(
            ip=ip,
            risk_score=max_risk,
            confidence=min(1.0, avg_confidence),
            categories=list(all_categories),
            sources=list(all_sources),
            raw_data=raw_data,
            is_mock=any(r.is_mock for r in results),
        )
        
        # Cache
        self._cache[ip] = (aggregated, now)
        
        return aggregated
    
    def clear_cache(self):
        self._cache.clear()