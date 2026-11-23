"""Tests for Threat Intelligence."""

import pytest
from sessionlock.threat_intel.aggregator import ThreatIntelAggregator
from sessionlock.threat_intel.providers import MockProvider


@pytest.fixture
def aggregator():
    return ThreatIntelAggregator(providers=[MockProvider()], enable_mock=True)


@pytest.mark.asyncio
async def test_mock_provider_known_malicious(aggregator):
    """Test mock provider flags known malicious IPs."""
    result = await aggregator.check_ip("192.168.1.100")
    
    assert result is not None
    assert result.ip == "192.168.1.100"
    assert result.risk_score > 0.5
    assert len(result.categories) > 0
    assert "ThreatIntelResult" in result.sources
    assert result.is_mock is True


@pytest.mark.asyncio
async def test_mock_provider_suspicious(aggregator):
    """Test mock provider flags suspicious IPs."""
    result = await aggregator.check_ip("10.0.0.50")
    
    assert result is not None
    assert result.ip == "10.0.0.50"
    assert result.risk_score > 0.5
    assert len(result.categories) > 0
    assert result.is_mock is True


@pytest.mark.asyncio
async def test_mock_provider_clean(aggregator):
    """Test mock provider returns None for unknown IPs."""
    result = await aggregator.check_ip("8.8.8.8")
    
    # Unknown IPs return None (no opinion)
    assert result is None


@pytest.mark.asyncio
async def test_aggregator_caching(aggregator):
    """Test result caching."""
    # First call
    result1 = await aggregator.check_ip("1.2.3.4")
    
    # Second call should be cached (same result)
    result2 = await aggregator.check_ip("1.2.3.4")
    
    assert result1 is result2  # Same object from cache


@pytest.mark.asyncio
async def test_aggregator_multiple_providers():
    """Test aggregator with multiple mock providers."""
    mock1 = MockProvider(malicious_ips={"1.1.1.1"})
    mock2 = MockProvider(malicious_ips={"2.2.2.2"})
    
    aggregator = ThreatIntelAggregator(providers=[mock1, mock2], enable_mock=False)
    
    result1 = await aggregator.check_ip("1.1.1.1")
    result2 = await aggregator.check_ip("2.2.2.2")
    result3 = await aggregator.check_ip("3.3.3.3")
    
    assert result1 is not None
    assert result2 is not None
    assert result3 is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])