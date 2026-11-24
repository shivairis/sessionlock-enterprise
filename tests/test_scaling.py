"""Tests for horizontal scaling utilities."""

import os
import pytest
from redis.exceptions import ConnectionError, TimeoutError
from sessionlock.scaling import (
    ScalingConfig,
    RedisSessionCache,
    DistributedLock,
)


@pytest.fixture
def scaling_config():
    return ScalingConfig(
        redis_url=os.getenv("SESSIONLOCK_TEST_REDIS_URL", "redis://localhost:6379/0"),
        num_workers=2,
    )


@pytest.mark.asyncio
async def test_redis_cache_connect(scaling_config):
    """Test Redis cache connection."""
    cache = RedisSessionCache(scaling_config)
    try:
        await cache.connect()
        assert cache.redis is not None
    except (ConnectionError, TimeoutError):
        pytest.skip("Redis not available")
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_redis_cache_session_operations(scaling_config):
    """Test session cache operations."""
    cache = RedisSessionCache(scaling_config)
    try:
        await cache.connect()
        
        session_id = "test_session_123"
        session_data = {"user_id": "user1", "ip": "1.2.3.4", "risk": 0.1}
        
        # Set and get
        await cache.set_session(session_id, session_data, ttl=60)
        retrieved = await cache.get_session(session_id)
        
        assert retrieved is not None
        assert retrieved["user_id"] == "user1"
        assert retrieved["ip"] == "1.2.3.4"
        
        # Delete
        await cache.delete_session(session_id)
        retrieved = await cache.get_session(session_id)
        assert retrieved is None
    except (ConnectionError, TimeoutError):
        pytest.skip("Redis not available")
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_redis_cache_rate_limiting(scaling_config):
    """Test rate limiting."""
    cache = RedisSessionCache(scaling_config)
    try:
        await cache.connect()
        
        key = "test_user_123"
        
        # Increment multiple times
        count1 = await cache.increment_rate_limit(key, window=60)
        count2 = await cache.increment_rate_limit(key, window=60)
        count3 = await cache.increment_rate_limit(key, window=60)
        
        assert count1 == 1
        assert count2 == 2
        assert count3 == 3
        
        # Get count
        current = await cache.get_rate_limit(key)
        assert current == 3
    except (ConnectionError, TimeoutError):
        pytest.skip("Redis not available")
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_distributed_lock(scaling_config):
    """Test distributed lock."""
    cache = RedisSessionCache(scaling_config)
    try:
        await cache.connect()
        
        lock = DistributedLock(cache.redis, "test_resource", ttl=10)
        
        # Acquire lock
        acquired = await lock.acquire(blocking=True, timeout=5)
        assert acquired is True
        assert lock._acquired is True
        
        # Try to acquire again (should fail without blocking)
        acquired2 = await lock.acquire(blocking=False)
        assert acquired2 is False
        
        # Release lock
        released = await lock.release()
        assert released is True
        assert lock._acquired is False
        
        # Acquire again after release
        acquired3 = await lock.acquire(blocking=False)
        assert acquired3 is True
        
        await lock.release()
    except (ConnectionError, TimeoutError):
        pytest.skip("Redis not available")
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_sharding(scaling_config):
    """Test key sharding."""
    cache = RedisSessionCache(scaling_config)
    
    # Same key should always map to same shard
    key = "test_session_456"
    shard1 = cache._shard_key(key)
    shard2 = cache._shard_key(key)
    assert shard1 == shard2
    
    # Different keys may map to different shards
    keys = [f"session_{i}" for i in range(100)]
    shards = set()
    for k in keys:
        shard_key = cache._shard_key(k)
        # Extract shard number: sessionlock:shard:{N}:{key}
        shard_num = int(shard_key.split(":")[2])
        shards.add(shard_num)
    
    # Should distribute across num_workers shards
    assert len(shards) <= scaling_config.num_workers
    assert all(0 <= s < scaling_config.num_workers for s in shards)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])