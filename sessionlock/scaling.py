"""Horizontal scaling utilities for SessionLock."""

import asyncio
import hashlib
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy import text

logger = logging.getLogger(__name__)


@dataclass
class ScalingConfig:
    """Configuration for horizontal scaling."""
    redis_url: str = "redis://localhost:6379/0"
    postgres_dsn: str = "postgresql+asyncpg://sessionlock:sessionlock@localhost:5432/sessionlock"
    worker_id: str = ""
    num_workers: int = 4
    session_ttl: int = 86400  # 24 hours
    rate_limit_window: int = 60  # 1 minute
    max_requests_per_window: int = 100


class RedisSessionCache:
    """Redis-backed session cache with TTL and sharding."""
    
    def __init__(self, config: ScalingConfig):
        self.config = config
        self.redis: Optional[redis.Redis] = None
        self._local_cache: Dict[str, Any] = {}
        self._local_cache_ttl: Dict[str, float] = {}
    
    async def connect(self):
        self.redis = redis.from_url(self.config.redis_url, decode_responses=True)
    
    async def close(self):
        if self.redis:
            await self.redis.close()
    
    def _shard_key(self, key: str) -> str:
        """Shard key for consistent hashing."""
        return f"sessionlock:shard:{hash(key) % self.config.num_workers}:{key}"
    
    async def get_session(self, session_id: str) -> Optional[Dict]:
        """Get session from cache."""
        # Check local cache first
        if session_id in self._local_cache:
            if time.time() < self._local_cache_ttl.get(session_id, 0):
                return self._local_cache[session_id]
            else:
                del self._local_cache[session_id]
                del self._local_cache_ttl[session_id]
        
        # Check Redis
        if self.redis:
            data = await self.redis.get(self._shard_key(f"session:{session_id}"))
            if data:
                session = json.loads(data)
                self._local_cache[session_id] = session
                self._local_cache_ttl[session_id] = time.time() + 60  # 1 min local TTL
                return session
        return None
    
    async def set_session(self, session_id: str, data: Dict, ttl: int = None):
        """Set session in cache."""
        ttl = ttl or self.config.session_ttl
        if self.redis:
            await self.redis.setex(
                self._shard_key(f"session:{session_id}"),
                ttl,
                json.dumps(data)
            )
        self._local_cache[session_id] = data
        self._local_cache_ttl[session_id] = time.time() + 60
    
    async def delete_session(self, session_id: str):
        """Delete session from cache."""
        if self.redis:
            await self.redis.delete(self._shard_key(f"session:{session_id}"))
        self._local_cache.pop(session_id, None)
        self._local_cache_ttl.pop(session_id, None)
    
    async def get_rate_limit(self, key: str) -> int:
        """Get current rate limit count."""
        if self.redis:
            count = await self.redis.get(self._shard_key(f"ratelimit:{key}"))
            return int(count) if count else 0
        return 0
    
    async def increment_rate_limit(self, key: str, window: int = None) -> int:
        """Increment rate limit counter."""
        window = window or self.config.rate_limit_window
        shard_key = self._shard_key(f"ratelimit:{key}")
        if self.redis:
            pipe = self.redis.pipeline()
            pipe.incr(shard_key)
            pipe.expire(shard_key, window)
            results = await pipe.execute()
            return results[0]
        return 1
    
    async def publish_event(self, channel: str, message: Dict):
        """Publish event to Redis channel."""
        if self.redis:
            await self.redis.publish(channel, json.dumps(message))
    
    async def subscribe(self, channel: str):
        """Subscribe to Redis channel."""
        if self.redis:
            pubsub = self.redis.pubsub()
            await pubsub.subscribe(channel)
            return pubsub
        return None


class PostgresReadReplica:
    """PostgreSQL read replica manager for scaling reads."""
    
    def __init__(self, config: ScalingConfig):
        self.config = config
        self.write_engine: Optional[AsyncEngine] = None
        self.read_engines: List[AsyncEngine] = []
        self.read_session_makers: List[sessionmaker] = []
        self._current_replica = 0
    
    async def connect(self, read_replica_dsns: List[str] = None):
        """Connect to primary and read replicas."""
        # Primary (write) connection
        self.write_engine = create_async_engine(
            self.config.postgres_dsn,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
        )
        
        # Read replicas
        if read_replica_dsns:
            for dsn in read_replica_dsns:
                engine = create_async_engine(
                    dsn,
                    pool_size=5,
                    max_overflow=10,
                    pool_pre_ping=True,
                )
                self.read_engines.append(engine)
                self.read_session_makers.append(
                    sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
                )
        
        # If no read replicas, use primary for reads too
        if not self.read_engines:
            self.read_engines.append(self.write_engine)
            self.read_session_makers.append(
                sessionmaker(self.write_engine, class_=AsyncSession, expire_on_commit=False)
            )
    
    async def close(self):
        """Close all connections."""
        if self.write_engine:
            await self.write_engine.dispose()
        for engine in self.read_engines:
            if engine != self.write_engine:
                await engine.dispose()
    
    @asynccontextmanager
    async def write_session(self):
        """Get a write session."""
        async with sessionmaker(self.write_engine, class_=AsyncSession, expire_on_commit=False)() as session:
            yield session
    
    @asynccontextmanager
    async def read_session(self):
        """Get a read session (round-robin across replicas)."""
        if not self.read_session_makers:
            raise RuntimeError("No read replicas available")
        
        session_maker = self.read_session_makers[self._current_replica]
        self._current_replica = (self._current_replica + 1) % len(self.read_session_makers)
        
        async with session_maker() as session:
            yield session
    
    async def execute_read(self, query: str, params: Dict = None) -> List[Dict]:
        """Execute a read query on a replica."""
        async with self.read_session() as session:
            result = await session.execute(text(query), params or {})
            return [dict(row._mapping) for row in result]
    
    async def execute_write(self, query: str, params: Dict = None):
        """Execute a write query on primary."""
        async with self.write_session() as session:
            await session.execute(text(query), params or {})
            await session.commit()


class DistributedLock:
    """Redis-based distributed lock for coordination."""
    
    def __init__(self, redis_client: redis.Redis, lock_name: str, ttl: int = 30):
        self.redis = redis_client
        self.lock_name = f"sessionlock:lock:{lock_name}"
        self.ttl = ttl
        self._lock_value = hashlib.sha256(os.urandom(32)).hexdigest()
        self._acquired = False
    
    async def acquire(self, blocking: bool = True, timeout: float = 10.0) -> bool:
        """Acquire the lock."""
        start_time = time.time()
        while True:
            acquired = await self.redis.set(
                self.lock_name,
                self._lock_value,
                nx=True,
                ex=self.ttl,
            )
            if acquired:
                self._acquired = True
                return True
            
            if not blocking:
                return False
            
            if time.time() - start_time > timeout:
                return False
            
            await asyncio.sleep(0.1)
    
    async def release(self) -> bool:
        """Release the lock (only if we own it)."""
        if not self._acquired:
            return False
        
        # Lua script for safe release
        script = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("del", KEYS[1])
        else
            return 0
        end
        """
        result = await self.redis.eval(script, 1, self.lock_name, self._lock_value)
        self._acquired = False
        return result == 1
    
    async def extend(self, ttl: int = None) -> bool:
        """Extend lock TTL."""
        if not self._acquired:
            return False
        ttl = ttl or self.ttl
        script = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("expire", KEYS[1], ARGV[2])
        else
            return 0
        end
        """
        result = await self.redis.eval(script, 1, self.lock_name, self._lock_value, ttl)
        return result == 1
    
    async def __aenter__(self):
        await self.acquire()
        return self
    
    async def __aexit__(self, *args):
        await self.release()


class WorkerRegistry:
    """Registry for worker health and coordination."""
    
    def __init__(self, redis_client: redis.Redis, worker_id: str):
        self.redis = redis_client
        self.worker_id = worker_id
        self.key = f"sessionlock:workers:{worker_id}"
    
    async def register(self, metadata: Dict = None):
        """Register this worker."""
        import platform
        data = {
            "worker_id": self.worker_id,
            "hostname": platform.node(),
            "pid": os.getpid(),
            "started_at": time.time(),
            "status": "healthy",
            "metadata": metadata or {},
        }
        await self.redis.setex(self.key, 60, json.dumps(data))
    
    async def heartbeat(self):
        """Send heartbeat."""
        await self.redis.expire(self.key, 60)
    
    async def unregister(self):
        """Unregister this worker."""
        await self.redis.delete(self.key)
    
    async def get_all_workers(self) -> List[Dict]:
        """Get all registered workers."""
        keys = await self.redis.keys("sessionlock:workers:*")
        workers = []
        for key in keys:
            data = await self.redis.get(key)
            if data:
                workers.append(json.loads(data))
        return workers
    
    async def get_healthy_workers(self) -> List[Dict]:
        """Get only healthy workers."""
        workers = await self.get_all_workers()
        return [w for w in workers if w.get("status") == "healthy"]


async def create_scaling_infrastructure(config: ScalingConfig) -> Dict[str, Any]:
    """Create all scaling infrastructure components."""
    # Redis cache
    cache = RedisSessionCache(config)
    await cache.connect()
    
    # Postgres read replicas
    db = PostgresReadReplica(config)
    await db.connect()
    
    # Worker registry
    registry = WorkerRegistry(cache.redis, config.worker_id)
    await registry.register()
    
    return {
        "cache": cache,
        "db": db,
        "registry": registry,
    }