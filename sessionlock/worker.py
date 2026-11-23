"""SessionLock background worker for async tasks."""

import asyncio
import logging
import signal
import sys
from typing import Optional

import redis.asyncio as redis

from sessionlock.core.risk_engine import RiskEngine
from sessionlock.core.response_engine import ResponseEngine
from sessionlock.core.session_manager import SessionManager
from sessionlock.tenant.isolation import TenantIsolation
from sessionlock.tenant.rbac import RBACManager
from sessionlock.tenant.audit import AuditLog
from sessionlock.threat_intel.aggregator import ThreatIntelAggregator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SessionLockWorker:
    """Background worker for async processing."""
    
    def __init__(self, redis_url: str = "redis://localhost:6379/0"):
        self.redis_url = redis_url
        self.redis: Optional[redis.Redis] = None
        self.running = False
        
    async def start(self):
        """Start the worker."""
        self.redis = redis.from_url(self.redis_url, decode_responses=True)
        self.running = True
        
        # Initialize components
        tenant_isolation = TenantIsolation()
        tenant_isolation.initialize_tenant("default")
        
        rbac = RBACManager(tenant_isolation)
        audit = AuditLog(tenant_isolation)
        
        self.risk_engine = RiskEngine(tenant_isolation)
        self.response_engine = ResponseEngine(tenant_isolation, audit)
        self.session_manager = SessionManager(tenant_isolation, self.risk_engine, self.response_engine, audit)
        self.threat_intel = ThreatIntelAggregator()
        
        logger.info("Worker started, listening for tasks...")
        
        # Start task consumers
        await asyncio.gather(
            self._consume_risk_assessment_tasks(),
            self._consume_biometric_tasks(),
            self._consume_threat_intel_tasks(),
            self._consume_session_cleanup_tasks(),
        )
    
    async def stop(self):
        """Stop the worker."""
        self.running = False
        if self.redis:
            await self.redis.close()
        logger.info("Worker stopped")
    
    async def _consume_risk_assessment_tasks(self):
        """Consume risk assessment tasks from queue."""
        while self.running:
            try:
                task = await self.redis.brpop("sessionlock:queue:risk_assessment", timeout=5)
                if task:
                    await self._process_risk_assessment(task[1])
            except Exception as e:
                logger.error(f"Error in risk assessment consumer: {e}")
                await asyncio.sleep(1)
    
    async def _consume_biometric_tasks(self):
        """Consume biometric processing tasks."""
        while self.running:
            try:
                task = await self.redis.brpop("sessionlock:queue:biometrics", timeout=5)
                if task:
                    await self._process_biometrics(task[1])
            except Exception as e:
                logger.error(f"Error in biometrics consumer: {e}")
                await asyncio.sleep(1)
    
    async def _consume_threat_intel_tasks(self):
        """Consume threat intelligence tasks."""
        while self.running:
            try:
                task = await self.redis.brpop("sessionlock:queue:threat_intel", timeout=5)
                if task:
                    await self._process_threat_intel(task[1])
            except Exception as e:
                logger.error(f"Error in threat intel consumer: {e}")
                await asyncio.sleep(1)
    
    async def _consume_session_cleanup_tasks(self):
        """Consume session cleanup tasks."""
        while self.running:
            try:
                task = await self.redis.brpop("sessionlock:queue:cleanup", timeout=5)
                if task:
                    await self._process_cleanup(task[1])
            except Exception as e:
                logger.error(f"Error in cleanup consumer: {e}")
                await asyncio.sleep(1)
    
    async def _process_risk_assessment(self, task_data: str):
        """Process a risk assessment task."""
        import json
        try:
            data = json.loads(task_data)
            session_id = data.get("session_id")
            user_id = data.get("user_id")
            tenant_id = data.get("tenant_id", "default")
            context = data.get("context", {})
            
            session = await self.session_manager.get_session(session_id)
            if session:
                assessment = await self.risk_engine.assess(session, context)
                await self.response_engine.execute(assessment, session)
                
                # Store result
                await self.redis.setex(
                    f"sessionlock:result:{session_id}:risk",
                    300,
                    json.dumps(assessment.to_dict())
                )
        except Exception as e:
            logger.error(f"Failed to process risk assessment: {e}")
    
    async def _process_biometrics(self, task_data: str):
        """Process biometric data."""
        import json
        try:
            data = json.loads(task_data)
            user_id = data.get("user_id")
            session_id = data.get("session_id")
            tenant_id = data.get("tenant_id", "default")
            biometrics = data.get("biometrics", {})
            
            # Update behavioral profile
            await self.session_manager.update_biometrics(user_id, session_id, tenant_id, biometrics)
        except Exception as e:
            logger.error(f"Failed to process biometrics: {e}")
    
    async def _process_threat_intel(self, task_data: str):
        """Process threat intelligence check."""
        import json
        try:
            data = json.loads(task_data)
            ip = data.get("ip")
            tenant_id = data.get("tenant_id", "default")
            
            result = await self.threat_intel.check_ip(ip, tenant_id)
            
            # Cache result
            await self.redis.setex(
                f"sessionlock:threat:{ip}",
                3600,
                json.dumps(result.to_dict())
            )
        except Exception as e:
            logger.error(f"Failed to process threat intel: {e}")
    
    async def _process_cleanup(self, task_data: str):
        """Process session cleanup."""
        import json
        try:
            data = json.loads(task_data)
            tenant_id = data.get("tenant_id", "default")
            max_age = data.get("max_age", 86400)  # 24 hours
            
            await self.session_manager.cleanup_old_sessions(tenant_id, max_age)
        except Exception as e:
            logger.error(f"Failed to process cleanup: {e}")


async def main():
    """Main entry point."""
    worker = SessionLockWorker()
    
    def signal_handler(sig, frame):
        logger.info("Shutdown signal received")
        asyncio.create_task(worker.stop())
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        await worker.start()
    except KeyboardInterrupt:
        await worker.stop()


if __name__ == "__main__":
    asyncio.run(main())