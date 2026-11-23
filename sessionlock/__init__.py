"""SessionLock Enterprise - Continuous Session Security."""

__version__ = "1.0.0"
__author__ = "Vidhyantra AI"

from .core.risk_engine import RiskEngine
from .core.response_engine import ResponseEngine
from .core.session_manager import SessionManager
from .core.biometrics import BiometricsProcessor
from .tenant.isolation import TenantIsolation
from .tenant.rbac import RBACManager
from .tenant.audit import AuditLog
from .threat_intel.aggregator import ThreatIntelAggregator

__all__ = [
    "RiskEngine",
    "ResponseEngine",
    "SessionManager",
    "BiometricsProcessor",
    "TenantIsolation",
    "RBACManager",
    "AuditLog",
    "ThreatIntelAggregator",
]