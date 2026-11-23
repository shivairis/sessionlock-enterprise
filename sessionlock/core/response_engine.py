"""Graduated response engine: Allow → Step-up → Revoke → Alert."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from .risk_engine import RiskScore


class ResponseAction(Enum):
    ALLOW = "allow"
    STEP_UP = "step_up"
    REVOKE = "revoke"
    ALERT = "alert"


@dataclass
class ResponseDecision:
    action: ResponseAction
    risk_score: RiskScore
    reason: str
    requires_totp: bool = False
    alert_webhooks: List[str] = None
    
    def __post_init__(self):
        if self.alert_webhooks is None:
            self.alert_webhooks = []
    
    def to_dict(self) -> Dict:
        return {
            "action": self.action.value,
            "risk_score": self.risk_score.to_dict(),
            "reason": self.reason,
            "requires_totp": self.requires_totp,
            "alert_webhooks": self.alert_webhooks,
        }


class ResponseEngine:
    """Graduated response based on risk score and policy."""
    
    def __init__(
        self,
        step_up_threshold: float = 0.3,
        revoke_threshold: float = 0.7,
        critical_threshold: float = 0.9,
        alert_webhooks: List[str] = None,
        alert_on_revoke: bool = True,
        alert_on_critical: bool = True,
    ):
        self.step_up_threshold = step_up_threshold
        self.revoke_threshold = revoke_threshold
        self.critical_threshold = critical_threshold
        self.alert_webhooks = alert_webhooks or []
        self.alert_on_revoke = alert_on_revoke
        self.alert_on_critical = alert_on_critical
        
        # Custom policy hooks
        self.policy_hooks: List[Callable[[RiskScore], Optional[ResponseDecision]]] = []
    
    def add_policy_hook(self, hook: Callable[[RiskScore], Optional[ResponseDecision]]):
        """Add custom policy rule (returns decision or None to continue)."""
        self.policy_hooks.append(hook)
    
    def decide(self, risk_score: RiskScore) -> ResponseDecision:
        """Make response decision based on risk score."""
        
        # 1. Check custom policy hooks first
        for hook in self.policy_hooks:
            decision = hook(risk_score)
            if decision:
                return decision
        
        # 2. Standard graduated response
        score = risk_score.combined_score
        
        if score >= self.critical_threshold:
            # Critical: Revoke + Alert
            return ResponseDecision(
                action=ResponseAction.REVOKE,
                risk_score=risk_score,
                reason=f"Critical risk score {score:.2f} exceeds threshold {self.critical_threshold}",
                requires_totp=False,
                alert_webhooks=self.alert_webhooks if self.alert_on_critical else [],
            )
        
        elif score >= self.revoke_threshold:
            # High: Revoke
            return ResponseDecision(
                action=ResponseAction.REVOKE,
                risk_score=risk_score,
                reason=f"Risk score {score:.2f} exceeds revoke threshold {self.revoke_threshold}",
                requires_totp=False,
                alert_webhooks=self.alert_webhooks if self.alert_on_revoke else [],
            )
        
        elif score >= self.step_up_threshold:
            # Medium: Step-up authentication
            return ResponseDecision(
                action=ResponseAction.STEP_UP,
                risk_score=risk_score,
                reason=f"Risk score {score:.2f} exceeds step-up threshold {self.step_up_threshold}",
                requires_totp=True,
            )
        
        else:
            # Low: Allow
            return ResponseDecision(
                action=ResponseAction.ALLOW,
                risk_score=risk_score,
                reason=f"Risk score {score:.2f} below step-up threshold",
            )
    
    def get_action_priority(self, action: ResponseAction) -> int:
        """Priority for sorting (higher = more restrictive)."""
        priorities = {
            ResponseAction.ALLOW: 0,
            ResponseAction.STEP_UP: 1,
            ResponseAction.REVOKE: 2,
            ResponseAction.ALERT: 3,
        }
        return priorities.get(action, 0)


# Default policy hooks
def critical_action_hook(risk_score: RiskScore) -> Optional[ResponseDecision]:
    """Require step-up for critical actions regardless of score."""
    # This would be called with context about the action
    # For now, placeholder
    return None


def threat_intel_block_hook(risk_score: RiskScore) -> Optional[ResponseDecision]:
    """Auto-revoke on high-confidence threat intel hit."""
    if risk_score.threat_details and risk_score.threat_score > 0.8:
        return ResponseDecision(
            action=ResponseAction.REVOKE,
            risk_score=risk_score,
            reason="High-confidence threat intelligence match",
            alert_webhooks=["security-team"],
        )
    return None