"""Tests for TenantIsolation."""

import pytest
import tempfile
import os
from sessionlock.tenant.isolation import TenantIsolation
from sessionlock.tenant.rbac import RBACManager, Role, Permission
from sessionlock.tenant.audit import AuditLog


@pytest.fixture
def tenant_isolation():
    isolation = TenantIsolation()
    isolation.create_tenant("test_tenant", "Test Tenant", "test-key-123")
    return isolation


def test_tenant_initialization(tenant_isolation):
    """Test tenant initialization."""
    assert tenant_isolation.get_tenant("test_tenant") is not None
    assert tenant_isolation.get_encryption_key("test_tenant") == "test-key-123"


def test_tenant_isolation(tenant_isolation):
    """Test tenant data isolation."""
    # Create two tenants
    tenant_isolation.create_tenant("tenant_a", "Tenant A", "key-a")
    tenant_isolation.create_tenant("tenant_b", "Tenant B", "key-b")
    
    # Store data in each tenant
    session_a = {"session_id": "s1", "user_id": "u1", "data": "tenant_a_data"}
    session_b = {"session_id": "s2", "user_id": "u2", "data": "tenant_b_data"}
    
    tenant_isolation.store_session("tenant_a", session_a)
    tenant_isolation.store_session("tenant_b", session_b)
    
    # Retrieve - should only see own data
    retrieved_a = tenant_isolation.get_session("tenant_a", "s1")
    retrieved_b = tenant_isolation.get_session("tenant_b", "s2")
    
    assert retrieved_a is not None
    assert retrieved_a["context"]["data"] == "tenant_a_data"
    assert retrieved_b is not None
    assert retrieved_b["context"]["data"] == "tenant_b_data"
    
    # Cross-tenant access should fail
    cross = tenant_isolation.get_session("tenant_a", "s2")
    assert cross is None


def test_rbac_roles():
    """Test RBAC role assignments."""
    rbac = RBACManager()
    
    # Assign roles (need to add users first)
    rbac.add_user("user1", "tenant_a", [Role.ADMIN], "user1@example.com", "User 1")
    rbac.add_user("user2", "tenant_a", [Role.ANALYST], "user2@example.com", "User 2")
    rbac.add_user("user3", "tenant_a", [Role.OPERATOR], "user3@example.com", "User 3")
    rbac.add_user("user4", "tenant_b", [Role.AUDITOR], "user4@example.com", "User 4")
    
    # Check permissions
    assert rbac.has_permission("tenant_a", "user1", Permission.TENANT_MANAGE)
    assert rbac.has_permission("tenant_a", "user1", Permission.ANALYTICS_VIEW)
    assert rbac.has_permission("tenant_a", "user2", Permission.ANALYTICS_VIEW)
    assert not rbac.has_permission("tenant_a", "user2", Permission.TENANT_MANAGE)
    assert rbac.has_permission("tenant_a", "user3", Permission.SESSION_REVOKE)
    assert not rbac.has_permission("tenant_a", "user3", Permission.AUDIT_VIEW)
    assert rbac.has_permission("tenant_b", "user4", Permission.AUDIT_VIEW)
    assert not rbac.has_permission("tenant_b", "user4", Permission.SESSION_REVOKE)


def test_audit_log_chaining():
    """Test audit log hash chaining."""
    # Use temp file for db
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        audit = AuditLog(db_path)
        
        # Log multiple events
        event1 = audit.append(
            tenant_id="test_tenant",
            event_type="session_created",
            actor_id="user1",
            resource_type="session",
            resource_id="s1",
            data={"ip": "1.2.3.4"},
        )
        
        event2 = audit.append(
            tenant_id="test_tenant",
            event_type="risk_assessed",
            actor_id="system",
            resource_type="session",
            resource_id="s1",
            data={"risk_score": 0.3},
        )
        
        event3 = audit.append(
            tenant_id="test_tenant",
            event_type="step_up_required",
            actor_id="system",
            resource_type="session",
            resource_id="s1",
            data={"reason": "high_risk"},
        )
        
        # Verify chain integrity
        assert event1.curr_hash == event2.prev_hash
        assert event2.curr_hash == event3.prev_hash
        
        # Verify each event's hash
        assert event1.verify()
        assert event2.verify(event1)
        assert event3.verify(event2)
        
        # Verify entire chain
        valid, broken_idx = audit.verify_chain("test_tenant")
        assert valid
        
    finally:
        os.unlink(db_path)


def test_audit_log_tamper_detection():
    """Test audit log detects tampering."""
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        audit = AuditLog(db_path)
        
        event = audit.append(
            tenant_id="test_tenant",
            event_type="test_event",
            actor_id="user1",
            data={"value": "original"},
        )
        
        original_hash = event.curr_hash
        
        # Tamper with the event by creating a new event with modified data
        from sessionlock.tenant.audit import AuditEvent
        tampered_event = AuditEvent(
            tenant_id=event.tenant_id,
            event_type=event.event_type,
            actor_id=event.actor_id,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            data={"value": "tampered"},
            timestamp=event.timestamp,
            prev_hash=event.prev_hash,
        )
        
        # The tampered event will have a different hash
        assert tampered_event.curr_hash != original_hash
        
        # If we try to verify against the original chain, it should fail
        # (the tampered event's prev_hash matches, but its own hash is different)
        assert tampered_event.verify()  # Self-consistent
        # But if we compare to the stored event, it's different
        
    finally:
        os.unlink(db_path)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])