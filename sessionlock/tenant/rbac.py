"""Role-Based Access Control (RBAC) for SessionLock."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Set, Optional


class Role(Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    OPERATOR = "operator"


class Permission(Enum):
    # Session management
    SESSION_VIEW = "session:view"
    SESSION_REVOKE = "session:revoke"
    SESSION_VERIFY = "session:verify"
    
    # Tenant management
    TENANT_VIEW = "tenant:view"
    TENANT_MANAGE = "tenant:manage"
    TENANT_USERS = "tenant:users"
    
    # Policy management
    POLICY_VIEW = "policy:view"
    POLICY_MANAGE = "policy:manage"
    
    # Threat intelligence
    THREAT_VIEW = "threat:view"
    THREAT_MANAGE = "threat:manage"
    
    # Analytics & Export
    ANALYTICS_VIEW = "analytics:view"
    EXPORT_EVENTS = "export:events"
    EXPORT_MODELS = "export:models"
    
    # Audit & Compliance
    AUDIT_VIEW = "audit:view"
    AUDIT_EXPORT = "audit:export"
    
    # System
    SYSTEM_CONFIG = "system:config"
    SYSTEM_HEALTH = "system:health"


# Role -> Permissions mapping
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ADMIN: {
        Permission.SESSION_VIEW, Permission.SESSION_REVOKE, Permission.SESSION_VERIFY,
        Permission.TENANT_VIEW, Permission.TENANT_MANAGE, Permission.TENANT_USERS,
        Permission.POLICY_VIEW, Permission.POLICY_MANAGE,
        Permission.THREAT_VIEW, Permission.THREAT_MANAGE,
        Permission.ANALYTICS_VIEW, Permission.EXPORT_EVENTS, Permission.EXPORT_MODELS,
        Permission.AUDIT_VIEW, Permission.AUDIT_EXPORT,
        Permission.SYSTEM_CONFIG, Permission.SYSTEM_HEALTH,
    },
    Role.ANALYST: {
        Permission.SESSION_VIEW, Permission.SESSION_VERIFY,
        Permission.TENANT_VIEW,
        Permission.POLICY_VIEW,
        Permission.THREAT_VIEW,
        Permission.ANALYTICS_VIEW, Permission.EXPORT_EVENTS,
        Permission.AUDIT_VIEW,
        Permission.SYSTEM_HEALTH,
    },
    Role.AUDITOR: {
        Permission.SESSION_VIEW,
        Permission.TENANT_VIEW,
        Permission.POLICY_VIEW,
        Permission.THREAT_VIEW,
        Permission.ANALYTICS_VIEW,
        Permission.AUDIT_VIEW, Permission.AUDIT_EXPORT,
        Permission.SYSTEM_HEALTH,
    },
    Role.OPERATOR: {
        Permission.SESSION_VIEW, Permission.SESSION_REVOKE, Permission.SESSION_VERIFY,
        Permission.TENANT_VIEW,
        Permission.THREAT_VIEW,
        Permission.SYSTEM_HEALTH,
    },
}


@dataclass
class User:
    user_id: str
    tenant_id: str
    roles: List[Role]
    email: str = ""
    name: str = ""
    is_active: bool = True


class RBACManager:
    """Manages user roles and permissions per tenant."""
    
    def __init__(self):
        self.users: Dict[str, User] = {}  # user_id -> User
        self.user_roles: Dict[str, List[Role]] = {}  # tenant_id:user_id -> roles
    
    def add_user(
        self,
        user_id: str,
        tenant_id: str,
        roles: List[Role],
        email: str = "",
        name: str = "",
    ) -> User:
        user = User(
            user_id=user_id,
            tenant_id=tenant_id,
            roles=roles,
            email=email,
            name=name,
        )
        self.users[user_id] = user
        self.user_roles[f"{tenant_id}:{user_id}"] = roles
        return user
    
    def get_user(self, user_id: str) -> Optional[User]:
        return self.users.get(user_id)
    
    def get_user_roles(self, tenant_id: str, user_id: str) -> List[Role]:
        return self.user_roles.get(f"{tenant_id}:{user_id}", [])
    
    def has_permission(self, tenant_id: str, user_id: str, permission: Permission) -> bool:
        roles = self.get_user_roles(tenant_id, user_id)
        for role in roles:
            if permission in ROLE_PERMISSIONS.get(role, set()):
                return True
        return False
    
    def get_permissions(self, tenant_id: str, user_id: str) -> Set[Permission]:
        roles = self.get_user_roles(tenant_id, user_id)
        perms = set()
        for role in roles:
            perms.update(ROLE_PERMISSIONS.get(role, set()))
        return perms
    
    def assign_role(self, tenant_id: str, user_id: str, role: Role) -> bool:
        key = f"{tenant_id}:{user_id}"
        if key not in self.user_roles:
            self.user_roles[key] = []
        if role not in self.user_roles[key]:
            self.user_roles[key].append(role)
        if user_id in self.users:
            if role not in self.users[user_id].roles:
                self.users[user_id].roles.append(role)
        return True
    
    def revoke_role(self, tenant_id: str, user_id: str, role: Role) -> bool:
        key = f"{tenant_id}:{user_id}"
        if key in self.user_roles:
            self.user_roles[key] = [r for r in self.user_roles[key] if r != role]
        if user_id in self.users:
            self.users[user_id].roles = [r for r in self.users[user_id].roles if r != role]
        return True