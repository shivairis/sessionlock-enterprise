"""Multi-tenant data isolation with row-level security."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import sqlite3


class TenantIsolation:
    """Enforces tenant isolation at the data layer."""
    
    def __init__(self, db_path: str = None):
        if db_path is None:
            import tempfile
            db_path = tempfile.mktemp(suffix=".db")
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            # Tenants table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    encryption_key TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    settings_json TEXT DEFAULT '{}'
                )
            """)
            
            # Sessions with tenant_id
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    revoked INTEGER DEFAULT 0,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_tenant ON sessions(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
            
            # Events with tenant_id
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_tenant ON events(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id)")
            
            # Behavioral profiles with tenant_id
            conn.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_profiles (
                    tenant_id TEXT NOT NULL,
                    account_key TEXT NOT NULL,
                    profile_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (tenant_id, account_key)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_profiles_tenant ON behavioral_profiles(tenant_id)")
            
            # Audit log with tenant_id
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    resource_type TEXT,
                    resource_id TEXT,
                    data_json TEXT,
                    timestamp REAL NOT NULL,
                    prev_hash TEXT,
                    curr_hash TEXT,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id)")
    
    def create_tenant(self, tenant_id: str, name: str, encryption_key: str) -> bool:
        import time
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    INSERT INTO tenants (tenant_id, name, encryption_key, created_at)
                    VALUES (?, ?, ?, ?)
                """, (tenant_id, name, encryption_key, time.time()))
            return True
        except sqlite3.IntegrityError:
            return False
    
    def get_tenant(self, tenant_id: str) -> Optional[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        return dict(row) if row else None
    
    def verify_tenant_access(self, tenant_id: str, resource_tenant_id: str) -> bool:
        """Verify tenant can access resource (always true for same tenant)."""
        return tenant_id == resource_tenant_id
    
    def execute_tenant_query(
        self,
        tenant_id: str,
        query: str,
        params: tuple = (),
    ) -> List[Dict]:
        """Execute query with automatic tenant_id filtering."""
        # This is a simplified version - in production use row-level security policies
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(query, (tenant_id,) + params)
            return [dict(row) for row in cursor.fetchall()]
    
    # Backward compatibility alias
    def initialize_tenant(self, tenant_id: str, encryption_key: str = None):
        """Initialize a tenant (alias for create_tenant)."""
        if encryption_key is None:
            import secrets
            encryption_key = secrets.token_hex(32)
        return self.create_tenant(tenant_id, tenant_id, encryption_key)
    
    def get_encryption_key(self, tenant_id: str) -> Optional[str]:
        tenant = self.get_tenant(tenant_id)
        return tenant["encryption_key"] if tenant else None
    
    def store_session(self, tenant_id: str, session: Dict):
        import json, time
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO sessions (session_id, tenant_id, user_id, context_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (session["session_id"], tenant_id, session["user_id"], json.dumps(session), time.time(), time.time()))
    
    def get_session(self, tenant_id: str, session_id: str) -> Optional[Dict]:
        import json
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?", (tenant_id, session_id)
            ).fetchone()
        if row:
            data = dict(row)
            data["context"] = json.loads(data["context_json"])
            return data
        return None
    
    def store_behavioral_profile(self, tenant_id: str, user_id: str, profile: Dict):
        import json, time
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO behavioral_profiles (tenant_id, account_key, profile_json, updated_at, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (tenant_id, user_id, json.dumps(profile), time.time(), time.time()))
    
    def get_behavioral_profile(self, tenant_id: str, user_id: str) -> Optional[Dict]:
        import json
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM behavioral_profiles WHERE tenant_id = ? AND account_key = ?", (tenant_id, user_id)
            ).fetchone()
        if row:
            data = dict(row)
            data.update(json.loads(data["profile_json"]))
            return data
        return None
    
    def get_all_behavioral_profiles(self, tenant_id: str) -> List[Dict]:
        import json
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM behavioral_profiles WHERE tenant_id = ?", (tenant_id,)
            ).fetchall()
        return [dict(row) for row in rows]