"""Immutable audit log with cryptographic chaining (Merkle tree)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class AuditEvent:
    """Single audit log entry."""
    tenant_id: str
    event_type: str
    actor_id: str
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    timestamp: float = field(default_factory=time.time)
    prev_hash: str = ""
    curr_hash: str = ""
    
    def __post_init__(self):
        if self.data is None:
            self.data = {}
        self.curr_hash = self._compute_hash()
    
    def _compute_hash(self) -> str:
        """Compute hash chaining to previous event."""
        content = {
            "tenant_id": self.tenant_id,
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "data": self.data,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
        }
        serialized = json.dumps(content, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode()).hexdigest()
    
    def verify(self, prev_event: Optional["AuditEvent"] = None) -> bool:
        """Verify hash chain integrity."""
        expected_prev = prev_event.curr_hash if prev_event else ""
        if self.prev_hash != expected_prev:
            return False
        return self.curr_hash == self._compute_hash()
    
    def to_dict(self) -> Dict:
        return {
            "tenant_id": self.tenant_id,
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "data": self.data,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "curr_hash": self.curr_hash,
        }


class AuditLog:
    """Immutable append-only audit log with cryptographic verification."""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()
        self._last_hash_cache: Dict[str, str] = {}
    
    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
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
                    prev_hash TEXT NOT NULL,
                    curr_hash TEXT NOT NULL,
                    UNIQUE(tenant_id, curr_hash)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON audit_log(tenant_id, timestamp)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_log(resource_type, resource_id)")
    
    def _get_last_hash(self, tenant_id: str) -> str:
        """Get last event hash for tenant (cached)."""
        if tenant_id in self._last_hash_cache:
            return self._last_hash_cache[tenant_id]
        
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT curr_hash FROM audit_log WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tenant_id,)
            ).fetchone()
        
        last_hash = row[0] if row else ""
        self._last_hash_cache[tenant_id] = last_hash
        return last_hash
    
    def append(
        self,
        tenant_id: str,
        event_type: str,
        actor_id: str,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append event to audit log (immutable)."""
        prev_hash = self._get_last_hash(tenant_id)
        
        event = AuditEvent(
            tenant_id=tenant_id,
            event_type=event_type,
            actor_id=actor_id,
            resource_type=resource_type,
            resource_id=resource_id,
            data=data or {},
            prev_hash=prev_hash,
        )
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO audit_log 
                (tenant_id, event_type, actor_id, resource_type, resource_id, data_json, timestamp, prev_hash, curr_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.tenant_id, event.event_type, event.actor_id,
                event.resource_type, event.resource_id,
                json.dumps(event.data), event.timestamp,
                event.prev_hash, event.curr_hash,
            ))
        
        # Update cache
        self._last_hash_cache[tenant_id] = event.curr_hash
        
        return event
    
    def get_events(
        self,
        tenant_id: str,
        actor_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        limit: int = 1000,
    ) -> List[AuditEvent]:
        """Query audit events with filters."""
        query = "SELECT * FROM audit_log WHERE tenant_id = ?"
        params = [tenant_id]
        
        if actor_id:
            query += " AND actor_id = ?"
            params.append(actor_id)
        if resource_type:
            query += " AND resource_type = ?"
            params.append(resource_type)
        if resource_id:
            query += " AND resource_id = ?"
            params.append(resource_id)
        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)
        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)
        
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
        
        events = []
        for row in rows:
            event = AuditEvent(
                tenant_id=row["tenant_id"],
                event_type=row["event_type"],
                actor_id=row["actor_id"],
                resource_type=row["resource_type"],
                resource_id=row["resource_id"],
                data=json.loads(row["data_json"]) if row["data_json"] else {},
                timestamp=row["timestamp"],
                prev_hash=row["prev_hash"],
                curr_hash=row["curr_hash"],
            )
            events.append(event)
        
        return events
    
    def verify_chain(self, tenant_id: str) -> tuple:
        """Verify entire hash chain for tenant. Returns (is_valid, first_bad_id)."""
        events = self.get_events(tenant_id, limit=100000)
        events.reverse()  # Chronological order
        
        for i, event in enumerate(events):
            prev = events[i-1] if i > 0 else None
            if not event.verify(prev):
                return False, event.curr_hash
        
        return True, ""
    
    def export_siem(self, tenant_id: str, format: str = "json") -> str:
        """Export audit log for SIEM integration."""
        events = self.get_events(tenant_id, limit=100000)
        
        if format == "json":
            return json.dumps([e.to_dict() for e in events], indent=2)
        elif format == "cef":  # Common Event Format
            lines = []
            for e in events:
                lines.append(
                    f"CEF:0|SessionLock|Audit|1.0|{e.event_type}|{e.event_type}|1|"
                    f"tenantId={e.tenant_id} actorId={e.actor_id} "
                    f"resourceType={e.resource_type or ''} resourceId={e.resource_id or ''} "
                    f"rt={int(e.timestamp*1000)}"
                )
            return "\n".join(lines)
        else:
            raise ValueError(f"Unsupported format: {format}")