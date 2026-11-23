"""Verify versioned audit content without rewriting historical records."""
import hashlib
import json
import hmac
import logging
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from app.secret_storage import storage_key
from app.models import AuditLog

def hash_entry(previous, payload, version):
    message = (previous + json.dumps(payload, sort_keys=True, separators=(',', ':'))).encode()
    if version == 3:
        return hmac.new(storage_key("audit"), message, hashlib.sha256).hexdigest()
    return hashlib.sha256(message).hexdigest()


def checkpoint_path(tenant_id):
    directory = os.getenv("SESSIONLOCK_AUDIT_CHECKPOINT_DIR")
    return Path(directory) / (hashlib.sha256(tenant_id.encode()).hexdigest() + ".json") if directory else None


def read_checkpoint(tenant_id):
    path = checkpoint_path(tenant_id)
    if path is None or not path.exists():
        return None
    record = json.loads(path.read_text())
    payload = record["payload"]
    expected = hash_entry(tenant_id, payload, 3)
    if not hmac.compare_digest(record["signature"], expected):
        raise ValueError("Bad audit checkpoint signature")
    return payload


def save_checkpoint(db, tenant_id, entry_id, entry_hash, created_at):
    path = checkpoint_path(tenant_id)
    if path is None:
        return
    import fcntl

    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(descriptor, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            old = read_checkpoint(tenant_id)
            timestamp = created_at.isoformat()
            if old and (old["created_at"], old["id"]) >= (timestamp, entry_id):
                return
            first_signed = old.get("first_signed") if old else None
            if first_signed is None:
                first_signed = db.query(AuditLog.id).filter(
                    AuditLog.tenant_id == tenant_id, AuditLog.details["_hash_version"].as_integer() == 3,
                ).order_by(AuditLog.created_at, AuditLog.id).limit(1).scalar()
            payload = {"id": entry_id, "hash": entry_hash, "created_at": timestamp,
                       "first_signed": first_signed or entry_id}
            record = {"payload": payload, "signature": hash_entry(tenant_id, payload, 3)}
            with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temporary:
                staged = Path(temporary.name)
                try:
                    json.dump(record, temporary)
                    temporary.flush()
                    os.fsync(temporary.fileno())
                    staged.replace(path)
                finally:
                    staged.unlink(missing_ok=True)
    except (OSError, ValueError, KeyError, TypeError):
        logging.getLogger(__name__).exception("Could not advance external audit checkpoint")


def verify_audit(db, tenant_id):
    try:
        checkpoint = read_checkpoint(tenant_id)
    except (OSError, ValueError, KeyError, TypeError):
        return {"valid": False, "checked": 0, "legacy": 0, "error": "Audit checkpoint cannot be verified"}
    rows = db.query(AuditLog).filter(AuditLog.tenant_id == tenant_id).order_by(AuditLog.created_at, AuditLog.id).all()
    previous = '0' * 64
    legacy = 0
    first_signed = (checkpoint.get("first_signed") or checkpoint["id"]) if checkpoint else None
    passed_boundary = False
    signed = False
    for row in rows:
        if row.previous_hash != previous:
            return {'valid': False, 'checked': len(rows), 'legacy': legacy, 'error': 'Chain link mismatch'}
        version = (row.details or {}).get('_hash_version')
        if row.id == first_signed:
            passed_boundary = True
        if version != 3 and (signed or passed_boundary):
            return {"valid": False, "checked": len(rows), "legacy": legacy, "error": "Signed event was downgraded"}
        signed = signed or version == 3
        if version in {2, 3}:
            payload = {key: getattr(row, key) for key in ('tenant_id','action','user_id','session_id','resource_type','resource_id','risk_score','decision','details','ip_address','user_agent')}
            payload['created_at'] = row.created_at.isoformat()
            expected = hash_entry(previous, payload, version)
            if not hmac.compare_digest(expected, row.current_hash):
                return {'valid': False, 'checked': len(rows), 'legacy': legacy, 'error': 'Content hash mismatch'}
        else:
            legacy += 1
        previous = row.current_hash
    if checkpoint and not any(row.id == checkpoint["id"] and row.current_hash == checkpoint["hash"] for row in rows):
        return {"valid": False, "checked": len(rows), "legacy": legacy, "error": "Audit checkpoint missing from the chain"}
    if checkpoint and not passed_boundary:
        return {"valid": False, "checked": len(rows), "legacy": legacy, "error": "Signed audit boundary missing from the chain"}
    if signed and checkpoint_path(tenant_id) is not None and checkpoint is None:
        return {"valid": False, "checked": len(rows), "legacy": legacy, "error": "Audit checkpoint file is missing"}
    return {"valid": True, "checked": len(rows), "legacy": legacy, "error": None}
