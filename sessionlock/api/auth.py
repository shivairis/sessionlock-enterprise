"""Credentials for the private risk API."""

from hashlib import sha256
from hmac import compare_digest, new


def tenant_key(master_key: str, tenant_id: str) -> str:
    return new(master_key.encode(), ("sessionlock.risk.v1:" + tenant_id).encode(), sha256).hexdigest()


def accepts_risk_key(master_key: str, tenant_id: str, authorization: str) -> bool:
    credential = "Bearer " + tenant_key(master_key, tenant_id)
    if compare_digest(authorization.encode(), credential.encode()):
        return True
    # The legacy service credential can reach the default tenant only.
    return tenant_id == "default" and compare_digest(authorization.encode(), ("Bearer " + master_key).encode())
