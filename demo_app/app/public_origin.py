"""One trusted public origin for the console and WebAuthn ceremonies."""

import os
from urllib.parse import urlsplit


def public_origin(environment=None):
    env = os.environ if environment is None else environment
    hosted = env.get("RENDER") == "true" or bool(env.get("RENDER_EXTERNAL_URL"))
    deployed = env.get("SESSIONLOCK_PUBLIC_ORIGIN") or env.get("RENDER_EXTERNAL_URL")
    configured = env.get("WEBAUTHN_ORIGIN")
    value = (deployed or configured or "http://localhost:8001").rstrip("/")
    parsed = urlsplit(value)
    if (not parsed.hostname or parsed.username or parsed.password or parsed.path
            or parsed.query or parsed.fragment or any(c.isspace() for c in value)
            or parsed.scheme not in {"http", "https"}
            or (parsed.scheme != "https" and (hosted or parsed.hostname != "localhost"))):
        raise ValueError("Configure an HTTPS public origin (localhost HTTP is development only)")
    # Explicit settings must agree; silently mixing two domains breaks passkeys.
    if deployed and configured and configured.rstrip("/") != value:
        raise ValueError("WEBAUTHN_ORIGIN must match SESSIONLOCK_PUBLIC_ORIGIN/RENDER_EXTERNAL_URL")
    rp_id = env.get("WEBAUTHN_RP_ID") or parsed.hostname
    if rp_id != parsed.hostname and not parsed.hostname.endswith("." + rp_id):
        raise ValueError("WEBAUTHN_RP_ID must match the public origin domain")
    if hosted and rp_id == "localhost":
        raise ValueError("Hosted passkeys cannot use localhost")
    return value, rp_id


ORIGIN, RP_ID = public_origin()
