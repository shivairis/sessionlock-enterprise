"""Session enforcement for applications connected over the server API."""

import hashlib
import ipaddress
from datetime import datetime, timedelta
from uuid import uuid4

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress
from sqlalchemy.exc import IntegrityError

from app.intelligence import Signals, analyze
from app.main import log_audit
from app.models import WebsiteSession
from app.network_context import metadata
from app.policy import OUTCOME_STATE as STATE, SESSION_HTTP as HTTP, decide, resolve_policy

# Documentation addresses and illustrative network classes for the practice site.
PROFILES = {
    "office": ("192.0.2.10", "IN", "AS64496", "Corporate network"),
    "home": ("192.0.2.82", "IN", "AS64496", "Residential"),
    "mobile": ("198.51.100.22", "IN", "AS64497", "Mobile carrier"),
    "vpn": ("203.0.113.44", "SG", "AS64498", "VPN exit"),
    "cloud": ("203.0.113.79", "US", "AS64499", "Cloud hosting"),
    "ipv6": ("2001:db8::12", "IN", "AS64496", "IPv6 office"),
}

PRIORITY = {state: index for index, state in enumerate(HTTP)}


class Context(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: IPvAnyAddress
    device: str = Field(min_length=8, max_length=128)
    user_agent: str | None = Field(None, min_length=1, max_length=1024)
    typing_ms: float | None = Field(None, gt=0, le=5000, allow_inf_nan=False)
    requests_per_minute: float = Field(15, ge=0, le=10000, allow_inf_nan=False)
    failed_auth_attempts: int = Field(0, ge=0, le=1000)


class Capture(Context):
    ttl_seconds: int = Field(28800, ge=60, le=86400)


class Recovery(Capture):
    replacement: str = Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._~-]+$")


class Practice(BaseModel):
    profile: str
    new_device: bool = False
    new_user_agent: bool = False
    typing_ms: float = Field(105, gt=0, le=5000, allow_inf_nan=False)
    requests_per_minute: float = Field(15, ge=0, le=10000, allow_inf_nan=False)
    failed_auth_attempts: int = Field(0, ge=0, le=1000)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def snapshot(context, profile=None):
    address = context.ip
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    ip = str(address)
    if profile:
        _, country, asn, kind = PROFILES[profile]
    else:
        country, asn = metadata(ip)
        if address.is_loopback:
            kind = "Loopback"
        elif address.is_link_local:
            kind = "Link-local"
        elif address in ipaddress.ip_network("100.64.0.0/10"):
            kind = "Carrier-grade NAT"
        elif address.is_global and not address.is_multicast:
            kind = "Public"
        elif address.is_private and not address.is_unspecified:
            kind = "Private or reserved"
        else:
            kind = "Special-use"
    return {
        "ip": ip, "ip_version": address.version, "network_type": kind, "country": country,
        "asn": asn, "device": digest(context.device), "typing_ms": context.typing_ms,
        "user_agent": digest(context.user_agent) if context.user_agent else None,
        "requests_per_minute": context.requests_per_minute,
        "failed_auth_attempts": context.failed_auth_attempts,
    }


def result(session):
    state = session.state if session.expires_at > datetime.utcnow() else "expired"
    return {
        "id": session.id, "state": state, "http_status": HTTP.get(state, 401),
        "expires_at": session.expires_at.isoformat() + "Z",
        "updated_at": session.updated_at.isoformat() + "Z",
        "baseline": session.baseline, "current": session.current, "decision": session.decision,
    }


def event(db, website, session, action, *, actor=None, details=None, commit=True):
    decision = session.decision
    log_audit(db, website.tenant_id, action, user_id=actor, resource_type="website_session",
              resource_id=session.id, risk_score=round(decision.get("score", 0) * 100),
              decision=decision.get("action"), details={"website_id": website.id, **(details or result(session))},
              ip=session.current["ip"], commit=commit)


def capture(db, website, external_id, signals, ttl_seconds, *, actor=None, predecessor=None):
    now = datetime.utcnow()
    session = WebsiteSession(id=str(uuid4()), website_id=website.id, external_digest=digest(external_id),
                             baseline=signals, current=signals, decision={}, state="active",
                             created_at=now, updated_at=now, expires_at=now + timedelta(seconds=ttl_seconds))
    if predecessor:
        update(db, predecessor, state="revoked", decision={
            "action": "revoke", "rule": "VERIFIED_ROTATION", "reason": "Verification rotated this session.",
            "replacement_id": session.id,
        })
    db.add(session)
    try:
        db.flush()
        if predecessor:
            event(db, website, predecessor, "website_session_rotated", actor=actor, commit=False)
        event(db, website, session, "website_session_recovered" if predecessor else "website_baseline_captured",
              actor=actor, details={**result(session), "previous_session": predecessor.id if predecessor else None})
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This session reference has already been used")
    return result(session)


def update(db, session, **values):
    count = db.query(WebsiteSession).filter_by(id=session.id, revision=session.revision).update({
        **values, "revision": session.revision + 1, "updated_at": datetime.utcnow(),
    }, synchronize_session=False)
    if count != 1:
        raise HTTPException(409, "Session changed concurrently. Retry the check before continuing.")
    db.refresh(session)


def observe(db, website, session, current, *, actor=None):
    if session.expires_at <= datetime.utcnow() or session.state == "revoked":
        return result(session)
    baseline = session.baseline
    previous_typing, current_typing = baseline["typing_ms"], current["typing_ms"]
    behavior = min(1, abs(current_typing - previous_typing) / previous_typing) if previous_typing and current_typing else 0
    device_changed = baseline["device"] != current["device"]
    agent_changed = changed(baseline, current, "user_agent")
    signals = Signals(new_network=int(baseline["ip"] != current["ip"]),
                      new_device=int(device_changed or agent_changed),
                      biometric_deviation=behavior, requests_per_minute=current["requests_per_minute"],
                      failed_auth_attempts=current["failed_auth_attempts"])
    policy, policy_scope = resolve_policy(website.tenant.settings or {}, website.id)
    model = analyze(signals, policy.get("risk_model", "3.1.0"))
    decision = decide(signals, model["risk_probability"], policy,
                      country_changed=changed(baseline, current, "country"),
                      asn_changed=changed(baseline, current, "asn"),
                      device_changed=device_changed, user_agent_changed=agent_changed,
                      ml_anomalous=model["anomalous"])
    state = max((session.state, STATE[decision.action]), key=PRIORITY.__getitem__)
    retained = state != STATE[decision.action]
    record = {
        "action": decision.action, "rule": decision.rule, "reason": decision.reason,
        "score": decision.score, "changes": decision.changes, "signals": signals.model_dump(),
        "policy_version": policy["version"], "policy_scope": policy_scope, "model": model,
        "restriction_retained": retained,
    }
    if retained and session.decision:
        # A stronger state outlives the request that caused it. Keep the
        # original evidence so operators can still see what triggered it.
        record = {**session.decision, "restriction_retained": True,
                  "latest_rule": decision.rule, "latest_score": decision.score}
    update(db, session, state=state, current=current, decision=record)
    event(db, website, session, "website_request_evaluated", actor=actor)
    return result(session)


def changed(before, after, field):
    return bool(before.get(field) and after.get(field) and before[field] != after[field])


def practice_snapshot(values):
    if values.profile not in PROFILES:
        raise HTTPException(422, "Select an available network profile")
    context = Context(ip=PROFILES[values.profile][0], device="practice-device-b" if values.new_device else "practice-device-a",
                      user_agent="Practice browser B" if values.new_user_agent else "Practice browser A",
                      typing_ms=values.typing_ms, requests_per_minute=values.requests_per_minute,
                      failed_auth_attempts=values.failed_auth_attempts)
    return snapshot(context, values.profile)
