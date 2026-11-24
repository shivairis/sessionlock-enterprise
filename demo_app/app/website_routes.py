"""Tenant console and server-to-server integration endpoints."""

import ipaddress
import secrets
from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import log_audit, require_role, templates
from app.models import AuditLog, ConnectedWebsite, Role, WebsiteSession
from app.policy import MANUAL_ACTIONS, SESSION_HTTP, VERIFY_STATES, manual_transition, resolve_policy
from app.website_security import (PROFILES, Capture, Context, Practice, Recovery, capture, digest,
                                  event, observe, practice_snapshot, result, snapshot, update)

router = APIRouter()
reader = require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR, Role.AUDITOR)
admin = require_role(Role.ADMIN)
# Site management, practice traffic and enforcement are administrator-only.
practitioner = admin
server_bearer = HTTPBearer(auto_error=False)
PRACTICE_ORIGIN = "https://practice.sessionlock.test"


def get_website(db, user, website_id):
    site = db.query(ConnectedWebsite).filter_by(id=website_id, tenant_id=user.tenant_id).first()
    if not site:
        raise HTTPException(404, "Website unavailable")
    return site


def hint(key):
    """A display-safe reminder of an integration key. The full key is shown once."""
    return key[:12] + "…" + key[-4:] if key else None


def get_session(db, site, **filters):
    session = db.query(WebsiteSession).filter_by(website_id=site.id, **filters).first()
    if not session:
        raise HTTPException(404, "Session unavailable")
    return session


def get_events(db, site, session, limit):
    return (db.query(AuditLog).filter_by(tenant_id=site.tenant_id, resource_type="website_session",
                                         resource_id=session.id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).all())


def event_data(row):
    return {"at": row.created_at.isoformat() + "Z", "action": row.action, "decision": row.decision,
            "details": row.details, "previous_hash": row.previous_hash, "hash": row.current_hash}


def origin_url(value):
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        port = parsed.port
        if (not host or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or any(char.isspace() for char in value.strip())):
            raise ValueError
        local = host == "localhost"
        try:
            address = ipaddress.ip_address(host)
            host = "[" + address.compressed + "]" if address.version == 6 else address.compressed
            local = address.is_loopback
        except ValueError:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
            if not host or any(not part or not part.replace("-", "").isalnum() for part in host.split(".")):
                raise ValueError
        if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
            raise ValueError
        default = 443 if parsed.scheme == "https" else 80
        return f"{parsed.scheme}://{host}" + (f":{port}" if port is not None and port != default else "")
    except ValueError:
        raise HTTPException(422, "Enter a website origin such as https://portal.example.com")


def record_site(db, site, user, action):
    try:
        log_audit(db, site.tenant_id, action, user_id=user.id, resource_type="website",
                  resource_id=site.id, details={"name": site.name, "origin": site.origin})
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This website is already registered in your workspace")


@router.get("/websites")
def websites(request: Request, user=Depends(reader), db: Session = Depends(get_db)):
    sites = db.query(ConnectedWebsite).filter_by(tenant_id=user.tenant_id).order_by(
        ConnectedWebsite.sandbox.desc(), ConnectedWebsite.created_at.desc()).all()
    return templates.TemplateResponse(request, "websites.html", dict(user=user, Role=Role, sites=sites))


def key_response(request, user, site, key):
    return templates.TemplateResponse(request, "website_key.html", dict(user=user, Role=Role, site=site, key=key))


@router.post("/websites")
def register(request: Request, name: str = Form(min_length=1, max_length=100),
             origin: str = Form(max_length=255), user=Depends(admin), db: Session = Depends(get_db)):
    origin = origin_url(origin)
    if not name.strip() or origin == PRACTICE_ORIGIN:
        raise HTTPException(422, "Enter a name and your organization's website origin")
    key = "slw_" + secrets.token_urlsafe(32)
    site = ConnectedWebsite(id=str(uuid4()), tenant_id=user.tenant_id, name=name.strip(),
                            origin=origin, key_digest=digest(key), key_hint=hint(key))
    db.add(site)
    record_site(db, site, user, "website_registered")
    return key_response(request, user, site, key)


@router.post("/websites/practice")
def create_practice(user=Depends(admin), db: Session = Depends(get_db)):
    site = db.query(ConnectedWebsite).filter_by(tenant_id=user.tenant_id, origin=PRACTICE_ORIGIN).first()
    if not site:
        site = ConnectedWebsite(id=str(uuid4()), tenant_id=user.tenant_id, name="Session Enterprise Practice Portal",
                                origin=PRACTICE_ORIGIN, sandbox=True)
        db.add(site)
        record_site(db, site, user, "website_practice_created")
        for practice in (Practice(profile="office"), Practice(profile="home"),
                         Practice(profile="vpn"), Practice(profile="home", new_device=True, typing_ms=205)):
            sample = capture(db, site, str(uuid4()), practice_snapshot(Practice(profile="office")), 86400, actor=user.id)
            observe(db, site, get_session(db, site, id=sample["id"]), practice_snapshot(practice), actor=user.id)
    return RedirectResponse(f"/websites/{site.id}", status_code=303)


@router.get("/websites/{site_id}")
def website(request: Request, site_id: str, session: UUID | None = None,
            user=Depends(reader), db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    selected = get_session(db, site, id=str(session)).id if session else None
    return templates.TemplateResponse(request, "website.html", dict(
        user=user, Role=Role, site=site, profiles=PROFILES, selected=selected,
        policy=resolve_policy(user.tenant.settings or {}, site.id)[0],
    ))


@router.post("/websites/{site_id}/key")
def manage_key(request: Request, site_id: str, operation: str = Form(...), user=Depends(admin),
               db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    if site.sandbox or operation not in {"rotate", "disable"}:
        raise HTTPException(400, "Invalid integration key action")
    key = "slw_" + secrets.token_urlsafe(32) if operation == "rotate" else None
    site.key_digest = digest(key) if key else None
    site.key_hint = hint(key) if key else None
    record_site(db, site, user, "website_key_rotated" if key else "website_key_disabled")
    if key:
        return key_response(request, user, site, key)
    return RedirectResponse(f"/websites/{site.id}", status_code=303)


@router.get("/api/websites")
def website_overview(user=Depends(reader), db: Session = Depends(get_db)):
    """Live posture for every connected application, used by the directory."""
    sites = db.query(ConnectedWebsite).filter_by(tenant_id=user.tenant_id).order_by(
        ConnectedWebsite.sandbox.desc(), ConnectedWebsite.created_at.desc()).all()
    return {"websites": [site_snapshot(db, site) for site in sites],
            "can_enforce": user.role == Role.ADMIN}


def site_snapshot(db, site):
    now = datetime.utcnow()
    sessions = db.query(WebsiteSession).filter_by(website_id=site.id).order_by(
        WebsiteSession.updated_at.desc(), WebsiteSession.id.desc()).limit(50).all()
    counts = {}
    for row in sessions:
        state = row.state if row.expires_at > now else "expired"
        counts[state] = counts.get(state, 0) + 1
    latest = sessions[0] if sessions else None
    series, changes = [], []
    state = rule = reason = None
    score = 0
    if latest:
        state = result(latest)["state"]
        decision = latest.decision or {}
        rule, reason = decision.get("rule"), decision.get("reason")
        score, changes = decision.get("score") or 0, decision.get("changes") or []
        for row in reversed(get_events(db, site, latest, 14)):
            decision = (row.details or {}).get("decision") or {}
            series.append({"at": row.created_at.isoformat() + "Z",
                           "score": decision.get("score") or 0,
                           "state": (row.details or {}).get("state") or ""})
    return {
        "id": site.id, "name": site.name, "origin": site.origin, "sandbox": site.sandbox,
        "key": bool(site.key_digest), "key_hint": site.key_hint, "sessions": len(sessions), "counts": counts,
        "latest": {"id": latest.id, "state": state, "rule": rule, "score": score,
                   "reason": reason, "changes": changes,
                   "updated_at": latest.updated_at.isoformat() + "Z"} if latest else None,
        "series": series,
    }


@router.get("/api/websites/{site_id}/sessions")
def list_sessions(site_id: str, state: str = "", user=Depends(reader), db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    query = db.query(WebsiteSession).filter_by(website_id=site.id)
    now = datetime.utcnow()
    if state == "expired":
        query = query.filter(WebsiteSession.expires_at <= now)
    elif state in SESSION_HTTP:
        query = query.filter(WebsiteSession.state == state, WebsiteSession.expires_at > now)
    return {"sessions": [result(session) for session in query.order_by(
        WebsiteSession.updated_at.desc(), WebsiteSession.id.desc()).limit(50)]}


@router.get("/api/websites/{site_id}/sessions/{session_id}")
def inspect_session(site_id: str, session_id: str, user=Depends(reader), db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    session = get_session(db, site, id=session_id)
    return {"session": result(session), "events": [event_data(row) for row in get_events(db, site, session, 20)]}


@router.get("/websites/{site_id}/sessions/{session_id}/evidence")
def export_evidence(site_id: str, session_id: str, user=Depends(reader), db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    session = get_session(db, site, id=session_id)
    return JSONResponse({
        "website": {"id": site.id, "name": site.name, "origin": site.origin, "practice": site.sandbox},
        "session": result(session), "events": [event_data(row) for row in get_events(db, site, session, 1000)],
    }, headers={"Content-Disposition": f'attachment; filename="sessionlock-{session.id}.json"'})


class Drift(BaseModel):
    """A protected request an administrator sends to exercise application policy."""
    profile: str = "same"
    new_device: bool = False
    new_user_agent: bool = False
    typing_ms: float | None = Field(None, gt=0, le=5000)
    requests_per_minute: float | None = Field(None, ge=0, le=10000)
    failed_auth_attempts: int | None = Field(None, ge=0, le=1000)


@router.post("/api/websites/{site_id}/sessions/{session_id}/simulate")
def simulate_request(site_id: str, session_id: str, values: Drift, user=Depends(admin),
                     db: Session = Depends(get_db)):
    """Replay a protected request with selected signal drift.

    This is the console-side test bench: the browser application never sees the
    override, it only discovers the enforced state on its next protected call.
    """
    site = get_website(db, user, site_id)
    session = get_session(db, site, id=session_id)
    if session.expires_at <= datetime.utcnow() or session.state in {"revoked", "held"}:
        raise HTTPException(409, "This session no longer accepts protected requests")
    current = dict(session.current)
    if values.profile != "same":
        if values.profile not in PROFILES:
            raise HTTPException(422, "Select an available network profile")
        ip, country, asn, kind = PROFILES[values.profile]
        current.update(ip=ip, country=country, asn=asn, network_type=kind,
                       ip_version=6 if ":" in ip else 4)
    if values.new_device:
        current["device"] = digest(f"simulated-device-{session.id}-{secrets.token_hex(4)}")
    if values.new_user_agent:
        current["user_agent"] = digest(f"simulated-agent-{secrets.token_hex(4)}")
    if values.typing_ms is not None:
        current["typing_ms"] = values.typing_ms
    if values.requests_per_minute is not None:
        current["requests_per_minute"] = values.requests_per_minute
    if values.failed_auth_attempts is not None:
        current["failed_auth_attempts"] = values.failed_auth_attempts
    response = observe(db, site, session, current, actor=user.id)
    return JSONResponse(response, status_code=response["http_status"])


@router.post("/api/websites/{site_id}/sessions/{session_id}/{action}")
def control_session(site_id: str, session_id: str, action: str, user=Depends(admin), db: Session = Depends(get_db)):
    site = get_website(db, user, site_id)
    session = get_session(db, site, id=session_id)
    prior = result(session)["state"]
    if action not in MANUAL_ACTIONS:
        raise HTTPException(404, "Unknown session action")
    target = manual_transition(prior, action)
    if target is None:
        if action == "revoke" and prior in {"revoked", "expired"}:
            return result(session)
        raise HTTPException(409, "Action is unavailable for this session state")
    rule, reason = MANUAL_ACTIONS[action]
    update(db, session, state=target, decision={
        "action": action, "rule": rule, "reason": reason, "previous_state": prior,
    })
    event_name = {"pause": "held", "release": "released", "revoke": "revoked",
                  "allow": "allowed", "restrict": "restricted"}[action]
    event(db, site, session, f"website_admin_{event_name}_session", actor=user.id)
    return result(session)


def practice_site(db, user, site_id):
    site = get_website(db, user, site_id)
    if not site.sandbox:
        raise HTTPException(404, "Practice portal unavailable")
    return site


@router.post("/api/websites/{site_id}/practice", status_code=201)
def start_practice(site_id: str, values: Practice, user=Depends(practitioner), db: Session = Depends(get_db)):
    site = practice_site(db, user, site_id)
    return capture(db, site, str(uuid4()), practice_snapshot(values), 86400, actor=user.id)


@router.post("/api/websites/{site_id}/practice/{session_id}")
def check_practice(site_id: str, session_id: str, values: Practice, user=Depends(practitioner),
                   db: Session = Depends(get_db)):
    site = practice_site(db, user, site_id)
    response = observe(db, site, get_session(db, site, id=session_id), practice_snapshot(values), actor=user.id)
    return JSONResponse(response, status_code=response["http_status"])


def authorized_site(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(server_bearer),
                    db: Session = Depends(get_db)):
    if request.headers.get("origin") or request.headers.get("sec-fetch-site"):
        raise HTTPException(403, "The integration API accepts server requests only")
    if credentials and credentials.credentials.startswith("slw_") and len(credentials.credentials) == 47:
        site = db.query(ConnectedWebsite).filter_by(key_digest=digest(credentials.credentials), sandbox=False).first()
        if site and site.tenant.is_active:
            return site
    raise HTTPException(401, "A valid website integration key is required", headers={"WWW-Authenticate": "Bearer"})


def reference(x_session_reference: str = Header(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._~-]+$")):
    return x_session_reference


@router.get("/api/integrations/v1/health", tags=["Website integrations"])
def integration_health(site=Depends(authorized_site)):
    """Authenticate the connection without creating a session or audit event."""
    return {"status": "ok", "origin": site.origin}


@router.post("/api/integrations/v1/baseline", status_code=201, tags=["Website integrations"])
def integration_capture(values: Capture, external_id=Depends(reference), site=Depends(authorized_site),
                        db: Session = Depends(get_db)):
    return capture(db, site, external_id, snapshot(values), values.ttl_seconds)


@router.post("/api/integrations/v1/check", tags=["Website integrations"])
def integration_check(values: Context, external_id=Depends(reference), site=Depends(authorized_site),
                      db: Session = Depends(get_db)):
    session = get_session(db, site, external_digest=digest(external_id))
    response = observe(db, site, session, snapshot(values))
    return JSONResponse(response, status_code=response["http_status"])


@router.post("/api/integrations/v1/recover", status_code=201, tags=["Website integrations"])
def integration_recover(values: Recovery, external_id=Depends(reference), site=Depends(authorized_site),
                        db: Session = Depends(get_db)):
    session = get_session(db, site, external_digest=digest(external_id))
    remaining = int((session.expires_at - datetime.utcnow()).total_seconds())
    if session.state not in VERIFY_STATES or remaining < 1:
        raise HTTPException(409, "This session cannot be recovered")
    # The organization's server calls this only after completing its own authentication challenge.
    return capture(db, site, values.replacement, snapshot(values), min(values.ttl_seconds, remaining),
                   predecessor=session)
