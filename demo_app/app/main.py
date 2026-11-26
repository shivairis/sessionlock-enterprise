import os
import uuid
import httpx
from decimal import Decimal, InvalidOperation
from datetime import datetime, timedelta
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, Depends, HTTPException, Form, status, Query
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.audit import hash_entry, save_checkpoint, verify_audit
from app.database import init_db, get_db, SessionLocal
from app.models import User, Tenant, Session as UserSession, BiometricData, AuditLog, Role, TransferRequest, Transfer
from app.security import (
    verify_password, get_password_hash, create_access_token, decode_token,
    create_session_token, create_device_fingerprint, verify_totp, claim_totp,
    get_totp_uri, generate_qr_code
)
from app.secret_storage import open_authenticator, seal_authenticator, session_digest
from app.policy import OUTCOME_STATE, SESSION_HTTP, VERIFY_STATES
from app.sessionlock_client import sessionlock_client, RiskAssessment

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "..", "templates")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "..", "static")

templates = Jinja2Templates(directory=TEMPLATES_DIR)
from app.assets import asset_url
templates.env.globals["asset_url"] = asset_url
templates.env.globals["deployment_label"] = "RENDER" if os.getenv("RENDER") == "true" else "LOCAL"
templates.env.globals["deployment_name"] = "Hosted" if os.getenv("RENDER") == "true" else "Local"
from app.deployment import storage_status
from app.database import url as account_database_url
templates.env.globals["temporary_account_storage"] = storage_status(account_database_url)["hosted_local_file"]
from zoneinfo import available_timezones
templates.env.globals["timezones"] = ["Asia/Kolkata", *sorted(available_timezones() - {"Asia/Kolkata"})]

from jinja2 import pass_context

@pass_context
def jinja2_strftime(context, value, fmt='%b %d, %H:%M'):
    from datetime import timezone
    from zoneinfo import ZoneInfo
    if value is None:
        return 'Unknown'
    try:
        date = value if isinstance(value, datetime) else datetime.fromtimestamp(int(value), tz=timezone.utc)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        user = context.get('user')
        zone = (user.tenant.settings or {}).get('timezone', 'Asia/Kolkata') if user else 'Asia/Kolkata'
        return date.astimezone(ZoneInfo(zone)).strftime(fmt)
    except (ValueError, TypeError, KeyError):
        return str(value)

templates.env.filters['strftime'] = jinja2_strftime


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield
    await sessionlock_client.close()


app = FastAPI(title="Session Enterprise", lifespan=lifespan)

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.exception_handler(httpx.HTTPError)
async def api_unavailable(request, exc):
    return templates.TemplateResponse('service_error.html',{'request':request,'user':None},status_code=503)


@app.middleware("http")
async def protect_browser_writes(request, call_next):
    if os.getenv("SESSIONLOCK_REQUIRE_HTTPS") == "1" and request.url.scheme != "https":
        return JSONResponse({"detail": "HTTPS is required"}, status_code=400)
    from urllib.parse import urlsplit
    if request.method == "POST":
        origin = request.headers.get("origin")
        try:
            parsed = urlsplit(origin) if origin else None
            wrong_origin = parsed and ((parsed.scheme, parsed.netloc) != (request.url.scheme, request.headers.get("host"))
                                       or parsed.path or parsed.query or parsed.fragment)
        except ValueError:
            wrong_origin = True
        if request.headers.get("sec-fetch-site") == "cross-site" or wrong_origin:
            return JSONResponse({"detail": "Cross-site request blocked"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


security = HTTPBearer(auto_error=False)


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db)
) -> Optional[User]:
    token = None
    if credentials:
        token = credentials.credentials
    else:
        token = request.cookies.get("session_token")
    
    if not token:
        return None
    
    session = db.query(UserSession).filter(
        UserSession.session_token == session_digest(token),
        UserSession.status.in_(("active", *VERIFY_STATES, "held")),
        UserSession.expires_at > datetime.utcnow(),
    ).first()
    if not session:
        return None
    user = db.query(User).filter(User.id == session.user_id).first()
    if not user or not user.is_active or not user.tenant or not user.tenant.is_active:
        return None
    overview_access = request.method == "GET" and request.url.path in {"/dashboard", "/api/security/live"}
    if request.url.path in {"/login", "/logout", "/session/verify"}:
        if session.status != "active" and request.url.path != "/logout":
            return None
    elif session.status == "active":
        from app.live_security import session_ml
        from app.policy import active_policy

        context_changed = (session.ip_address != request.client.host or
                           session.user_agent != request.headers.get("user-agent", ""))
        policy = active_policy(user.tenant)
        if context_changed or policy.get("ml_step_up") is not None or policy.get("score_method") == "model":
            ml = session_ml(db, user, session, request)
            transition_session(db, user, session, evaluate_context(user, ml), ml)
    if session.status != "active" and request.url.path != "/logout" and not (
        session.status == "restricted" and overview_access
    ):
        if request.url.path.startswith("/api/") or credentials:
            raise HTTPException(SESSION_HTTP[session.status],
                                "Session " + session.status + ". Verify access or sign in again.")
        raise HTTPException(303, headers={"Location": "/login" if session.status == "revoked" else "/session/verify"})
    if request.method == "GET" and request.url.path == "/api/security/status":
        request.state.session = session
        return user
    from app.models import BiometricProfile, RequestObservation
    request.state.biometric_enabled = bool(db.query(BiometricProfile).filter(BiometricProfile.user_id==user.id,BiometricProfile.enabled==True).first())
    db.add(RequestObservation(id=str(uuid.uuid4()),session_id=session.id,tenant_id=user.tenant_id))
    session.last_activity = datetime.utcnow()
    db.commit()
    request.state.session = session
    request.state.current_user = user
    return user


def require_role(*allowed_roles: Role):
    async def checker(user: User = Depends(get_current_user)) -> User:
        if not user:
            raise HTTPException(status_code=401, detail="Not authenticated")
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return checker


def log_audit(
    db: Session,
    tenant_id: str,
    action: str,
    user_id: Optional[str] = None,
    session_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    risk_score: int = 0,
    decision: Optional[str] = None,
    details: Optional[dict] = None,
    ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    *, commit: bool = True,
):
    # Serialize appends to a tenant chain before reading its current head.
    db.flush()
    db.query(Tenant).filter_by(id=tenant_id).update({Tenant.id: Tenant.id}, synchronize_session=False)
    last_log = db.query(AuditLog).filter(AuditLog.tenant_id == tenant_id).order_by(
        AuditLog.created_at.desc(), AuditLog.id.desc()).first()
    prev_hash = last_log.current_hash if last_log else "0" * 64
    created_at = datetime.utcnow()
    if last_log and created_at <= last_log.created_at:
        created_at = last_log.created_at + timedelta(microseconds=1)
    details = dict(details or {})
    details["_hash_version"] = 3
    payload = {"tenant_id": tenant_id, "action": action, "user_id": user_id,
               "session_id": session_id, "resource_type": resource_type, "resource_id": resource_id,
               "risk_score": risk_score, "decision": decision, "details": details,
               "ip_address": ip, "user_agent": user_agent, "created_at": created_at.isoformat()}
    curr_hash = hash_entry(prev_hash, payload, 3)

    audit = AuditLog(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        user_id=user_id,
        session_id=session_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        risk_score=risk_score,
        decision=decision,
        details=details,
        created_at=created_at,
        ip_address=ip,
        user_agent=user_agent,
        previous_hash=prev_hash,
        current_hash=curr_hash
    )
    db.add(audit)
    if commit:
        entry_id = audit.id
        db.commit()
        save_checkpoint(db, tenant_id, entry_id, curr_hash, created_at)
    else:
        db.flush()


@app.get("/health")
async def health():
    """Liveness probe for the hosting platform. Contains no secrets."""
    from app.public_origin import ORIGIN, RP_ID
    return {"status": "ok", "service": "sessionlock-demo",
            "commit": os.getenv("RENDER_GIT_COMMIT", "local")[:7],
            "public_origin": ORIGIN, "passkey_rp_id": RP_ID,
            "account_storage": storage_status(account_database_url)}


@app.get("/", response_class=HTMLResponse)
async def root(request: Request, user: User = Depends(get_current_user)):
    if user:
        return RedirectResponse("/dashboard")
    return RedirectResponse("/login")


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, user: User = Depends(get_current_user)):
    if user:
        return RedirectResponse("/passkeys" if request.query_params.get("next")=="/passkeys" else "/dashboard")
    return templates.TemplateResponse("login.html", {"request": request,"notice": request.query_params.get("notice"),"next_path":"/passkeys" if request.query_params.get("next")=="/passkeys" else "/dashboard","email":request.query_params.get("email", "")[:254]})


@app.post("/login", response_class=HTMLResponse)
async def login(
    request: Request,
    response: Response,
    email: str = Form(...),
    password: str = Form(...),
    totp_code: Optional[str] = Form(None),
    next_path: str = Form("/dashboard"),
    db: Session = Depends(get_db)
):
    next_path = "/passkeys" if next_path=="/passkeys" else "/dashboard"
    from app.security import allow_signin_attempt
    from sqlalchemy import func
    if not allow_signin_attempt(db, email.strip().casefold(), request.client.host):
        return templates.TemplateResponse(request, "login.html", {"error": "Too many attempts. Try again shortly.",
            "email": email, "next_path": next_path}, status_code=429)
    user = db.query(User).filter(func.lower(User.email) == email.strip().lower()).first()
    
    if not user or not verify_password(password, user.hashed_password):
        if user and user.is_active and user.tenant and user.tenant.is_active:
            log_audit(db, user.tenant_id, "authentication_failed", user_id=user.id,
                      ip=request.client.host, details={"method": "password"})
        return templates.TemplateResponse("login.html", {
            "request": request, "error": "Invalid credentials", "email": email, "next_path": next_path
        })
    
    if not user.is_active or not user.tenant or not user.tenant.is_active:
        return templates.TemplateResponse("login.html", {
            "request": request, "error": "Account disabled", "email": email, "next_path": next_path
        })
    
    if user.totp_enabled and user.totp_secret:
        if not totp_code:
            return templates.TemplateResponse("login.html", {
                "request": request, "require_totp": True, "email": email, "next_path": next_path
            })
        if not claim_totp(db, user, totp_code):
            log_audit(db, user.tenant_id, "authentication_failed", user_id=user.id,
                      ip=request.client.host, details={"method": "login_totp"})
            return templates.TemplateResponse("login.html", {
                "request": request, "error": "Invalid TOTP code", "email": email, "next_path": next_path, "require_totp": True
            })
    
    session_token = create_session_token()
    device_fp = create_device_fingerprint(request.client.host, request.headers.get("user-agent", ""))
    
    session = UserSession(
        id=str(uuid.uuid4()),
        user_id=user.id,
        tenant_id=user.tenant_id,
        session_token=session_digest(session_token),
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent", ""),
        device_fingerprint=device_fp,
        expires_at=datetime.utcnow() + timedelta(days=7)
    )
    db.add(session)
    
    user.last_login = datetime.utcnow()
    db.commit()
    
    log_audit(db, user.tenant_id, "login", user_id=user.id, session_id=session.id,
              ip=request.client.host, user_agent=request.headers.get("user-agent", ""))
    
    response = RedirectResponse(next_path, status_code=302)
    response.set_cookie("session_token", session_token, httponly=True, secure=request.url.scheme == "https", samesite="lax", max_age=60*60*24*7)
    return response


@app.get("/logout")
async def logout(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    token = request.cookies.get("session_token")
    if token and user:
        session = db.query(UserSession).filter(
            UserSession.session_token == session_digest(token),
            UserSession.user_id == user.id
        ).first()
        if session:
            session.status = "revoked"
            session.revoked_at = datetime.utcnow()
            session.revoked_reason = "user_logout"
            db.commit()
            log_audit(db, user.tenant_id, "logout", user_id=user.id, session_id=session.id)
    
    response = RedirectResponse("/login")
    response.delete_cookie("session_token")
    return response


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user:
        return RedirectResponse("/login")
    
    from sqlalchemy import or_
    query = db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id, UserSession.status == "active", UserSession.expires_at > datetime.utcnow())
    elevated_access = user.role in {Role.ADMIN, Role.ANALYST, Role.OPERATOR}
    if not elevated_access:
        query = query.filter(UserSession.user_id == user.id)
    from app.overview import overview_data
    events = db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id)
    if not elevated_access:
        events = events.filter(AuditLog.user_id == user.id)
    overview = overview_data(db, user, query, events)
    search_query = request.query_params.get("q", "").strip()[:200]
    if search_query:
        query = query.join(User).filter(or_(
            User.email.contains(search_query, autoescape=True), User.full_name.contains(search_query, autoescape=True),
            UserSession.ip_address.contains(search_query, autoescape=True),
            UserSession.user_agent.contains(search_query, autoescape=True),
        ))
    sessions = query.order_by(UserSession.last_activity.desc()).limit(200).all()
    return templates.TemplateResponse(request, "dashboard.html", {
        "user": user, "sessions": sessions, "Role": Role, "elevated_access": elevated_access,
        "search_query": search_query, "overview": overview, "session_state": request.state.session.status,
    })



@app.get("/transfer", response_class=HTMLResponse)
async def transfer_page(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not user:
        return RedirectResponse("/login")
    
    session = request.state.session
    
    risk = None
    if session:
        assessment = await assess_transfer(request,user,session,request.query_params.get('amount','0'),'',db=db)
        risk = assessment
        session.risk_score = int(assessment.risk_score.combined_score * 100)
        db.commit()
        
        log_audit(db, user.tenant_id, "transfer_risk_assessment",
                  user_id=user.id, session_id=session.id,
                  risk_score=session.risk_score, decision=assessment.action,
                  details={"reason": assessment.reason})
    
    return templates.TemplateResponse("transfer.html", {
        "request": request, "user": user, "risk": risk, "Role": Role
    })


def transfer_context(request, user, risk, **extra):
    return {"request": request, "user": user, "risk": risk, "Role": Role, **extra}


async def assess_transfer(request, user, session, amount, recipient, db=None):
    assessment = await sessionlock_client.assess_risk(
        session.id, user.tenant_id, user.id, request.client.host,
        request.headers.get("user-agent", ""), "transfer", "funds",
        {"amount": str(amount), "recipient": recipient})
    if db is not None:
        apply_adaptive_policy(db, user, session, request, assessment)
    return assessment


def evaluate_context(user, ml):
    from app.intelligence import Signals
    from app.policy import active_policy, decide

    network = ml["network_context"]
    return decide(Signals.model_validate(ml["signals"]), ml["risk_probability"], active_policy(user.tenant),
                  country_changed=network["country_changed"], asn_changed=network["asn_changed"],
                  user_agent_changed=ml.get("user_agent_changed", False), device_changed=ml.get("device_changed"),
                  ml_anomalous=ml.get("anomalous", False))


def transition_session(db, user, session, decision, ml, *, record_allow=False):
    from app.policy import active_policy
    if decision.action == "allow" and not record_allow:
        return
    status = OUTCOME_STATE[decision.action]
    values = {"status": status, "risk_score": round(decision.score * 100)}
    if status == "revoked":
        values.update(revoked_at=datetime.utcnow(), revoked_reason=decision.rule)
    changed = db.query(UserSession).filter_by(id=session.id, status="active").update(values)
    if changed:
        log_audit(db, user.tenant_id, "session_risk_decision", user_id=user.id, session_id=session.id,
                  decision=decision.action, risk_score=values["risk_score"],
                  details={"rule": decision.rule, "changes": decision.changes, "reason": decision.reason,
                           "network": ml["network_context"], "signals": ml["signals"],
                           "model_version": ml["model_version"], "model_risk": ml["risk_probability"],
                           "model_artifact_sha256": ml.get("model_artifact_sha256"),
                           "model_anomalous": ml.get("anomalous", False), "policy_version": active_policy(user.tenant)["version"],
                           "source": ml.get("sample_source"), "scenario": ml.get("scenario"),
                           "browser": ml.get("browser_context")})
    db.refresh(session)


def apply_adaptive_policy(db, user, session, request, assessment):
    from app.live_security import session_ml
    from app.policy import active_policy

    ml = session_ml(db, user, session, request)
    decision = evaluate_context(user, ml)
    assessment.risk_score.behavioral_score = ml["risk_probability"]
    assessment.risk_score.profile_stats = {"local_ml": ml, "adaptive_decision": decision.action,
                                          "policy_version": active_policy(user.tenant)["version"]}
    assessment.risk_score.combined_score = max(assessment.risk_score.combined_score, decision.score)
    if assessment.action in {"allow", "step_up"} and decision.action != "allow":
        assessment.action = decision.action
        assessment.reason = decision.reason
        assessment.requires_totp = decision.action == "step_up"
        assessment.step_up_methods = ["totp"] if assessment.requires_totp else []
    if decision.action != "allow" and assessment.action == decision.action:
        transition_session(db, user, session, decision, ml)
    elif assessment.action == "revoke" and session.status == "active":
        session.status = "revoked"
        session.revoked_at = datetime.utcnow()
        session.revoked_reason = "risk_service"
    return ml


def complete_transfer(db, user, session, transfer, assessment, approval="policy", expected=None):
    # Conditional update prevents a verification replay from completing twice.
    from sqlalchemy import exists
    query = db.query(Transfer).filter(Transfer.id == transfer.id, Transfer.status == "pending",
        exists().where(UserSession.id == session.id).where(UserSession.status == "active").where(UserSession.expires_at > datetime.utcnow()))
    if expected:
        query = query.filter(Transfer.recipient == expected[0], Transfer.amount == expected[1])
    changed = query.update({"status": "completed"}, synchronize_session=False)
    if not changed:
        raise HTTPException(409, "Transfer already processed")
    session.totp_verified = False
    log_audit(db, user.tenant_id, "transfer_completed", user_id=user.id,
              session_id=session.id, resource_type="transfer", resource_id=transfer.id,
              risk_score=int(assessment.risk_score.combined_score * 100), decision="allow",
              details={"recipient": transfer.recipient, "amount": transfer.amount, "approval": approval})


@app.post("/transfer", response_class=HTMLResponse)
async def transfer(request: Request, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db), recipient: str = Form(...),
                   amount: str = Form(...), description: Optional[str] = Form(None)):
    if not user:
        return RedirectResponse("/login", status_code=303)
    try:
        value = Decimal(amount)
        if not value.is_finite() or value <= 0 or value > Decimal("1000000000") or value != value.quantize(Decimal("0.01")):
            raise ValueError()
        if not recipient.strip() or len(recipient) > 255:
            raise ValueError()
    except (InvalidOperation, ValueError):
        return templates.TemplateResponse("transfer.html", transfer_context(request, user, None, error="Enter a recipient and a positive amount with at most two decimal places."), status_code=400)
    session = request.state.session
    assessment = await assess_transfer(request, user, session, value, recipient, db=db)
    session.risk_score = int(assessment.risk_score.combined_score * 100)
    if session.status in {*VERIFY_STATES, "held"}:
        return RedirectResponse("/session/verify", status_code=303)
    if assessment.action not in {"allow", "step_up"}:
        log_audit(db, user.tenant_id, "transfer_blocked", user_id=user.id, session_id=session.id, risk_score=session.risk_score, decision=assessment.action)
        return templates.TemplateResponse("transfer.html", transfer_context(request, user, assessment, error="Transfer blocked: " + assessment.reason), status_code=403)
    record = Transfer(id=str(uuid.uuid4()), user_id=user.id, tenant_id=user.tenant_id,
                      session_id=session.id, recipient=recipient.strip(), amount=str(value), description=description)
    db.add(record)
    log_audit(db, user.tenant_id, "transfer_policy_applied", user_id=user.id, session_id=session.id,
              resource_type="transfer", resource_id=record.id, risk_score=session.risk_score,
              decision="step_up" if (user.tenant.settings or {}).get("require_totp_for_transfers") else assessment.action,
              details={"reason": assessment.reason, "policy": assessment.risk_score.profile_stats})
    if assessment.action == "step_up" or (user.tenant.settings or {}).get("require_totp_for_transfers", False):
        if assessment.action=='allow':
            assessment.reason='Workspace policy requires authenticator verification for every transfer.'
            assessment.requires_totp=True
            assessment.step_up_methods=['totp']
        return templates.TemplateResponse("step_up.html", transfer_context(request, user, assessment, transfer_data={"transfer_id": record.id, "recipient": record.recipient, "amount": record.amount, "description": description or ""}))
    complete_transfer(db, user, session, record, assessment)
    return templates.TemplateResponse("transfer.html", transfer_context(request, user, assessment, success=f"Demo transfer of ${value:.2f} to {recipient} recorded successfully."))


@app.get("/step-up", response_class=HTMLResponse)
async def step_up_page(request: Request, user: User = Depends(get_current_user)):
    return RedirectResponse("/transfer" if user else "/login", status_code=303)


@app.post("/step-up", response_class=HTMLResponse)
async def step_up_verify(request: Request, user: User = Depends(get_current_user),
                         db: Session = Depends(get_db), method: str = Form(...),
                         code: str = Form(...), transfer_id: str = Form(...)):
    if not user:
        return RedirectResponse("/login", status_code=303)
    session = request.state.session
    record = db.query(Transfer).filter(Transfer.id == transfer_id, Transfer.user_id == user.id,
              Transfer.session_id == session.id, Transfer.status == "pending").first()
    if not record or record.created_at < datetime.utcnow() - timedelta(minutes=5):
        raise HTTPException(409, "Transfer is missing, expired or already processed. Start again.")
    assessment = await assess_transfer(request, user, session, record.amount, record.recipient, db=db)
    if assessment.action not in {"allow", "step_up"}:
        log_audit(db, user.tenant_id, "transfer_blocked", user_id=user.id, session_id=session.id, resource_type="transfer", resource_id=record.id, decision=assessment.action, details={"reason": assessment.reason})
        raise HTTPException(403, "Transfer blocked by risk policy")
    from app.security import allow_signin_attempt
    if not allow_signin_attempt(db, "transfer:" + user.id, request.client.host):
        return templates.TemplateResponse("step_up.html", transfer_context(request, user, assessment,
            error="Too many verification attempts. Try again in five minutes.",
            transfer_data={"transfer_id": record.id, "recipient": record.recipient, "amount": record.amount}),
            status_code=429, headers={"Retry-After": "300"})
    if method != "totp" or not claim_totp(db, user, code):
        log_audit(db, user.tenant_id, "step_up_failed", user_id=user.id, session_id=session.id)
        return templates.TemplateResponse("step_up.html", transfer_context(request, user, assessment, error="Invalid verification code", transfer_data={"transfer_id": record.id, "recipient": record.recipient, "amount": record.amount}), status_code=400)
    log_audit(db, user.tenant_id, "step_up_verified", user_id=user.id, session_id=session.id)
    complete_transfer(db, user, session, record, assessment, approval="totp")
    return templates.TemplateResponse("transfer.html", transfer_context(request, user, assessment, success=f"Demo transfer of ${Decimal(record.amount):.2f} to {record.recipient} recorded successfully."))


@app.post("/api/biometrics")
async def collect_biometrics(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not user:
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    
    session = request.state.session
    
    if not session:
        return JSONResponse({"error": "Session not found"}, status_code=404)
    
    if not request.state.biometric_enabled:
        raise HTTPException(403,'Enroll and consent to behavioral collection first')
    try:
        body = await request.json()
        from app.live_security import summarize_features
        if isinstance(body,dict): summarize_features(body)
        if not isinstance(body, dict) or any(body.get(key) is not None and not isinstance(body[key], dict) for key in ("keystroke_features", "mouse_features", "touch_features")):
            raise ValueError()
    except (ValueError, TypeError):
        raise HTTPException(400, "Expected biometric feature objects")
    
    bio = BiometricData(
        id=str(uuid.uuid4()),
        session_id=session.id,
        keystroke_features=body.get("keystroke_features"),
        mouse_features=body.get("mouse_features"),
        touch_features=body.get("touch_features"),
        anomaly_score=0
    )
    db.add(bio)
    db.commit()
    
    await sessionlock_client.submit_biometrics(
        session_id=session.id,
        keystroke_features=body.get("keystroke_features"),
        mouse_features=body.get("mouse_features"),
        touch_features=body.get("touch_features"),
        user_id=user.id, tenant_id=user.tenant_id
    )
    
    assessment = await sessionlock_client.assess_risk(
        session.id, user.tenant_id, user.id, request.client.host,
        request.headers.get("user-agent", ""), "observe", "session")
    ml = apply_adaptive_policy(db, user, session, request, assessment)
    session.risk_score = round(assessment.risk_score.combined_score * 100)
    bio.anomaly_score = round((ml["biometric_deviation"] or 0) * 100)
    if assessment.action != "allow" and assessment.risk_score.profile_stats["adaptive_decision"] != assessment.action:
        log_audit(db, user.tenant_id, "session_risk_decision", user_id=user.id, session_id=session.id,
                  risk_score=session.risk_score, decision=assessment.action,
                  details={"reason": assessment.reason, "signals": ml["signals"],
                           "model_version": ml["model_version"], "policy_version": assessment.risk_score.profile_stats["policy_version"]})
    else:
        db.commit()
    return {"status": "ok", "risk_score": session.risk_score / 100, "action": assessment.action, "ml": ml}


def local_analytics(db, tenant_id):
    logs = db.query(AuditLog).filter(AuditLog.tenant_id == tenant_id, AuditLog.created_at >= datetime.utcnow() - timedelta(hours=24)).all()
    assessments = [row for row in logs if row.decision]
    return {"assessments": len(assessments), "step_ups": sum(row.action == "step_up_verified" for row in logs),
            "blocked": sum(row.action == "transfer_blocked" for row in logs),
            "completed": sum(row.action == "transfer_completed" for row in logs),
            "threat_intel_hits": sum(row.risk_score >= 70 for row in assessments)}


@app.get("/admin", response_class=HTMLResponse)
async def admin_dashboard(
    request: Request,
    user: User = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    db: Session = Depends(get_db)
):
    users = db.query(User).filter(User.tenant_id == user.tenant_id).all()
    total_sessions = db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id).count()
    active_sessions = db.query(UserSession).filter(
        UserSession.tenant_id == user.tenant_id,
        UserSession.status == "active"
    ).count()
    
    analytics = local_analytics(db, user.tenant_id)
    try:
        model_status = await sessionlock_client.get_model_status()
    except httpx.HTTPError:
        model_status = {'status':'unavailable','detail':'Risk API is offline; account controls remain available.'}
    
    return templates.TemplateResponse("admin.html", {
        "request": request, "user": user, "users": users,
        "total_sessions": total_sessions, "active_sessions": active_sessions,
        "analytics": analytics, "model_status": model_status, "Role": Role
    })


@app.get("/audit", response_class=HTMLResponse)
async def audit_log_page(
    request: Request,
    user: User = Depends(require_role(Role.ADMIN, Role.AUDITOR)),
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    q: str = Query("",max_length=200),
    action: str = Query("",max_length=100)
):
    from sqlalchemy import or_
    query=db.query(AuditLog).filter(AuditLog.tenant_id==user.tenant_id)
    if q:query=query.filter(or_(AuditLog.action.contains(q,autoescape=True),AuditLog.ip_address.contains(q,autoescape=True),AuditLog.session_id.contains(q,autoescape=True),AuditLog.resource_id.contains(q,autoescape=True),AuditLog.current_hash.contains(q,autoescape=True)))
    if action:query=query.filter(AuditLog.action==action)
    total=query.count()
    logs=query.order_by(AuditLog.created_at.desc()).offset((page-1)*limit).limit(limit).all()
    return templates.TemplateResponse("audit.html", {
        "request": request, "user": user, "logs": logs,
        "page": page, "limit": limit, "total": total, "Role": Role, "q":q,"action_filter":action, "integrity": verify_audit(db, user.tenant_id)
    })


@app.get("/analyst", response_class=HTMLResponse)
async def analyst_dashboard(
    request: Request,
    user: User = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    db: Session = Depends(get_db)
):
    return templates.TemplateResponse("analyst.html", {
        "request": request, "user": user, "Role": Role,
        "analytics": local_analytics(db, user.tenant_id),
        "risk_sessions": db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id, UserSession.risk_score >= 30).all()
    })


@app.get("/operator", response_class=HTMLResponse)
async def operator_dashboard(
    request: Request,
    user: User = Depends(require_role(Role.ADMIN, Role.OPERATOR)),
    db: Session = Depends(get_db)
):
    from app.models import Incident
    return templates.TemplateResponse("operator.html", {
        "request": request, "user": user, "Role": Role,
        "analytics": local_analytics(db, user.tenant_id),
        "cases": db.query(Incident).filter(Incident.tenant_id==user.tenant_id,Incident.status!='resolved').order_by(Incident.created_at.desc()).all(),
        "risk_sessions": db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id, UserSession.risk_score >= 30).all()
    })


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)

@app.post("/sessions/{session_id}/revoke")
async def revoke_session(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user:
        raise HTTPException(401, "Not authenticated")
    session = db.query(UserSession).filter(UserSession.id == session_id, UserSession.tenant_id == user.tenant_id).first()
    if not session:
        raise HTTPException(404, "Session not found")
    if session.user_id != user.id and user.role not in {Role.ADMIN, Role.OPERATOR}:
        raise HTTPException(403, "Insufficient permissions")
    session.status = "revoked"
    session.revoked_at = datetime.utcnow()
    session.revoked_reason = "operator_action"
    log_audit(db, user.tenant_id, "session_revoked", user_id=user.id, session_id=session.id)
    return RedirectResponse("/dashboard", status_code=303)


@app.get('/admin/users/new', response_class=HTMLResponse)
async def new_user_page(request: Request, user: User = Depends(require_role(Role.ADMIN))):
    return templates.TemplateResponse('new_user.html', {'request':request,'user':user,'Role':Role})


@app.post('/admin/users/new', response_class=HTMLResponse)
async def add_user(request: Request, user: User = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db),
                   email: str = Form(...), password: str = Form(...), full_name: str = Form(...), role: Role = Form(Role.OPERATOR)):
    from app.models import UserCreate
    from app.security import generate_totp_secret
    from pydantic import ValidationError
    try:
        values = UserCreate(email=email,password=password,full_name=full_name,role=role,tenant_id=user.tenant_id)
    except ValidationError:
        raise HTTPException(400, 'Enter a valid email and a password of at least eight characters')
    if not full_name.strip() or db.query(User).filter(User.email == values.email).first():
        raise HTTPException(409, 'Name is empty or email is already registered')
    account = User(id=str(uuid.uuid4()),email=values.email,full_name=full_name.strip(),role=role,
                   tenant_id=user.tenant_id,hashed_password=get_password_hash(password),
                   totp_secret=generate_totp_secret(),totp_enabled=True,is_active=True)
    db.add(account)
    log_audit(db,user.tenant_id,'user_created',user_id=user.id,resource_type='user',resource_id=account.id)
    uri=get_totp_uri(account.totp_secret,account.email)
    return templates.TemplateResponse('new_user.html', {'request':request,'user':user,'Role':Role,
        'created_email':account.email,'qr_code':generate_qr_code(uri),'totp_secret':account.totp_secret})


@app.post('/admin/users/{user_id}/role')
async def change_role(user_id: str, role: Role = Form(...), user: User = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db)):
    target=db.query(User).filter(User.id==user_id,User.tenant_id==user.tenant_id).first()
    if not target:
        raise HTTPException(404,'User not found')
    if target.id==user.id:
        raise HTTPException(400,'Cannot change your own role')
    target.role=role
    log_audit(db,user.tenant_id,'user_role_changed',user_id=user.id,resource_type='user',resource_id=target.id,details={'role':role.value})
    return RedirectResponse('/admin',status_code=303)


@app.post('/admin/users/{user_id}/status')
async def change_status(user_id: str, user: User = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db)):
    target=db.query(User).filter(User.id==user_id,User.tenant_id==user.tenant_id).first()
    if not target:
        raise HTTPException(404,'User not found')
    if target.id==user.id:
        raise HTTPException(400,'Cannot disable your own account')
    target.is_active=not target.is_active
    if not target.is_active:
        db.query(UserSession).filter(UserSession.user_id==target.id,UserSession.status=='active').update({'status':'revoked','revoked_at':datetime.utcnow(),'revoked_reason':'account_disabled'})
    log_audit(db,user.tenant_id,'user_enabled' if target.is_active else 'user_disabled',user_id=user.id,resource_type='user',resource_id=target.id)
    return RedirectResponse('/admin',status_code=303)


@app.get("/api/audit/export")
async def export_workspace_audit(user: User = Depends(require_role(Role.ADMIN, Role.AUDITOR)), db: Session = Depends(get_db)):
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["timestamp_utc", "action", "actor_id", "session_id", "risk_score", "decision", "current_hash"])
    for event in db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id).order_by(AuditLog.created_at.desc()).limit(10000):
        writer.writerow([event.created_at.isoformat(), event.action, event.user_id, event.session_id, event.risk_score, event.decision, event.current_hash])
    return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="sessionlock-audit.csv"', "Cache-Control": "no-store"})


@app.get('/sessions/{session_id}', response_class=HTMLResponse)
async def session_detail(session_id: str, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user:
        return RedirectResponse('/login', status_code=303)
    query = db.query(UserSession).filter(UserSession.id == session_id, UserSession.tenant_id == user.tenant_id)
    if user.role not in {Role.ADMIN, Role.ANALYST, Role.OPERATOR}:
        query = query.filter(UserSession.user_id == user.id)
    selected = query.first()
    if not selected:
        raise HTTPException(404, 'Session not found')
    events = db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id, AuditLog.session_id == selected.id).order_by(AuditLog.created_at.desc()).limit(100).all()
    return templates.TemplateResponse('session_detail.html', {'request':request,'user':user,'Role':Role,'selected':selected,'events':events,
        'biometric_count':db.query(BiometricData).filter(BiometricData.session_id == selected.id).count(),
        'can_revoke':selected.user_id == user.id or user.role in {Role.ADMIN,Role.OPERATOR}})


@app.get('/intelligence', response_class=HTMLResponse)
async def intelligence_page(request: Request, user: User = Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR))):
    from app.intelligence import load_models
    from app.review_evidence import load_review_evidence, load_research_evidence
    model = load_models()["metadata"]
    evidence = load_review_evidence()
    return templates.TemplateResponse(request, "intelligence.html", {"user": user, "Role": Role, "model": model,
        "evidence": evidence, "research": load_research_evidence(),
        "benchmark_current": bool(evidence and evidence["model_version"] == model["version"])})


@app.get('/api/intelligence/research')
def research_report(user: User = Depends(require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR))):
    from app.review_evidence import load_research_evidence

    report = load_research_evidence()
    if report is None:
        raise HTTPException(404, "Run the research evaluation to generate its report")
    return JSONResponse(report, headers={"Content-Disposition": 'attachment; filename="sessionlock-research.json"'})


@app.get('/api/intelligence/benchmark')
def download_review_evidence(user: User = Depends(require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR))):
    from app.review_evidence import load_review_evidence

    evidence = load_review_evidence()
    if evidence is None:
        raise HTTPException(404, "Benchmark report is unavailable")
    return JSONResponse(evidence, headers={"Content-Disposition": 'attachment; filename="sessionlock-benchmark.json"'})


@app.post('/api/intelligence/analyze')
async def intelligence_analyze(request: Request, user: User = Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR)), db: Session = Depends(get_db)):
    from app.intelligence import Signals,analyze
    from pydantic import ValidationError
    try:
        body = await request.json()
        signals=Signals.model_validate(body)
    except (ValueError,ValidationError):
        raise HTTPException(422,'Invalid security signal values')
    model_version = body.get("risk_model", "3.1.0")
    if not isinstance(model_version, str) or model_version not in {"3.1.0", "4.0.0"}:
        raise HTTPException(422, "Select an available model")
    result=analyze(signals, model_version)
    log_audit(db,user.tenant_id,'ml_analysis',user_id=user.id,details={'model_version':result['model_version'],'level':result['level'],'source':'synthetic_scenario_lab'})
    return result


@app.get('/incidents',response_class=HTMLResponse)
async def incident_page(request:Request,user:User=Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR)),db:Session=Depends(get_db)):
    from app.models import Incident
    cases=db.query(Incident).filter(Incident.tenant_id==user.tenant_id).order_by(Incident.created_at.desc()).all()
    return templates.TemplateResponse('incidents.html',{'request':request,'user':user,'Role':Role,'cases':cases})


@app.post('/incidents')
async def create_incident(title:str=Form(...),severity:str=Form('medium'),user:User=Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR)),db:Session=Depends(get_db)):
    from app.models import Incident
    if severity not in {'low','medium','high','critical'} or not 3<=len(title.strip())<=255:
        raise HTTPException(400,'Provide a title and a valid severity')
    case=Incident(id=str(uuid.uuid4()),tenant_id=user.tenant_id,title=title.strip(),severity=severity)
    db.add(case)
    log_audit(db,user.tenant_id,'incident_created',user_id=user.id,resource_type='incident',resource_id=case.id)
    return RedirectResponse('/incidents',status_code=303)


@app.post('/incidents/{case_id}')
async def update_incident(case_id:str,status:str=Form(...),assignee:str=Form('Unassigned'),notes:str=Form(''),user:User=Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR)),db:Session=Depends(get_db)):
    from app.models import Incident
    case=db.query(Incident).filter(Incident.id==case_id,Incident.tenant_id==user.tenant_id).first()
    if not case:raise HTTPException(404,'Incident not found')
    if status not in {'open','investigating','contained','resolved'} or len(notes)>10000 or len(assignee)>255:raise HTTPException(400,'Invalid case details')
    case.status=status;case.assignee=assignee;case.notes=notes
    log_audit(db,user.tenant_id,'incident_updated',user_id=user.id,resource_type='incident',resource_id=case.id,details={'status':status,'assignee':assignee})
    return RedirectResponse('/incidents',status_code=303)


@app.get('/signup',response_class=HTMLResponse)
async def signup_page(request:Request,user:User=Depends(get_current_user)):
    if user:return RedirectResponse('/workspace',status_code=303)
    return templates.TemplateResponse('signup.html',{'request':request,'values':{}})


@app.post('/signup',response_class=HTMLResponse)
async def signup_start(request:Request,db:Session=Depends(get_db)):
    from app.onboarding import WorkspaceSignup,digest_token
    from app.models import SignupEnrollment
    from app.security import generate_totp_secret
    from pydantic import ValidationError
    from sqlalchemy import func
    import secrets
    form=dict(await request.form())
    values={k:v for k,v in form.items() if k not in {'password','confirm_password'}}
    def invalid(message):
        return templates.TemplateResponse('signup.html',{'request':request,'values':values,'error':message},status_code=400)
    if form.get('password')!=form.get('confirm_password'):return invalid('Passwords do not match.')
    try:data=WorkspaceSignup.model_validate(form)
    except ValidationError as exc:
        fields=', '.join(dict.fromkeys(str(e['loc'][0]).replace('_',' ') for e in exc.errors()))
        return invalid('Please check these fields: '+fields+'. Passwords need 12+ characters, letters and numbers.')
    if db.query(User).filter(func.lower(User.email)==str(data.email).lower()).first():return invalid('This email is already registered. Sign in with your existing account.')
    if db.query(Tenant).filter(Tenant.slug==data.slug).first():return invalid('This workspace address is already in use.')
    payload=data.model_dump(mode='json');payload['email']=str(data.email).lower();payload['hashed_password']=get_password_hash(payload.pop('password'));payload['totp_secret']=seal_authenticator(generate_totp_secret())
    token=secrets.token_urlsafe(32)
    db.add(SignupEnrollment(token_hash=digest_token(token),payload=payload,expires_at=datetime.utcnow()+timedelta(minutes=15)))
    db.commit()
    response=RedirectResponse('/signup/enroll',status_code=303)
    response.set_cookie('signup_token',token,httponly=True,samesite='strict',secure=request.url.scheme=='https',max_age=900,path='/signup')
    return response


def pending_signup(request,db):
    from app.models import SignupEnrollment
    from app.onboarding import digest_token
    token=request.cookies.get('signup_token')
    pending=db.query(SignupEnrollment).filter(SignupEnrollment.token_hash==digest_token(token or '')).first()
    if not pending or pending.completed or pending.expires_at<datetime.utcnow() or pending.attempts>=5:
        raise HTTPException(400,'Enrollment expired or unavailable. Start signup again.')
    return pending


@app.get('/signup/enroll',response_class=HTMLResponse)
async def signup_enroll(request:Request,db:Session=Depends(get_db)):
    pending=pending_signup(request,db);data=pending.payload
    setup_key = open_authenticator(data['totp_secret'])
    return templates.TemplateResponse('enroll.html',{'request':request,'email':data['email'],'organization':data['organization'],
        'qr_code':generate_qr_code(get_totp_uri(setup_key,data['email'])),'setup_key':setup_key})


@app.post('/signup/enroll',response_class=HTMLResponse)
async def signup_finish(request:Request,code:str=Form(...),db:Session=Depends(get_db)):
    from sqlalchemy.exc import IntegrityError
    pending=pending_signup(request,db);data=pending.payload
    setup_key = open_authenticator(data['totp_secret'])
    if not verify_totp(setup_key,code.strip()):
        pending.attempts+=1;db.commit()
        return templates.TemplateResponse('enroll.html',{'request':request,'email':data['email'],'organization':data['organization'],
            'qr_code':generate_qr_code(get_totp_uri(setup_key,data['email'])),'setup_key':setup_key,
            'error':f'Invalid authenticator code. {max(0,5-pending.attempts)} attempts remaining.'},status_code=400)
    try:
        tenant=Tenant(id=str(uuid.uuid4()),name=data['organization'],slug=data['slug'],settings={
            'industry':data['industry'],'country':data['country'],'timezone':data['timezone'],'team_size':data['team_size'],
            'require_totp_for_transfers':True,'signup_source':'self_service','email_verified':False})
        db.add(tenant);db.flush()
        user=User(id=str(uuid.uuid4()),email=data['email'],full_name=data['full_name'],hashed_password=data['hashed_password'],role=Role.ADMIN,
            tenant_id=tenant.id,totp_secret=setup_key,totp_enabled=True,is_active=True,last_login=datetime.utcnow())
        db.add(user);db.flush()
        token=create_session_token()
        session=UserSession(id=str(uuid.uuid4()),user_id=user.id,tenant_id=tenant.id,session_token=session_digest(token),ip_address=request.client.host,
            user_agent=request.headers.get('user-agent',''),expires_at=datetime.utcnow()+timedelta(days=7))
        db.add(session);db.flush()
        pending.completed=True
        pending.payload={'email':data['email'],'completed_tenant_id':tenant.id}
        log_audit(db,tenant.id,'workspace_created',user_id=user.id,session_id=session.id,details={'slug':tenant.slug,'authenticator_enrolled':True})
    except IntegrityError:
        db.rollback();raise HTTPException(409,'Email or workspace address was registered during enrollment. Start again.')
    response=RedirectResponse('/workspace?welcome=1',status_code=303)
    response.set_cookie('session_token',token,httponly=True,samesite='lax',secure=request.url.scheme=='https',max_age=604800)
    response.delete_cookie('signup_token',path='/signup')
    return response


@app.get('/workspace',response_class=HTMLResponse)
async def workspace_page(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:return RedirectResponse('/login',status_code=303)
    return templates.TemplateResponse('workspace.html',{'request':request,'user':user,'Role':Role,
        'members':db.query(User).filter(User.tenant_id==user.tenant_id).count(),
        'welcome':request.query_params.get('welcome')=='1','saved':request.query_params.get('saved')=='1'})


@app.post('/workspace',response_class=HTMLResponse)
async def workspace_save(request:Request,user:User=Depends(require_role(Role.ADMIN)),db:Session=Depends(get_db)):
    from app.onboarding import WorkspaceSignup
    from pydantic import ValidationError
    form=dict(await request.form())
    try:
        # Reuse shared organization validation without touching existing credentials.
        data=WorkspaceSignup.model_validate({**form,'full_name':user.full_name,'email':user.email,'password':'ValidationOnly123','slug':user.tenant.slug})
    except ValidationError:raise HTTPException(400,'Invalid workspace details. Check name, industry, country, time zone and team size.')
    previous = user.tenant.settings
    settings = {**(previous or {}), 'industry': data.industry, 'country': data.country,
                'timezone': data.timezone, 'team_size': data.team_size}
    changed = db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.settings == previous).update(
        {Tenant.name: data.organization, Tenant.settings: settings}, synchronize_session=False)
    if changed != 1:
        raise HTTPException(409, 'Workspace settings changed. Reload before saving.')
    log_audit(db,user.tenant_id,'workspace_updated',user_id=user.id,resource_type='tenant',resource_id=user.tenant_id)
    return RedirectResponse('/workspace?saved=1',status_code=303)


@app.get('/api/security/status')
def session_status(request: Request, user: User = Depends(get_current_user)):
    if not user:
        raise HTTPException(401, "Session ended. Sign in again.")
    return {"state": request.state.session.status}


@app.get('/api/security/live')
async def live_security(request: Request, overview: bool = False, user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    if not user:
        raise HTTPException(401, "Not authenticated")
    from app.live_security import session_ml
    from app.models import Incident
    from app.policy import active_policy

    now = datetime.utcnow()
    query = db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id,
                                       UserSession.status == "active", UserSession.expires_at > now)
    events = db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id)
    elevated = user.role in {Role.ADMIN, Role.ANALYST, Role.OPERATOR}
    if not elevated:
        query = query.filter(UserSession.user_id == user.id)
        events = events.filter(AuditLog.user_id == user.id)
    session = request.state.session
    ml = session_ml(db, user, session, request)
    if session.status == "active" and "score_revoke" in active_policy(user.tenant):
        decision = evaluate_context(user, ml)
        if decision.action != "allow":
            transition_session(db, user, session, decision, ml)
        if session.status not in {"active", "restricted"}:
            raise HTTPException(SESSION_HTTP[session.status],
                                "Session " + session.status + ". Verify access or sign in again.")

    incidents = db.query(Incident).filter(Incident.tenant_id == user.tenant_id, Incident.status == "open").count() if elevated else None
    if overview:
        from app.overview import overview_data

        data = overview_data(db, user, query, events, now)
    else:
        data = {
            "metrics": {"active": query.count(), "elevated": query.filter(UserSession.risk_score >= 30).count()},
            "events": [{"id": e.id, "action": e.action, "decision": e.decision, "risk_score": e.risk_score,
                        "time": e.created_at.isoformat() + "Z", "session_id": e.session_id}
                       for e in events.order_by(AuditLog.created_at.desc()).limit(8)],
        }
    data["metrics"]["incidents"] = incidents
    return {"session_state": session.status, **data, "updated_at": now.isoformat() + "Z", "ml": ml}


@app.get('/api/threat-feed')
async def public_threat_feed(user:User=Depends(require_role(Role.ADMIN,Role.ANALYST,Role.OPERATOR))):
    from app.live_security import feed_cache
    return await feed_cache.get()


@app.get('/biometrics',response_class=HTMLResponse)
async def biometrics_page(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:return RedirectResponse('/login',status_code=303)
    from app.models import BiometricProfile
    profile=db.query(BiometricProfile).filter(BiometricProfile.user_id==user.id).first()
    from app.review_evidence import load_research_evidence
    return templates.TemplateResponse('biometrics.html',{'request':request,'user':user,'Role':Role,'profile':profile,'research':load_research_evidence()})


@app.post('/api/biometrics/enroll')
async def biometric_enroll(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:raise HTTPException(401,'Not authenticated')
    from app.models import BiometricProfile
    from app.live_security import summarize_features
    try:
        body=await request.json()
        if body.get('consent') is not True:raise ValueError('Explicit consent required')
        baseline=summarize_features(body)
        if baseline['counts'][0]<30 or baseline['counts'][1]<30:raise ValueError('Record at least 30 key dwell and flight samples')
    except (ValueError,TypeError,AttributeError) as exc:raise HTTPException(400,str(exc))
    profile=db.query(BiometricProfile).filter(BiometricProfile.user_id==user.id).first()
    if profile:profile.baseline=baseline;profile.enabled=True;profile.enrolled_at=datetime.utcnow()
    else:db.add(BiometricProfile(user_id=user.id,tenant_id=user.tenant_id,baseline=baseline,enabled=True))
    log_audit(db,user.tenant_id,'biometric_enrolled',user_id=user.id,session_id=request.state.session.id,details={'timing_samples':baseline['counts'][0],'consent':True})
    return {'status':'enrolled','baseline':baseline,'message':'Timing baseline saved. Typed characters are not stored.'}


@app.post('/api/biometrics/disable')
async def disable_biometrics(user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:raise HTTPException(401,'Not authenticated')
    from app.models import BiometricProfile
    profile=db.query(BiometricProfile).filter(BiometricProfile.user_id==user.id).first()
    if profile:profile.enabled=False;profile.baseline={'means':[0,0,0,0],'stds':[10,10,10,10],'counts':[0,0,0,0]}
    log_audit(db,user.tenant_id,'biometric_disabled',user_id=user.id)
    return {'status':'disabled','message':'Collection disabled and enrollment baseline cleared. Historical audit records retained.'}


@app.post('/transfer/{transfer_id}/cancel')
async def cancel_transfer(transfer_id:str,request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:raise HTTPException(401,'Not authenticated')
    record=db.query(Transfer).filter(Transfer.id==transfer_id,Transfer.user_id==user.id,Transfer.session_id==request.state.session.id,Transfer.status=='pending').first()
    if not record:raise HTTPException(409,'Transfer is unavailable or already processed')
    record.status='cancelled'
    log_audit(db,user.tenant_id,'transfer_cancelled',user_id=user.id,session_id=request.state.session.id,resource_type='transfer',resource_id=record.id)
    return RedirectResponse('/transfer',status_code=303)


from app.passkeys import router as passkey_router
app.include_router(passkey_router)

from app.enforcement_routes import router as enforcement_router
app.include_router(enforcement_router)


def recoverable_session(request, db):
    token = request.cookies.get("session_token")
    if not token:
        return None
    return db.query(UserSession).filter(
        UserSession.session_token == session_digest(token),
        UserSession.status.in_((*VERIFY_STATES, "held")),
        UserSession.expires_at > datetime.utcnow(),
    ).first()


def decline_count(db, session):
    return db.query(AuditLog).filter_by(tenant_id=session.tenant_id, session_id=session.id,
                                       action="session_verification_cancelled").count()


def recovery_context(db, session, **extra):
    from app.models import PasskeyCredential
    from app.passkeys import RP_ID

    evidence = db.query(AuditLog).filter_by(tenant_id=session.tenant_id, session_id=session.id,
                                          action="session_risk_decision").order_by(AuditLog.created_at.desc()).first()
    return {"evidence": evidence, "session_state": session.status, "cancellations": decline_count(db, session),
            "has_passkey": db.query(PasskeyCredential).filter_by(user_id=session.user_id,
                tenant_id=session.tenant_id, rp_id=RP_ID).first() is not None, **extra}


@app.get("/session/verify", response_class=HTMLResponse)
def recovery_page(request: Request, db: Session = Depends(get_db)):
    session = recoverable_session(request, db)
    if not session:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "session_verify.html", recovery_context(db, session),
                                      status_code=423 if session.status == "held" else 200)


@app.get("/api/security/recovery")
def recovery_options_for_notice(request: Request, db: Session = Depends(get_db)):
    from app.passkeys import ORIGIN

    session = recoverable_session(request, db)
    if not session or not session.user.is_active or not session.user.tenant.is_active:
        raise HTTPException(401, "Sign in again to continue")
    context = recovery_context(db, session)
    return {"state": context["session_state"], "has_passkey": context["has_passkey"],
            "passkey_origin": ORIGIN, "cancellations": context["cancellations"]}


@app.post("/session/verify/cancel")
def cancel_verification(request: Request, expected_count: int = Form(ge=0, le=2), db: Session = Depends(get_db)):
    session = recoverable_session(request, db)
    if not session:
        return RedirectResponse("/login", status_code=303)
    query = db.query(UserSession).filter(UserSession.id == session.id,
        UserSession.status.in_(VERIFY_STATES), UserSession.expires_at > datetime.utcnow())
    # Lock the eligible row before counting so two submissions cannot reuse one cancellation.
    if query.update({UserSession.risk_score: UserSession.risk_score}, synchronize_session=False) != 1:
        raise HTTPException(409, "This session is unavailable for verification")
    current = decline_count(db, session)
    if current != expected_count:
        db.rollback()
        return RedirectResponse("/session/verify", status_code=303)
    count = current + 1
    ended = count >= 3
    if ended:
        query.update({"status": "revoked", "revoked_at": datetime.utcnow(),
                      "revoked_reason": "verification_cancelled_3_times"}, synchronize_session=False)
    log_audit(db, session.tenant_id, "session_verification_cancelled", user_id=session.user_id,
              session_id=session.id, decision="revoke" if ended else None,
              details={"cancellations": count, "limit": 3, "previous_state": session.status})
    destination = "/login?notice=verification-ended" if ended else "/session/verify"
    response = JSONResponse({"cancellations": count, "ended": ended, "redirect": destination}) if (
        "application/json" in request.headers.get("accept", "")
    ) else RedirectResponse(destination, status_code=303)
    if ended:
        response.delete_cookie("session_token")
        response.delete_cookie("passkey_ceremony", path="/api/passkeys")
    return response


@app.post("/session/verify")
def recover_session(request: Request, code: str = Form(...), password: str = Form(""),
                    db: Session = Depends(get_db)):
    session = recoverable_session(request, db)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.status == "held":
        raise HTTPException(423, "An administrator must release this hold before verification")
    user = session.user
    if not user.is_active or not user.tenant.is_active:
        raise HTTPException(403, "Account unavailable")
    attempts = db.query(AuditLog).filter(
        AuditLog.tenant_id == user.tenant_id, AuditLog.session_id == session.id,
        AuditLog.action == "session_recovery_failed",
        AuditLog.created_at >= datetime.utcnow() - timedelta(minutes=5),
    ).count()
    password_verified = session.status != "paused" or verify_password(password, user.hashed_password)
    verified = attempts < 5 and password_verified and user.totp_enabled and claim_totp(db, user, code)
    if attempts >= 5 or not verified:
        if attempts < 5:
            log_audit(db, user.tenant_id, "session_recovery_failed", user_id=user.id, session_id=session.id)
        message = "Too many attempts. Try again in five minutes." if attempts >= 5 else "Verification failed."
        status = 429 if attempts >= 5 else 403
        if "application/json" in request.headers.get("accept", ""):
            return JSONResponse({"detail": message}, status_code=status)
        return templates.TemplateResponse(request, "session_verify.html", recovery_context(db, session, error=message),
                                          status_code=status)
    response = JSONResponse({"status": "recovered", "redirect": "/dashboard"}) if (
        "application/json" in request.headers.get("accept", "")
    ) else RedirectResponse("/dashboard", status_code=303)
    return rotate_recovered_session(db, request, session, response, "authenticator", expected_state=session.status)


def rotate_recovered_session(db, request, session, response, method, *, expected_state):
    user = session.user
    now = datetime.utcnow()
    changed = db.query(UserSession).filter_by(id=session.id, session_token=session.session_token,
        status=expected_state).filter(UserSession.status.in_(VERIFY_STATES), UserSession.expires_at > now).update(
        {"status": "revoked", "revoked_at": now, "revoked_reason": "verified_session_rotated"})
    if not changed:
        db.rollback()
        raise HTTPException(409, "Session already recovered or revoked")
    token = create_session_token()
    agent = request.headers.get("user-agent", "")
    successor = UserSession(id=str(uuid.uuid4()), tenant_id=user.tenant_id, user_id=user.id,
        session_token=session_digest(token), ip_address=request.client.host, user_agent=agent,
        device_fingerprint=create_device_fingerprint(request.client.host, agent),
        expires_at=session.expires_at, status="active")
    db.add(successor)
    log_audit(db, user.tenant_id, "session_recovered", user_id=user.id, session_id=session.id,
              decision="allow", details={"replacement_session": successor.id, "method": method})
    response.set_cookie("session_token", token, httponly=True, secure=request.url.scheme == "https",
                        samesite="lax", max_age=max(1, int((successor.expires_at - now).total_seconds())))
    return response


from app.website_routes import router as website_router
app.include_router(website_router)


from app.policy_routes import router as policy_router
app.include_router(policy_router)


from app.inspection import router as inspection_router
app.include_router(inspection_router)


from app.assistant import router as assistant_router
app.include_router(assistant_router)


from app.verification import router as verification_router
app.include_router(verification_router)
