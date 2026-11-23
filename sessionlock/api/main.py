"""FastAPI application with OpenAPI documentation."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, Request, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from sessionlock.core import RiskEngine, ResponseEngine, SessionManager, BiometricsProcessor, BiometricFeatures
from sessionlock.threat_intel import ThreatIntelAggregator
from sessionlock.tenant import TenantIsolation, RBACManager, AuditLog
from sessionlock.ml.behavioral_profiler import BehavioralProfiler, BehavioralProfileStore


# Global engine instances (initialized on startup)
risk_engine: RiskEngine = None
response_engine: ResponseEngine = None
session_manager: SessionManager = None
biometrics_processor: BiometricsProcessor = None
threat_intel: ThreatIntelAggregator = None
tenant_isolation: TenantIsolation = None
rbac_manager: RBACManager = None
audit_log: AuditLog = None
behavioral_profiler: BehavioralProfiler = None
profile_store: BehavioralProfileStore = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: initialize on startup, cleanup on shutdown."""
    global risk_engine, response_engine, session_manager, biometrics_processor
    global threat_intel, tenant_isolation, rbac_manager, audit_log
    global behavioral_profiler, profile_store
    
    # Ensure instance directory exists
    import os
    os.makedirs("instance", exist_ok=True)
    
    # Initialize components
    behavioral_profiler = BehavioralProfiler()
    profile_store = BehavioralProfileStore("instance/behavioral_profiles.db")
    
    # Real reputation providers are opt-in through environment keys. Simulated
    # results never appear silently: MockProvider must be requested explicitly
    # with SESSIONLOCK_ALLOW_MOCK_INTEL=1 and every mock hit is labelled is_mock.
    from sessionlock.threat_intel.providers import (
        AbuseIPDBProvider,
        AlienVaultOTXProvider,
        CrowdSecProvider,
        LocalBlocklistProvider,
    )
    providers = []
    if os.environ.get("ABUSEIPDB_API_KEY"):
        providers.append(AbuseIPDBProvider(os.environ["ABUSEIPDB_API_KEY"]))
    if os.environ.get("CROWDSEC_API_KEY"):
        providers.append(CrowdSecProvider(os.environ["CROWDSEC_API_KEY"]))
    if os.environ.get("ALIENVAULT_API_KEY"):
        providers.append(AlienVaultOTXProvider(os.environ["ALIENVAULT_API_KEY"]))
    providers.append(LocalBlocklistProvider(
        os.environ.get("SESSIONLOCK_BLOCKLIST", "instance/blocklist.json")))
    threat_intel = ThreatIntelAggregator(
        providers=providers,
        enable_mock=os.environ.get("SESSIONLOCK_ALLOW_MOCK_INTEL") == "1",
    )
    risk_engine = RiskEngine(
        behavioral_profiler=behavioral_profiler,
        threat_intel=threat_intel,
        enable_biometrics=True,
        enable_threat_intel=True,
    )
    
    response_engine = ResponseEngine(
        step_up_threshold=0.3,
        revoke_threshold=0.7,
        alert_webhooks=["http://localhost:8000/webhooks/alert"],
    )
    
    session_manager = SessionManager()
    biometrics_processor = BiometricsProcessor()
    
    tenant_isolation = TenantIsolation("instance/tenant.db")
    rbac_manager = RBACManager()
    audit_log = AuditLog("instance/audit.db")
    
    # Create default tenant
    tenant_isolation.create_tenant("default", "Default Tenant", "test-key-123")
    rbac_manager.add_user("admin", "default", ["admin"], "admin@example.com", "Admin User")
    
    yield
    
    # Cleanup
    pass


app = FastAPI(
    title="SessionLock Enterprise API",
    description="Continuous session risk scoring with behavioral biometrics, threat intelligence, and ML anomaly detection",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def api_key_guard(request, call_next):
    import os
    from .auth import accepts_risk_key

    if not request.url.path.startswith("/api/"):
        return await call_next(request)
    key = os.getenv("SESSIONLOCK_API_KEY")
    if not key:
        return JSONResponse({"detail": "Risk API credentials are not configured"}, status_code=503)
    authorization = request.headers.get("authorization", "")
    if not authorization.startswith("Bearer "):
        return JSONResponse({"detail": "Invalid API key"}, status_code=401)
    tenants = request.query_params.getlist("tenant_id")
    segments = request.url.path.split("/")
    if segments[1:4] == ["api", "v1", "tenants"] and len(segments) > 4 and segments[4]:
        tenants.append(segments[4])
    if request.method in {"POST", "PUT", "PATCH"} and "application/json" in request.headers.get("content-type", ""):
        try:
            body = await request.json()
        except (ValueError, TypeError):
            body = None
        if isinstance(body, dict) and "tenant_id" in body:
            tenants.append(body["tenant_id"])
    if any(not isinstance(tenant, str) or not 1 <= len(tenant) <= 128 for tenant in tenants):
        return JSONResponse({"detail": "Invalid tenant"}, status_code=400)
    if len(set(tenants)) > 1:
        return JSONResponse({"detail": "Tenant declarations conflict"}, status_code=403)
    tenant_id = tenants[0] if tenants else "default"
    if not accepts_risk_key(key, tenant_id, authorization):
        return JSONResponse({"detail": "Invalid API key for this tenant"}, status_code=401)
    request.state.tenant_id = tenant_id
    return await call_next(request)


# Request/Response models
class ContextRequest(BaseModel):
    user_id: str
    tenant_id: str = "default"
    session_id: str
    ip: str
    asn: str = ""
    country: str = ""
    user_agent: str = ""
    tls_channel: str = ""
    sensitivity: str = "low"
    action: str = ""
    biometrics: dict = Field(default_factory=dict)
    metadata: dict = Field(default_factory=dict)


class BiometricsRequest(BaseModel):
    user_id: str
    tenant_id: str = "default"
    session_id: str
    keystrokes: list = Field(default_factory=list)
    mouse: list = Field(default_factory=list)
    touch: list = Field(default_factory=list)


class RiskResponse(BaseModel):
    action: str
    risk_score: dict
    reason: str
    requires_totp: bool
    session_id: str


class HealthResponse(BaseModel):
    status: str
    version: str
    components: dict


# Authentication is performed by the middleware. Body endpoints also compare
# their parsed tenant so a model default cannot select a different workspace.
async def verify_tenant(request: Request) -> str:
    tenant_id = getattr(request.state, "tenant_id", None)
    if tenant_id is None:
        raise HTTPException(status_code=401, detail="Tenant authentication required")
    return tenant_id


# Routes
@app.get("/health", response_model=HealthResponse)
async def health_check():
    intel = threat_intel.describe() if threat_intel else {"mode": "unavailable", "providers": []}
    return HealthResponse(
        status="healthy",
        version="1.0.0",
        components={
            "risk_engine": "ok",
            "threat_intel": ":".join([intel["mode"], "|".join(intel["providers"])]).rstrip(":"),
            "behavioral_profiler": "ok",
            "session_manager": "ok",
            "biometrics": "ok",
            "tenant_isolation": "ok",
            "audit_log": "ok",
        },
    )


@app.get("/api/v1/threat/status")
async def threat_status():
    """Report which intelligence providers are configured, without secrets."""
    if not threat_intel:
        return {"mode": "unavailable", "providers": [], "cache_seconds": 0}
    return threat_intel.describe()


@app.post("/api/v1/risk/assess", response_model=RiskResponse)
async def assess_risk(
    request: ContextRequest,
    authenticated_tenant: str = Depends(verify_tenant),
):
    """Assess risk for a session context."""
    if request.tenant_id != authenticated_tenant:
        raise HTTPException(403, "Tenant ownership mismatch")
    
    # Get or create session
    session = session_manager.get_session(request.session_id)
    if not session:
        session = session_manager.create_session(
            request.session_id, request.user_id, request.tenant_id,
            request.model_dump(),
        )
    elif session.user_id != request.user_id or session.tenant_id != request.tenant_id:
        raise HTTPException(403, "Session ownership mismatch")
    else:
        session_manager.update_context(request.session_id, request.model_dump())
    
    account_key = f"{request.tenant_id}:{request.user_id}"
    # Process biometrics if provided
    biometric_features = session.biometric_features or None
    if request.biometrics:
        keystrokes = request.biometrics.get("keystrokes", [])
        mouse = request.biometrics.get("mouse", [])
        touch = request.biometrics.get("touch", [])
        for ks in keystrokes:
            biometrics_processor.process_keystroke(account_key, ks)
        for ms in mouse:
            biometrics_processor.process_mouse(account_key, ms)
        for ts in touch:
            biometrics_processor.process_touch(account_key, ts)
        biometric_features = biometrics_processor.get_features(account_key).to_dict()
        session_manager.record_biometrics(request.session_id, biometric_features)
    
    # Scope learned profiles to a tenant, including users sharing an identifier.
    context = request.model_dump()
    risk_score = await risk_engine.assess_risk(
        user_id=account_key,
        context=context,
        biometric_features=biometric_features,
    )
    
    if account_key not in risk_engine.user_baselines:
        risk_engine.learn_baseline(account_key, context)

    # Make decision
    decision = response_engine.decide(risk_score)
    
    if session.revoked:
        from sessionlock.core.response_engine import ResponseDecision, ResponseAction
        decision = ResponseDecision(ResponseAction.REVOKE, risk_score, "Session revoked")

    # Record
    session_manager.record_decision(
        request.session_id, decision.action.value, risk_score.to_dict(), request.sensitivity
    )
    
    # Audit log
    audit_log.append(
        tenant_id=request.tenant_id,
        event_type="risk_assessment",
        actor_id=request.user_id,
        resource_type="session",
        resource_id=request.session_id,
        data={
            "action": decision.action.value,
            "risk_score": risk_score.combined_score,
            "requires_totp": decision.requires_totp,
        },
    )
    
    return RiskResponse(
        action=decision.action.value,
        risk_score=risk_score.to_dict(),
        reason=decision.reason,
        requires_totp=decision.requires_totp,
        session_id=request.session_id,
    )


@app.post("/api/v1/sessions/{session_id}/verify")
async def verify_step_up(
    session_id: str,
    user_id: str,
    tenant_id: str = "default",
    totp_code: str = "",
    _: str = Depends(verify_tenant),
):
    """Verify step-up challenge (TOTP)."""
    session = session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    if session.tenant_id != tenant_id or session.user_id != user_id:
        raise HTTPException(status_code=404, detail="Session not found")

    # TOTP secrets belong to the authenticating application. Never accept an
    # arbitrary code here as evidence of identity.
    raise HTTPException(501, "Verify TOTP in the identity application; this API does not hold user TOTP secrets.")


@app.get("/api/v1/sessions/{session_id}")
async def get_session(session_id: str, tenant_id: str = "default", _: str = Depends(verify_tenant)):
    session = session_manager.get_session(session_id)
    if not session or session.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Session not found")
    return session.to_dict()


@app.get("/api/v1/tenants/{tenant_id}/audit")
async def get_audit_log(
    tenant_id: str,
    limit: int = 100,
    actor_id: str = None,
    _: str = Depends(verify_tenant),
):
    events = audit_log.get_events(tenant_id, actor_id=actor_id, limit=limit)
    return [e.to_dict() for e in events]


@app.post("/api/v1/biometrics/collect")
async def collect_biometrics(request: BiometricsRequest, authenticated_tenant: str = Depends(verify_tenant)):
    """Collect biometric events from frontend."""
    if request.tenant_id != authenticated_tenant:
        raise HTTPException(403, "Tenant ownership mismatch")
    session = session_manager.get_session(request.session_id)
    if session and (session.user_id != request.user_id or session.tenant_id != request.tenant_id):
        raise HTTPException(403, "Session ownership mismatch")
    if not session:
        session = session_manager.create_session(request.session_id, request.user_id, request.tenant_id, {})
    account_key = f"{request.tenant_id}:{request.user_id}"
    features = biometrics_processor.get_features(account_key)
    for ks in request.keystrokes:
        features = biometrics_processor.process_keystroke(account_key, ks)
    for ms in request.mouse:
        features = biometrics_processor.process_mouse(account_key, ms)
    for ts in request.touch:
        features = biometrics_processor.process_touch(account_key, ts)

    session_manager.record_biometrics(request.session_id, features.to_dict())
    
    return {"status": "collected", "features": features.to_dict()}


# Include router for additional routes
from .routes import router
app.include_router(router, prefix="/api/v1")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
