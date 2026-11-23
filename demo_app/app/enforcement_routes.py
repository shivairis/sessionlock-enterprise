import uuid
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse
from sqlalchemy.orm import Session
from app.database import get_db
from app.enforcement import SCENARIOS, assess_scenario
from app.intelligence import load_models
from app.main import log_audit, require_role, templates
from app.models import AuditLog, EnforcementReplay, Incident, Role, Session as UserSession
from app.policy import OUTCOME_STATE, SESSION_HTTP, VERIFY_STATES, active_policy
from app.security import verify_password, verify_totp

router = APIRouter()
analyst = require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR)
admin = require_role(Role.ADMIN)

def recent_runs(db, user):
    return db.query(EnforcementReplay).filter_by(tenant_id=user.tenant_id).order_by(EnforcementReplay.created_at.desc()).limit(20).all()

def get_run(db, user, run_id):
    run = db.query(EnforcementReplay).filter_by(id=run_id, tenant_id=user.tenant_id).first()
    if not run:
        raise HTTPException(404, "Replay not found")
    return run

def context(request, user, db, **extra):
    runs = recent_runs(db, user)
    model = load_models()["metadata"]
    drift = [
        {"feature": feature.replace("_", " "), "reference": round(mean, 3),
         "observed": round(sum(run.evidence["signals"][feature] for run in runs) / len(runs), 3)}
        for feature, mean in model.get("reference_means", {}).items()
    ] if runs else []
    return dict(request=request, user=user, Role=Role, scenarios=SCENARIOS,
                runs=runs, policy=active_policy(user.tenant), model=model, drift=drift, **extra)


@router.get("/enforcement")
def lab(request: Request, run: str = "", user=Depends(analyst), db: Session = Depends(get_db)):
    selected = get_run(db, user, run) if run else None
    events = db.query(AuditLog).filter_by(tenant_id=user.tenant_id, resource_type="replay", resource_id=run).order_by(AuditLog.created_at).all() if selected else []
    return templates.TemplateResponse(request, "enforcement.html", context(request, user, db, selected=selected, events=events))

@router.post("/enforcement/replay")
def replay(scenario: str = Form(...), user=Depends(analyst), db: Session = Depends(get_db)):
    if scenario not in SCENARIOS:
        raise HTTPException(400, "Unknown replay scenario")
    run = record_replay(db, user, scenario)
    return RedirectResponse("/enforcement?run=" + run.id, status_code=303)

def record_replay(db, user, scenario):
    evidence = assess_scenario(scenario, active_policy(user.tenant))
    status = OUTCOME_STATE[evidence["action"]]
    run = EnforcementReplay(id=str(uuid.uuid4()), tenant_id=user.tenant_id, user_id=user.id,
                            scenario=scenario, status=status, evidence=evidence)
    db.add(run)
    log_audit(db, user.tenant_id, "replay_policy_applied", user_id=user.id, resource_type="replay",
              resource_id=run.id, risk_score=round(evidence["score"]*100),
              decision=evidence["action"], details=evidence)
    return run

def record_probe(db, user, run):
    status = SESSION_HTTP[run.status]
    result = {"http_status": status, "access": "allowed" if status == 200 else "blocked", "state": run.status}
    log_audit(db, user.tenant_id, "replay_protected_request", user_id=user.id, resource_type="replay",
              resource_id=run.id, decision=result["access"], details=result)
    return result

@router.post("/enforcement/{run_id}/probe")
def probe(run_id: str, user=Depends(analyst), db: Session = Depends(get_db)):
    result = record_probe(db, user, get_run(db, user, run_id))
    return JSONResponse(result, status_code=result["http_status"])


@router.post("/enforcement/{run_id}/verify")
def unlock(run_id: str, code: str = Form(...), password: str = Form(""),
           user=Depends(analyst), db: Session = Depends(get_db)):
    run = get_run(db, user, run_id)
    if run.status not in VERIFY_STATES:
        raise HTTPException(409, "Replay is no longer awaiting verification")
    if run.user_id != user.id or not user.totp_secret or not verify_totp(user.totp_secret, code):
        raise HTTPException(403, "A current authenticator code from the replay owner is required")
    if run.status == "paused" and not verify_password(password, user.hashed_password):
        raise HTTPException(403, "The replay owner's password is required to resume a paused session")
    previous = run.status
    changed = db.query(EnforcementReplay).filter_by(id=run.id, status=previous).update({"status": "active"})
    if changed != 1:
        raise HTTPException(409, "Replay is no longer awaiting verification")
    log_audit(db, user.tenant_id, "replay_challenge_verified", user_id=user.id, resource_type="replay",
              resource_id=run.id, decision="allow", details={"previous_state": previous})
    return RedirectResponse("/enforcement?run=" + run.id, status_code=303)


def candidate(policy, challenge, revoke):
    if "score_revoke" in policy:
        raise HTTPException(409, "Use Policy studio to edit the published policy")
    if not 0.05 <= challenge < revoke <= 1 or revoke < 0.65:
        raise HTTPException(400, "Thresholds must satisfy 0.05 ≤ challenge < pause ≤ 1, with pause at least 0.65")
    return {"version": policy["version"] + 1, "challenge": challenge, "revoke": revoke}

@router.post("/enforcement/simulate")
def simulate(request: Request, challenge: float = Form(...), revoke: float = Form(...),
             user=Depends(admin), db: Session = Depends(get_db)):
    current = active_policy(user.tenant)
    proposed = candidate(current, challenge, revoke)
    rows = [(assess_scenario(key, current), assess_scenario(key, proposed)) for key in SCENARIOS]
    return templates.TemplateResponse(request, "enforcement.html", context(request, user, db, comparison=rows, proposed=proposed))

@router.post("/enforcement/activate")
def activate(challenge: float = Form(...), revoke: float = Form(...), version: int = Form(...),
             user=Depends(admin), db: Session = Depends(get_db)):
    current = active_policy(user.tenant)
    if version != current["version"]:
        raise HTTPException(409, "Policy changed. Compare again before applying.")
    proposed = candidate(current, challenge, revoke)
    settings = user.tenant.settings or {}
    from app.models import Tenant
    changed = db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.settings == settings).update(
        {Tenant.settings: {**settings, "adaptive_policy": proposed}}, synchronize_session=False)
    if changed != 1:
        raise HTTPException(409, "Workspace settings changed. Compare again.")
    log_audit(db, user.tenant_id, "adaptive_policy_activated", user_id=user.id,
              resource_type="policy", details={"previous": current, "active": proposed})
    return RedirectResponse("/enforcement", status_code=303)

@router.get("/enforcement/{run_id}/evidence")
def replay_evidence(run_id: str, user=Depends(analyst), db: Session = Depends(get_db)):
    run = get_run(db, user, run_id)
    return evidence_file(db, user, run.id, "replay", {"scenario": run.evidence, "current_state": run.status})

def evidence_events(db, user, resource_id, kind, session_id=None, replay_id=None):
    from sqlalchemy import or_
    query = db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id)
    match = (AuditLog.resource_type == kind) & (AuditLog.resource_id == resource_id)
    if session_id:
        match = or_(match, AuditLog.session_id == session_id)
    if replay_id:
        match = or_(match, (AuditLog.resource_type == "replay") & (AuditLog.resource_id == replay_id))
    return query.filter(match).order_by(AuditLog.created_at, AuditLog.id).all()

def evidence_file(db, user, resource_id, kind, overview, session_id=None, replay_id=None):
    events = evidence_events(db, user, resource_id, kind, session_id, replay_id)
    payload = {"id": resource_id, "type": kind, **overview, "timeline": [
        {"id": e.id, "time_utc": e.created_at.isoformat()+"Z", "action": e.action, "decision": e.decision,
         "risk": e.risk_score, "details": e.details, "previous_hash": e.previous_hash, "hash": e.current_hash} for e in events]}
    return JSONResponse(payload, headers={"Content-Disposition": f'attachment; filename="{kind}-{resource_id}.json"'})

@router.get("/incidents/{case_id}/evidence")
def incident_evidence(case_id: str, user=Depends(analyst), db: Session = Depends(get_db)):
    case = db.query(Incident).filter_by(id=case_id, tenant_id=user.tenant_id).first()
    if not case:
        raise HTTPException(404, "Incident not found")
    return evidence_file(db, user, case.id, "incident",
                         {"title": case.title, "status": case.status, "notes": case.notes}, case.session_id,
                         linked_replay(db, user, case.id))

def linked_replay(db, user, case_id):
    event = db.query(AuditLog).filter_by(tenant_id=user.tenant_id, resource_type="incident",
                                        resource_id=case_id, action="incident_created").first()
    return (event.details or {}).get("replay_id") if event else None

@router.get("/incidents/{case_id}/timeline")
def incident_timeline(case_id: str, request: Request, user=Depends(analyst), db: Session = Depends(get_db)):
    case = db.query(Incident).filter_by(id=case_id, tenant_id=user.tenant_id).first()
    if not case:
        raise HTTPException(404, "Incident not found")
    replay_id = linked_replay(db, user, case.id)
    return templates.TemplateResponse(request, "incident_timeline.html", dict(
        request=request, user=user, Role=Role, case=case, replay_id=replay_id,
        events=evidence_events(db, user, case.id, "incident", case.session_id, replay_id)))

@router.post("/sessions/{session_id}/incident")
def create_session_incident(session_id: str, user=Depends(analyst), db: Session = Depends(get_db)):
    session = db.query(UserSession).filter_by(id=session_id, tenant_id=user.tenant_id).first()
    if not session:
        raise HTTPException(404, "Session not found")
    case = Incident(id=str(uuid.uuid4()), tenant_id=user.tenant_id, session_id=session.id,
                    title="Session investigation · " + session.id[:8], severity="high",
                    assignee=user.full_name, notes="Linked to session " + session.id)
    db.add(case)
    log_audit(db, user.tenant_id, "incident_created", user_id=user.id, resource_type="incident",
              resource_id=case.id, session_id=session.id, details={"session_id": session.id})
    return RedirectResponse("/incidents/" + case.id + "/timeline", status_code=303)

@router.post("/enforcement/{run_id}/incident")
def create_replay_incident(run_id: str, user=Depends(analyst), db: Session = Depends(get_db)):
    run = get_run(db, user, run_id)
    case = Incident(id=str(uuid.uuid4()), tenant_id=user.tenant_id, title="Replay · " + run.evidence["name"],
                    severity="high" if run.status == "revoked" else "medium",
                    assignee=user.full_name, notes="Synthetic replay " + run.id)
    db.add(case)
    log_audit(db, user.tenant_id, "incident_created", user_id=user.id, resource_type="incident",
              resource_id=case.id, details={"replay_id": run.id, "evidence": run.evidence})
    return RedirectResponse("/incidents/" + case.id + "/timeline", status_code=303)
