"""Administration for risk thresholds, version history and workspace sessions."""

import hashlib
import json
import math
from datetime import datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.enforcement import SCENARIOS, assess_scenario
from app.main import log_audit, require_role, templates
from app.models import AuditLog, ConnectedWebsite, Role, Session as UserSession, Tenant
from app.policy import (ACTIONS, DEFAULT, MANUAL_ACTIONS, RULE_ACTIONS, RULES, configured_policy,
                        manual_transition, resolve_policy)
from app.intelligence import MODEL_DIR, load_models

router = APIRouter()
admin = require_role(Role.ADMIN)
POLICY_EVENT = "session_policy_published"
PROFILE = {"challenge": .32, "restrict": .55, "revoke": .75, "score_revoke": .95, "rules": RULE_ACTIONS}


def scope_names(db, user):
    websites = db.query(ConnectedWebsite).filter_by(tenant_id=user.tenant_id).order_by(ConnectedWebsite.name).all()
    return {"workspace": "Session Enterprise workspace", "connected": "Connected websites default",
            **{site.id: site.name for site in websites}}


def get_scope(db, user, scope):
    names = scope_names(db, user)
    if scope not in names:
        raise HTTPException(404, "Policy scope unavailable")
    return names


def revision_token(settings, scope):
    active, source = resolve_policy(settings, scope)
    state = (settings.get("policy_revision", 0), active, source, scope)
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def history(db, user, scope):
    return db.query(AuditLog).filter_by(tenant_id=user.tenant_id, resource_type="policy",
                                        resource_id=scope, action=POLICY_EVENT)


def render(request, db, user, scope, *, proposed=None, error=None, status=200, show_preview=True):
    names = get_scope(db, user, scope)
    settings = user.tenant.settings or {}
    current, source = resolve_policy(settings, scope)
    proposal = {**PROFILE, **proposed} if proposed is not None else {**PROFILE, **current,
                            "score_revoke": current.get("score_revoke", max(.95, min(1, current["revoke"] + .01)))}
    if not proposed and "restrict" not in current:
        proposal["restrict"] = round((current["challenge"] + proposal["revoke"]) / 2, 2)
    proposal["rules"] = {**RULE_ACTIONS, **proposal["rules"]}
    if not proposed and "score_revoke" not in current:
        proposal["revoke"] = min(.99, current["revoke"])
    scenarios = [(assess_scenario(key, current), assess_scenario(key, {**proposed, "version": current["version"] + 1}))
                 for key in SCENARIOS] if proposed and show_preview else []
    impact = None
    if scenarios:
        from app.policy_validation import compare_policies

        impact = compare_policies("shifted", [("Currently enforced", current, True), ("Draft", proposed, True)])
    research_available = (MODEL_DIR / "triage-v4.joblib").exists()
    research_model = load_models("4.0.0")["metadata"] if research_available else None
    return templates.TemplateResponse(request, "policies.html", {
        "user": user, "Role": Role, "scope": scope, "names": names, "source": source, "current": current,
        "proposal": proposal, "preview": scenarios, "impact": impact, "error": error, "revision": revision_token(settings, scope),
        "rules": RULES, "actions": ACTIONS, "preset": PROFILE, "defaults": RULE_ACTIONS,
        "history": history(db, user, scope).order_by(AuditLog.created_at.desc()).limit(20).all(),
        "research_threshold": math.ceil(research_model["threshold"] * 100) if research_model else None,
    }, status_code=status)


@router.get("/policies")
def policy_page(request: Request, scope: str = "workspace", user=Depends(admin), db: Session = Depends(get_db)):
    return render(request, db, user, scope)


def publish(db, user, scope, revision, config, reason):
    raw = user.tenant.settings
    settings = raw or {}
    if revision_token(settings, scope) != revision:
        raise HTTPException(409, "Policy changed. Review the latest version before publishing.")
    prior = configured_policy(settings, scope)
    current, source = resolve_policy(settings, scope)
    workspace, _ = resolve_policy(settings, "workspace")
    version = max(settings.get("policy_revision", 0), current["version"], workspace["version"]) + 1
    target = dict(config, version=version) if config is not None else None
    changed = {**settings, "policy_revision": version}
    if scope in {"workspace", "connected"}:
        key = "adaptive_policy" if scope == "workspace" else "connected_policy"
        if target is None:
            changed.pop(key, None)
        else:
            changed[key] = target
    else:
        sites = dict(settings.get("website_policies") or {})
        if target is None:
            sites.pop(scope, None)
        else:
            sites[scope] = target
        changed["website_policies"] = sites
    # SQL compares the settings row so concurrent edits across scopes cannot overwrite one another.
    if db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.settings == raw).update(
        {Tenant.settings: changed}, synchronize_session=False
    ) != 1:
        raise HTTPException(409, "Workspace settings changed. Reload before publishing.")
    effective, effective_source = resolve_policy(changed, scope)
    log_audit(db, user.tenant_id, POLICY_EVENT, user_id=user.id, resource_type="policy", resource_id=scope,
              details={"revision": version, "reason": reason, "previous_config": prior, "previous": current,
                       "previous_source": source, "published_config": target,
                       "effective": effective, "effective_source": effective_source})
    return RedirectResponse("/policies?scope=" + scope, status_code=303)


@router.post("/policies")
def edit_policy(request: Request, scope: str = Form(...), revision: str = Form(...), operation: str = Form(...),
                challenge: int = Form(...), pause: int = Form(...), revoke: int = Form(...),
                relocation: str = Form(...), multi_signal: str = Form(...), ip_change: str = Form(...),
                device_change: str = Form("score"), user_agent_change: str = Form("step_up"),
                restrict: int | None = Form(None),
                ml_mode: str = Form("observe"), ml_threshold: int = Form(85, ge=80, le=99),
                scoring_mode: str = Form("classic"),
                user=Depends(admin), db: Session = Depends(get_db)):
    get_scope(db, user, scope)
    if revision_token(user.tenant.settings or {}, scope) != revision:
        raise HTTPException(409, "Policy changed. Review the latest version before editing.")
    rules = {"relocation": relocation, "multi_signal": multi_signal,
             "ip_change": ip_change, "device_change": device_change, "user_agent_change": user_agent_change}
    config = {"challenge": challenge / 100, "revoke": pause / 100, "score_revoke": revoke / 100, "rules": rules}
    if scoring_mode == "research":
        if not (MODEL_DIR / "triage-v4.joblib").exists():
            raise HTTPException(409, "Train the research candidate before selecting this scoring mode")
        config.update(score_method="model", risk_model="4.0.0")
    if restrict is not None:
        config["restrict"] = restrict / 100
    if ml_mode == "step_up":
        config["ml_step_up"] = ml_threshold / 100
    if (not 5 <= challenge < pause < revoke <= 100
        or (restrict is not None and not challenge < restrict < pause)
        or ml_mode not in {"observe", "step_up"}
        or scoring_mode not in {"classic", "research"}
        or any(action not in ACTIONS for action in rules.values())):
        return render(request, db, user, scope, proposed={**PROFILE, **config}, show_preview=False,
                      error="Set Step-up < Restrict < Pause < Revoke from 5 to 100 and choose an action for every rule.", status=422)
    if operation == "preview":
        return render(request, db, user, scope, proposed=config)
    if operation != "publish":
        raise HTTPException(400, "Unknown policy action")
    return publish(db, user, scope, revision, config, "Policy published")


@router.post("/policies/inherit")
def inherit_policy(scope: str = Form(...), revision: str = Form(...), user=Depends(admin), db: Session = Depends(get_db)):
    get_scope(db, user, scope)
    return publish(db, user, scope, revision, DEFAULT if scope == "workspace" else None,
                   "Default restored" if scope == "workspace" else "Inheritance restored")


@router.post("/policies/rollback")
def rollback_policy(scope: str = Form(...), revision: str = Form(...), change_id: str = Form(...),
                    user=Depends(admin), db: Session = Depends(get_db)):
    get_scope(db, user, scope)
    change = history(db, user, scope).filter_by(id=change_id).first()
    if not change:
        raise HTTPException(404, "Policy revision unavailable")
    previous = change.details["previous_config"]
    if scope == "workspace" and previous is None:
        previous = DEFAULT
    return publish(db, user, scope, revision, previous, f"Restored policy before change {change.details['revision']}")


@router.get("/policies/sessions")
def workspace_sessions(request: Request, user=Depends(admin), db: Session = Depends(get_db)):
    sessions = db.query(UserSession).filter(UserSession.tenant_id == user.tenant_id,
                                            UserSession.expires_at > datetime.utcnow()).order_by(
        UserSession.last_activity.desc()).limit(100).all()
    return templates.TemplateResponse(request, "policy_sessions.html", {
        "user": user, "Role": Role, "sessions": sessions, "own_session": request.state.session.id,
    })


@router.post("/policies/sessions/{session_id}/{action}")
def control_workspace_session(session_id: str, action: str, request: Request,
                              note: str = Form("", max_length=200), user=Depends(admin), db: Session = Depends(get_db)):
    session = db.query(UserSession).filter_by(tenant_id=user.tenant_id, id=session_id).first()
    if not session or action not in MANUAL_ACTIONS:
        raise HTTPException(404, "Session action unavailable")
    if session.id == request.state.session.id:
        raise HTTPException(409, "Use a separate admin session to apply containment to this session")
    now = datetime.utcnow()
    prior = session.status
    target = manual_transition(prior, action)
    if target is None or session.expires_at <= now:
        raise HTTPException(409, "Action is unavailable for this session state")
    values = {"status": target, "totp_verified": False}
    if target == "revoked":
        values.update(revoked_at=now, revoked_reason="admin_action")
    updated = db.query(UserSession).filter_by(id=session.id, status=prior, tenant_id=user.tenant_id).filter(
        UserSession.expires_at > now).update(values)
    if not updated:
        raise HTTPException(409, "Session changed. Refresh before continuing.")
    rule, reason = MANUAL_ACTIONS[action]
    log_audit(db, user.tenant_id, "workspace_admin_session_" + action, user_id=user.id, session_id=session.id,
              decision=action, details={"rule": rule, "reason": reason, "note": note.strip(), "before": prior, "after": target})
    return RedirectResponse("/policies/sessions", status_code=303)
