"""Session inspection and a tenant-scoped review flow for the local demo."""

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.enforcement import SCENARIOS, assess_scenario
from app.live_security import session_ml
from app.main import evaluate_context, require_role, templates, transition_session
from app.models import AuditLog, RequestObservation, Role
from app.policy import active_policy
from app.security import create_device_fingerprint

router = APIRouter()
reviewer = require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR)
# Synthetic contexts are applied only to the signed-in reviewer's session in this local demo tenant.
DEMO_SIGNALS = {
    "user_agent": ("Browser override", "Simulate a different browser user agent on the same network."),
    "drift": ("Behavioral drift", "Simulate strongly changed behavior on the existing network."),
    "network": ("IP address change", "Simulate a new address within the same country and network provider."),
    "relocation": ("VPN exit relocation", "Simulate a VPN exit that changes the IP address, country, and ASN."),
}


def _browser_label(user_agent: str) -> str:
    ua = user_agent or ""
    browser = "Other browser"
    for name, token in (("Edge", "Edg/"), ("Chrome", "Chrome/"), ("Firefox", "Firefox/"), ("Safari", "Safari/")):
        if token in ua:
            browser = name
            break
    system = "Unknown OS"
    for name, token in (("Windows", "Windows"), ("Android", "Android"), ("iOS", "iPhone"), ("macOS", "Macintosh"), ("Linux", "Linux")):
        if token in ua:
            system = name
            break
    return f"{browser} · {system}"


def _reading(state: str) -> str:
    return {
        "match": "Match",
        "changed": "Changed",
        "calm": "Calm",
        "elevated": "Elevated",
        "burst": "Burst",
        "ok": "In window",
        "outside": "Outside",
        "strong": "Strong",
        "basic": "Basic",
        "unavailable": "Unavailable",
        "demo": "Demo only",
    }.get(state, state.title())


def _signal_rows(session, request, ml: dict, now: datetime) -> list[dict]:
    network = ml["network_context"]
    observed_ip = request.client.host or "Unknown"
    observed_ua = request.headers.get("user-agent", "")
    observed_fp = create_device_fingerprint(observed_ip, observed_ua)
    baseline_fp = session.device_fingerprint or ""
    cadence = int(ml["signals"].get("requests_per_minute", 0))
    behavior = ml["biometric_deviation"]
    age_minutes = max(0, int((now - session.created_at).total_seconds() // 60))
    scheme = request.url.scheme

    def row(key, label, detail, baseline, observed, state):
        return {
            "key": key,
            "label": label,
            "detail": detail,
            "baseline": baseline,
            "observed": observed,
            "state": state,
            "reading": _reading(state),
        }

    ip_state = "changed" if session.ip_address != observed_ip else "match"
    country_state = "unavailable" if not (network["baseline_country"] and network["observed_country"]) else (
        "changed" if network["country_changed"] else "match"
    )
    asn_state = "unavailable" if not (network["baseline_asn"] and network["observed_asn"]) else (
        "changed" if network["asn_changed"] else "match"
    )
    fingerprint_state = "unavailable" if not baseline_fp else ("changed" if baseline_fp != observed_fp else "match")
    cadence_state = "burst" if cadence >= 120 else "elevated" if cadence >= 85 else "calm"
    window = ml["activity_window"]
    hour_state = "outside" if window["outside"] else "ok"

    rows = [
        row("ip", "IP address", "Network origin", session.ip_address, observed_ip, ip_state),
        row("country", "Country", "IP geolocation", network["baseline_country"] or "Unavailable", network["observed_country"] or "Unavailable", country_state),
        row("asn", "Network provider", "Autonomous system", network["baseline_asn"] or "Unavailable", network["observed_asn"] or "Unavailable", asn_state),
        row("browser", "Browser", "User agent", _browser_label(session.user_agent), _browser_label(observed_ua), "changed" if session.user_agent != observed_ua else "match"),
        row("fingerprint", "Session fingerprint", "SHA-256 of IP + browser", baseline_fp[:12] or "Unavailable", observed_fp[:12] or "Unavailable", fingerprint_state),
        row("cadence", "Request cadence", "Requests in the last minute", "≤ 85/min expected", f"{cadence}/min", cadence_state),
        row("behavior", "Behavioral drift", "Recent timing compared with enrollment", "Enrolled timing profile",
            f"{behavior:.0%} deviation" if behavior is not None else "No recent sample",
            "changed" if behavior is not None and behavior >= .6 else "match" if behavior is not None else "unavailable"),
        row("hour", "Activity window", "Workspace local time", window["window"] + " " + window["timezone"],
            window["local_time"] + " " + window["timezone"], hour_state),
        row("age", "Session age", "Since sign-in", "0 min", f"{age_minutes} min", "match"),
        row("auth", "Authenticator enrollment", "Account configuration", "Account security settings",
            "Enrolled" if session.user.totp_enabled else "Unavailable", "ok" if session.user.totp_enabled else "unavailable"),
    ]
    if scheme == "https":
        rows.append(row("transport", "Transport", "Encryption in transit", "TLS expected", "HTTPS", "match"))
    else:
        rows.append(row("transport", "Transport", "Encryption in transit", "TLS expected", "HTTP (local demo)", "demo"))
    return rows


def _cadence_history(db: Session, session, now: datetime, bucket_seconds: int = 15, buckets: int = 12) -> list[int]:
    window = now - timedelta(seconds=bucket_seconds * buckets)
    stamps = (
        db.query(RequestObservation.recorded_at)
        .filter(RequestObservation.session_id == session.id, RequestObservation.recorded_at >= window)
        .all()
    )
    counts = [0] * buckets
    for (stamp,) in stamps:
        index = int((stamp - window).total_seconds() // bucket_seconds)
        if 0 <= index < buckets:
            counts[index] += 1
    return counts


def _inspection_snapshot(db: Session, user, session, request) -> dict:
    now = datetime.utcnow()
    ml = session_ml(db, user, session, request)
    decision = evaluate_context(user, ml)
    policy = active_policy(user.tenant)
    cadence = int(ml["signals"].get("requests_per_minute", 0))
    return {
        "updated_at": now.isoformat(timespec="seconds") + "Z",
        "session": {
            "id": session.id,
            "age_minutes": max(0, int((now - session.created_at).total_seconds() // 60)),
            "expires_minutes": max(0, int((session.expires_at - now).total_seconds() // 60)),
        },
        "risk": {
            "score": round(decision.score * 100),
            "action": decision.action,
            "reason": decision.reason,
            "rule": decision.rule,
            "changes": list(decision.changes),
            "probability": round(ml["risk_probability"] * 100, 1),
            "level": ml["level"],
            "findings": ml["findings"],
            "model": ml["model_version"],
            "coverage": {
                "measured": len(ml["measured_fields"]),
                "total": 6,
                "fields": ml["measured_fields"],
                "unavailable": ml["unavailable_fields"],
            },
        },
        "signals": _signal_rows(session, request, ml, now),
        "cadence": {
            "per_minute": cadence,
            "bucket_seconds": 15,
            "history": _cadence_history(db, session, now),
        },
        "policy": {
            "version": policy.get("version", "?"),
            "challenge": round(float(policy.get("challenge", 0)) * 100),
            "pause": round(float(policy["revoke"]) * 100),
            "ml_step_up": round(policy["ml_step_up"] * 100) if "ml_step_up" in policy else None,
        },
    }



@router.get("/inspection")
def inspection(request: Request, user=Depends(reviewer), db: Session = Depends(get_db)):
    session = request.state.session
    inspection_state = _inspection_snapshot(db, user, session, request)
    evidence = db.query(AuditLog).filter_by(tenant_id=user.tenant_id, session_id=session.id,
        action="session_risk_decision").order_by(AuditLog.created_at.desc()).first()
    return templates.TemplateResponse(request, "inspection.html", {
        "user": user, "Role": Role, "session": session, "inspection": inspection_state,
        "policy": active_policy(user.tenant),
        "evidence": evidence, "demo_signals": DEMO_SIGNALS if user.tenant.slug == "demo-corp" else {},
    })


@router.get("/api/inspection/live")
def inspection_live(request: Request, user=Depends(reviewer), db: Session = Depends(get_db)):
    """Return the inspection snapshot after the normal session enforcement check."""
    return _inspection_snapshot(db, user, request.state.session, request)


@router.post("/inspection/demo")
def inspect_scenario(request: Request, scenario: str = Form(...), user=Depends(reviewer), db: Session = Depends(get_db)):
    if user.tenant.slug != "demo-corp" or scenario not in DEMO_SIGNALS:
        raise HTTPException(404, "Review scenario unavailable")
    session = request.state.session
    result = assess_scenario(scenario, active_policy(user.tenant))
    network = {**result["network_context"], "baseline_ip": result["baseline_ip"], "observed_ip": result["observed_ip"]}
    previous_browser = session.user_agent[:240]
    ml = {**result["model"], "network_context": network, "signals": result["signals"],
          "user_agent_changed": scenario == "user_agent", "device_changed": False,
          "sample_source": "inspection_demo", "scenario": SCENARIOS[scenario][0],
          "browser_context": {"baseline": previous_browser,
                              "observed": "Session Enterprise demo browser override" if scenario == "user_agent" else previous_browser}}
    decision = evaluate_context(user, ml)
    transition_session(db, user, session, decision, ml, record_allow=True)
    if session.status == "revoked":
        response = RedirectResponse("/login?notice=policy-ended", status_code=303)
        response.delete_cookie("session_token")
        return response
    if session.status != "active":
        return RedirectResponse("/session/verify", status_code=303)
    return RedirectResponse("/inspection", status_code=303)
