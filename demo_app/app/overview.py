"""Tenant-scoped counts and policy history for the live overview."""

from datetime import datetime, timedelta

from sqlalchemy import case, func

from app.models import AuditLog, ConnectedWebsite, Role, Session, WebsiteSession

POLICY_EVENTS = ("session_risk_decision", "website_request_evaluated", "transfer_policy_applied", "transfer_blocked", "session_verification_cancelled")
DECISIONS = ("allow", "step_up", "restrict", "pause", "revoke", "deny", "block", "alert")


def overview_data(db, user, session_query, event_query, now=None):
    now = now or datetime.utcnow()
    active, elevated = session_query.with_entities(
        func.count(), func.sum(case((Session.risk_score >= 30, 1), else_=0))
    ).one()
    recent = event_query.filter(AuditLog.created_at >= now - timedelta(hours=24), AuditLog.created_at <= now,
                                AuditLog.action.in_(POLICY_EVENTS), AuditLog.decision.in_(DECISIONS))
    counts = dict(recent.with_entities(AuditLog.decision, func.count()).group_by(AuditLog.decision).all())

    latest = now.replace(minute=(now.minute // 15) * 15, second=0, microsecond=0)
    first = latest - timedelta(minutes=105)
    starts = [first + timedelta(minutes=15 * index) for index in range(8)]
    boundaries = [(AuditLog.created_at < start + timedelta(minutes=15), index)
                  for index, start in enumerate(starts)]
    buckets = case(*boundaries, else_=None)
    trend = [{"time": start.isoformat() + "Z", "allowed": 0, "restricted": 0} for start in starts]
    for index, decision, count in recent.filter(AuditLog.created_at >= first).with_entities(
            buckets, AuditLog.decision, func.count()).group_by(buckets, AuditLog.decision).all():
        if index is not None:
            trend[index]["allowed" if decision == "allow" else "restricted"] += count

    sign_ins = [{"time": point["time"], "password": 0, "passkey": 0} for point in trend]
    auth_events = event_query.filter(
        AuditLog.created_at >= first, AuditLog.created_at <= now,
        AuditLog.action.in_(("login", "passkey_login")),
    )
    for index, action, count in auth_events.with_entities(
            buckets, AuditLog.action, func.count()).group_by(buckets, AuditLog.action).all():
        if index is not None:
            sign_ins[index]["passkey" if action == "passkey_login" else "password"] = count

    rows = event_query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(8).all()
    elevated_access = user.role in {Role.ADMIN, Role.ANALYST, Role.OPERATOR}
    sites = db.query(ConnectedWebsite).filter_by(tenant_id=user.tenant_id).all() if elevated_access else []
    names = {site.id: site.name for site in sites}
    connected = [site.id for site in sites if not site.sandbox and site.key_digest]
    website_active = db.query(WebsiteSession).filter(WebsiteSession.website_id.in_(connected),
        WebsiteSession.state == "active", WebsiteSession.expires_at > now).count() if connected else 0

    events = []
    for row in rows:
        website = row.details.get("website_id") if row.resource_type == "website_session" and row.details else None
        url = f"/websites/{website}?session={row.resource_id}" if website in names else (
            f"/sessions/{row.session_id}" if row.session_id else None)
        events.append({
            "id": row.id, "action": row.action, "decision": row.decision, "source": names.get(website, "Workspace"),
            "risk_score": row.risk_score, "time": row.created_at.isoformat() + "Z", "session_id": row.session_id,
            "url": url,
        })
    return {
        "metrics": {"active": active, "elevated": elevated or 0, "connected_active": website_active,
                    "connected_sites": len(connected), "restricted": sum(count for decision, count in counts.items()
                    if decision != "allow")},
        "events": events,
        "trend": trend,
        "sign_ins": sign_ins,
        "outcomes": {
            "allow": counts.get("allow", 0),
            "step_up": counts.get("step_up", 0),
            "restrict": counts.get("restrict", 0),
            "pause": counts.get("pause", 0),
            "revoke": counts.get("revoke", 0),
            "other": sum(counts.get(decision, 0) for decision in ("deny", "block", "alert")),
        },
    }
