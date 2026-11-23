"""Workspace and application policy evaluation."""

from dataclasses import dataclass

# Historical policies call the corroborated pause threshold "revoke".
DEFAULT = {"version": 2, "challenge": 0.32, "revoke": 0.75}
BEHAVIOR_DRIFT_THRESHOLD = .60
RULES = {
    "relocation": "IP, country, and ASN change together",
    "multi_signal": "Three or more signals change",
    "ip_change": "IP address changes",
    "device_change": "Device changes",
    "user_agent_change": "Browser user agent changes",
}
RULE_ACTIONS = {"relocation": "pause", "multi_signal": "revoke", "ip_change": "step_up", "device_change": "score", "user_agent_change": "step_up"}
ACTIONS = {"score": "Use score thresholds", "allow": "Allow access", "step_up": "Step-up verification",
           "restrict": "Restrict", "pause": "Pause", "revoke": "Revoke"}
OUTCOME_STATE = {"allow": "active", "restrict": "restricted", "step_up": "challenged",
                 "pause": "paused", "revoke": "revoked"}
SESSION_HTTP = {"active": 200, "challenged": 403, "restricted": 403, "paused": 423,
                "held": 423, "revoked": 401}
VERIFY_STATES = ("restricted", "challenged", "paused")
ACTION_TEXT = {
    "allow": "Access permitted by the configured rule.",
    "restrict": "Protected actions are blocked until verification.",
    "step_up": "Additional verification is required.",
    "pause": "The session is paused pending verified recovery.",
    "revoke": "The session was revoked. Sign in again.",
}


@dataclass(frozen=True)
class Decision:
    action: str
    score: float
    reason: str
    changes: tuple[str, ...]
    rule: str


def decide(signals, ml_score, policy, *, country_changed=False, asn_changed=False, user_agent_changed=False, device_changed=None, ml_anomalous=False):
    network = signals.new_network
    device = signals.new_device if device_changed is None else device_changed
    drift = signals.biometric_deviation
    changes = tuple(name for name, changed in (
        ("IP", network), ("Country", country_changed), ("ASN", asn_changed),
        ("Device", device), ("User agent", user_agent_changed), ("Behavior", drift >= BEHAVIOR_DRIFT_THRESHOLD),
        ("Request burst", signals.requests_per_minute >= 120),
        ("Authentication failures", signals.failed_auth_attempts >= 5),
    ) if changed)
    score = round(min(1, .32 * network + .16 * country_changed + .16 * asn_changed
                      + .27 * bool(device or user_agent_changed) + .35 * drift + .28 * ml_score), 4)
    if policy.get("score_method") == "model":
        score = round(ml_score, 4)
    rule_actions = policy.get("rules", RULE_ACTIONS)
    for key, matches, rule in (
        ("relocation", changes == ("IP", "Country", "ASN"), "NETWORK_RELOCATION"),
        ("multi_signal", len(changes) >= 3, "MULTI_SIGNAL_REVOKE"),
        ("ip_change", network, "IP_CHANGE"),
        ("user_agent_change", user_agent_changed, "USER_AGENT_CHANGE"),
        ("device_change", device, "DEVICE_CHANGE"),
    ):
        if matches:
            action = rule_actions.get(key, RULE_ACTIONS[key])
            if action != "score":
                reason = RULES[key] + ". " + ACTION_TEXT[action]
                return Decision(action, score, reason, changes, rule)
            break
    if "score_revoke" in policy:
        revoke_evidence = policy.get("score_method") != "model" or len(changes) >= 2
        if score >= policy["score_revoke"] and revoke_evidence:
            return Decision("revoke", score, "Risk score reached the revoke threshold.", changes, "SCORE_REVOKE")
        if score >= policy["revoke"]:
            return Decision("pause", score, "Risk score reached the pause threshold.", changes, "ELEVATED_RISK_PAUSE")
    elif len(changes) >= 2 and score >= policy["revoke"]:
        return Decision("pause", score, "Two elevated signals exceeded the pause threshold.", changes, "ELEVATED_RISK_PAUSE")
    if "restrict" in policy and score >= policy["restrict"]:
        return Decision("restrict", score, "Risk score reached the restriction threshold.", changes, "SCORE_RESTRICT")
    threshold = policy.get("ml_step_up")
    behavioral_evidence = drift >= BEHAVIOR_DRIFT_THRESHOLD or (
        signals.requests_per_minute >= 120 and (bool(network or device or user_agent_changed) or signals.failed_auth_attempts >= 5)
    )
    if threshold is not None and ml_score >= threshold and ml_anomalous and behavioral_evidence:
        return Decision("step_up", score, "Model risk and observed drift met the policy's verification rule.", changes,
                        "ML_CORROBORATED_STEP_UP")
    if score >= policy["challenge"]:
        return Decision("step_up", score, "The combined risk reached the verification threshold.", changes, "ELEVATED_RISK")
    return Decision("allow", score, "The observed signals are within policy.", changes, "STABLE")


def configured_policy(settings, scope):
    if scope == "workspace":
        return settings.get("adaptive_policy")
    if scope == "connected":
        return settings.get("connected_policy")
    return (settings.get("website_policies") or {}).get(scope)


def resolve_policy(settings, scope):
    candidates = ("workspace",) if scope == "workspace" else ("connected", "workspace") if scope == "connected" else (scope, "connected", "workspace")
    for source in candidates:
        policy = configured_policy(settings, source)
        if policy is not None:
            return policy, source
    return DEFAULT, "workspace"


def active_policy(tenant):
    return resolve_policy(tenant.settings or {}, "workspace")[0]


def manual_transition(state, action):
    """A hold blocks recovery until released. Revocation ends the old session."""
    if action == "pause" and state in {"active", "restricted", "challenged", "paused"}:
        return "held"
    if action == "release" and state == "held":
        return "paused"
    if action == "allow" and state in {"challenged", "restricted", "paused"}:
        return "active"
    if action == "restrict" and state in {"active", "challenged"}:
        return "restricted"
    if action == "revoke" and state in {"active", "restricted", "challenged", "paused", "held"}:
        return "revoked"
    return None


MANUAL_ACTIONS = {
    "allow": ("ADMIN_ALLOW", "An administrator cleared the restriction and allowed this session."),
    "restrict": ("ADMIN_RESTRICT", "An administrator restricted protected actions until verification."),
    "pause": ("ADMIN_HOLD", "An administrator paused the session and put recovery on hold."),
    "release": ("ADMIN_RELEASE", "An administrator authorized verified recovery."),
    "revoke": ("ADMIN_REVOKE", "An administrator ended the session. A fresh sign-in is required."),
}
