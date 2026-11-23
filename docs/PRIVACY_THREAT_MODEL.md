# Privacy & Threat Model

This document describes what SessionLock collects, why, where it flows, how long it is kept, and which threats the design does and does not address. It is intentionally specific: behavioral security features are sensitive.

## 1. Data inventory

| Data | Source | Purpose | Stored | Leaves browser? | Retention / control |
|---|---|---|---|---:|---|
| Keystroke **timing** summaries (dwell/flight/digraph mean/std/count) | Browser SDK | Behavioral deviation signal | Baseline/profile + sample summaries | Yes, as numeric summaries only | Until user disables biometrics or account deleted; clear on disable |
| Keystroke **content** | — | — | **Never** | **Never** | N/A — not collected |
| Pointer/touch velocity summaries | Browser SDK | Behavioral deviation signal | Summary stats | Yes, numeric summaries | Same as timing baseline |
| Passwords / OTPs / form contents | — | — | **Never** | **Never** | N/A |
| IP, user agent, device label, request rate, failed auth count | Server/app | Context/risk signals | Session/audit records | N/A (server-side) | Per deployment retention; demo uses local DB |
| Risk score, action, reason/rule, timestamps | SessionLock | Decisioning/audit | Audit/event records | To integration client as decision | Per deployment retention |
| Integration key | Admin | Server-to-server auth | Hashed/managed in console DB; client stores secret server-side | Never to browser | Until rotated/revoked |
| Threat-intel lookup IP | Server | Reputation check | Cache/decision context as configured | To configured provider | Provider/cache TTL; no provider = no external lookup |

## 2. Trust boundaries

1. **Browser → customer app**: SDK sends numeric timing summaries only after opt-in. It must never capture input values.
2. **Customer app → SessionLock**: server-to-server only. Browser-origin requests are rejected. Integration key is never exposed to end users.
3. **SessionLock → threat-intel providers**: optional; only configured providers receive lookup data (typically IP). Mode is disclosed (`live/local/simulated/unavailable`).
4. **Admin/analyst UI**: RBAC-controlled; audit logged.

## 3. Consent and user controls

- Biometrics are opt-in (`/biometrics` enrollment). User can disable and clear baseline.
- The UI states what is collected: timing statistics, never typed content.
- A production deployment should present a consent record (timestamp, version, scope), support withdrawal, and propagate deletion.

## 4. Retention and deletion (production target)

| Record | Default target | Deletion trigger |
|---|---:|---|
| Raw behavioral samples | Do not retain raw key events; keep only aggregates | Immediate by design |
| Biometric baseline/profile | Until disabled or account deletion | Disable/delete endpoint + admin process |
| Session decisions/audit | 90 days (configurable) | Retention job / legal hold override |
| Integration keys | Until rotated/revoked | Rotation invalidates old key and sessions |
| Threat-intel cache | TTL (default 5 min in aggregator) | Expire/purge |

The demo environment uses local SQLite files and is not a production retention system.

## 5. Threat model

### Assets
- User accounts/sessions, biometric baselines, integration keys, audit integrity, tenant boundaries.

### Adversaries
- External attacker with stolen credentials/cookies/device fingerprints.
- Network attacker / proxy/VPN user attempting session drift.
- Malicious insider/admin misuse.
- Curious tenant or cross-tenant attacker.
- Attacker replaying or mimicking behavioral signals.

### Mitigations in place

| Threat | Mitigation | Evidence |
|---|---|---|
| Session hijack/drift | Baseline + check + retained restriction/recovery rotation | `SESSION_RISK_API.md`, conformance checks |
| Browser replay of integration key | Server-to-server only; browser-origin rejected | `website_security.py` / API checks |
| Cross-tenant access | Tenant-scoped keys, 404 on cross-tenant refs, RBAC | tests `test_connected_websites.py`, `test_tenant_isolation.py` |
| Key leakage impact | Rotation invalidates old key/sessions; hint-only diagnostics | `/healthz/integration`, console rotation |
| Keystroke content capture | SDK records timings only, no key values in payload | `sessionlock-sdk.js`, biometrics UI |
| Silent mock intel | Mock only with explicit env flag; `is_mock` labelled | `threat_intel/aggregator.py` |
| Audit tampering | Signed/chained audit design in demo app | audit modules/tests |

### Known gaps / residual risks

- **Mimicry/adaptive attacks**: behavioral summaries can be approximated; requires adversarial evaluation.
- **Biometric privacy**: timing profiles can be sensitive; minimize retention, encrypt at rest, restrict access.
- **False positives**: can deny legitimate users; operating-point selection and recovery UX are safety controls.
- **Device fingerprinting ambiguity**: device labels/context are coarse; spoofable.
- **Local demo storage**: SQLite/files are not a hardened production secret store.
- **Supply chain / dependency risk**: standard Python/JS dependencies; pin and scan in production.

## 6. Privacy-by-design rules

1. Collect the minimum needed for the decision.
2. Prefer aggregates over raw events.
3. Never collect secret/content fields.
4. Make collection visible and revocable.
5. Label simulated data.
6. Fail closed without leaking internal risk details to end users.
7. Log decisions for accountability, but protect logs as sensitive data.
