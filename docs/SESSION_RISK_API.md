# Session Risk API — integration contract

Version: 1.0 (stable surface used by the Meridian reference client).

A website that wants continuous session protection does **not** share code,
databases, or models with SessionLock. It sends server-to-server requests to
one integration key and receives a decision. This document is the contract a
third party can implement against.

## Authentication

Every request carries:

| Header | Rule |
|---|---|
| `Authorization` | `Bearer slw_…` — exactly 47 characters, tenant-scoped |
| `X-Session-Reference` | 16–128 characters, `^[A-Za-z0-9._~-]+$` |

Requests that arrive from a browser are rejected (`403`) when either `Origin`
or `Sec-Fetch-Site` is present. This API is for servers only; a leaked key
cannot be replayed from a web page.

## Endpoints

### `POST /api/integrations/v1/baseline`

Registers the trusted context for a new session.

```json
{
  "ip": "203.0.113.10",
  "device": "primary-device",
  "user_agent": "Mozilla/5.0 …",
  "typing_ms": 104,
  "requests_per_minute": 14,
  "failed_auth_attempts": 0,
  "ttl_seconds": 28800
}
```

| Status | Meaning |
|---|---|
| `201` | Baseline captured. Body: `{"id": "…", "baseline": {…}}` |
| `401` | Missing, malformed, disabled, or unknown key |
| `403` | Browser-origin request |
| `409` | This reference already has a baseline (rotate instead) |
| `422` | Payload failed validation |

### `POST /api/integrations/v1/check`

Evaluates the current request against the stored baseline. Idempotent and safe
to call on every protected request.

```json
{
  "ip": "203.0.113.82",
  "device": "primary-device",
  "user_agent": "Mozilla/5.0 …",
  "typing_ms": 108,
  "requests_per_minute": 16,
  "failed_auth_attempts": 0
}
```

| Status | State | Client behaviour |
|---|---|---|
| `200` | `active` | Serve the request |
| `403` | `challenged` / `restricted` | Ask the user to verify; retry after success |
| `423` | `paused` / `held` | Show “access paused”; no retry loop |
| `401` | `revoked` | Destroy the local session; sign in again |

A restriction is **retained** until it is cleared by policy or an
administrator. A `403` response includes `decision.restriction_retained` so the
client never treats a later clean request as an implicit release.

### `POST /api/integrations/v1/recover`

Re-baselines after a successful step-up on a **new** reference.

```json
{ "…same context fields…", "replacement": "<new reference>" }
```

| Status | Meaning |
|---|---|
| `201` | New baseline created on `replacement`; the old reference is retired |
| `401` | Old reference is not recoverable (revoked, unknown, or already rotated) |
| `409` | Recovery already used; a session cannot be recovered twice |

After `201`, every request on the old reference returns `401`. Rotation is the
only way a restricted session continues.

## Invariants

1. **Tenant isolation** — a key only sees sessions it created. Cross-tenant
   references return `404`, never `403`.
2. **Server-to-server only** — browser-origin headers are rejected.
3. **Fail closed** — an unreachable engine is an error, never an implicit allow.
4. **No interpretation on the client** — the portal renders a neutral message;
   it never exposes scores, rules, or baselines to the end user.
5. **Key rotation is atomic** — rotating invalidates the old key and every
   session created with it.

## Conformance

Run the checker against any implementation:

```bash
python scripts/conformance_check.py \
  --base-url https://console.example.com \
  --key slw_… 
```

A conforming implementation prints `PASS` for every check and exits `0`.

## Reference implementations

- **State machine**: `docs/SESSION_RISK_STATE_MACHINE.md`
- **OpenAPI**: `docs/session-risk-openapi.yaml`
- **Python SDK**: `sdk/python/sessionlock_risk.py`
- **FastAPI middleware**: `sdk/python/fastapi_middleware.py`
- **JavaScript SDK**: `sdk/javascript/sessionlock-risk.mjs`
- **Express middleware**: `sdk/javascript/express-middleware.mjs`
- **Reference app #1**: Meridian portal (separate repo, deployed)
- **Reference app #2**: `examples/reference_checkout/` (independent FastAPI app, no SessionLock imports)

## Security and privacy

- See `docs/PRIVACY_THREAT_MODEL.md` for data inventory, retention, trust boundaries, and residual risks.
- Integration keys are server-side secrets; browser-origin requests are rejected.
- Clients render neutral states and never expose internal scores/rules to end users.
