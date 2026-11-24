# Hosted deployment operations

Both applications run on Render. There is no laptop tunnel in the request path.

```
browser → Render (Meridian) ──HTTPS/JSON──▶ Render (SessionLock console)
                                              │
                                              └─ risk API on 127.0.0.1:8000
```

## Services

| Service | URL | Repo |
|---|---|---|
| SessionLock console | <https://sessionlock-enterprise.onrender.com> | `shivairis/sessionlock-enterprise` |
| Meridian portal | <https://meridian-portal-hgnz.onrender.com> | `shivairis/meridian-portal` |

The SessionLock container runs two processes: the private risk API on
`127.0.0.1:8000` and the console on `$PORT`. The console calls the risk API
through `SESSIONLOCK_API_URL=http://127.0.0.1:8000`.

## Configuration

Render environment variables are authoritative; the bundled `.env` file is a
local-development fallback only.

SessionLock service:

| Key | Purpose |
|---|---|
| `SESSIONLOCK_API_KEY` | Credential shared by the console and the risk API |
| `SESSIONLOCK_API_URL` | `http://127.0.0.1:8000` |
| `SESSIONLOCK_INTEGRATION_KEY` | `slw_…` key Meridian sends |
| `SESSIONLOCK_INTEGRATION_ORIGIN` | Meridian's public origin |
| `SESSIONLOCK_INTEGRATION_NAME` | Display name for the registration |
| `SESSIONLOCK_PUBLIC_ORIGIN` | Optional custom console HTTPS origin; defaults to `RENDER_EXTERNAL_URL` |
| `WEBAUTHN_ORIGIN`, `WEBAUTHN_RP_ID` | Optional overrides; must agree with the public origin. Render derives both automatically. |

Meridian service:

| Key | Purpose |
|---|---|
| `SESSIONLOCK_URL` | `https://sessionlock-enterprise.onrender.com` |
| `SESSIONLOCK_KEY` | Same `slw_…` key as `SESSIONLOCK_INTEGRATION_KEY` |
| `MERIDIAN_SECRET` | HMAC secret for portal cookies |
| `MERIDIAN_TOTP_SECRET` | Enrolled Base32 authenticator secret for this synthetic demonstration workspace; recovery fails closed without it |

Render's free plan has an ephemeral filesystem. On every restart or deploy the
SessionLock database is recreated from the seeded demo data, and the
integration registration is recreated from `SESSIONLOCK_INTEGRATION_*` on
startup. That keeps sign-in working without a manual trip through `/websites`.

## Is everything healthy?

```bash
curl -s https://sessionlock-enterprise.onrender.com/health | python3 -m json.tool
curl -s https://meridian-portal-hgnz.onrender.com/healthz | python3 -m json.tool
curl -s https://meridian-portal-hgnz.onrender.com/healthz/integration | python3 -m json.tool
```

A healthy chain looks like:

```json
{"status": "ok", "console": "ok", "console_source": "platform-environment", ...}
```

- `console: "unreachable"` → the SessionLock service is asleep or failed to
  start. Open its `/health` endpoint once to wake it.
- `console_source: "platform-environment"` → Render variables are in use.
- `console_source: "bundled-env-file"` → a local `.env` supplied the address.

`/healthz` now authenticates against `/api/integrations/v1/health`; a reachable
login page alone does not prove the integration key works. The console's
`/health` includes its public origin, WebAuthn RP ID and deployed commit.
Passkeys registered on localhost cannot authenticate the Render domain: enroll
a separate passkey while signed in on Render. Keep real deployments on durable
storage: an ephemeral database loses newly enrolled credentials on redeploy.

The old `connect_render.sh` and `tunnel_watchdog.sh` entry points are retired.
They never start tunnels, publish feeds, edit `.env`, or push credentials.

## Local development

```bash
./start_demo.sh        # SessionLock API :8000 + console :8001
cd ../meridian-portal
MERIDIAN_ENV_FILE=.env python3 -m uvicorn app:app --port 8020
```

Set `MERIDIAN_ENV_FILE_ONLY=1` locally if a platform variable in your shell
should not override `.env`.
