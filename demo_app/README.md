# SessionLock Demo Application

A local prototype for continuous session security and policy enforcement.

## Features

- **Multi-role Authentication**: Admin, Analyst, Auditor, Operator with RBAC
- **TOTP Step-Up Verification**: Risk-based authentication challenges
- **Behavioral Biometrics**: Continuous keystroke, mouse, and touch analysis
- **Risk Engine Integration**: Real-time risk scoring via SessionLock API
- **Tamper-evident audit trail** with signed new events and optional checkpoints held outside the database
- **Role-Based Dashboards**: Specialized views for each persona

## Quick Start

### Prerequisites

- Python 3.11+
- SessionLock API running on port 8000

### Installation

```bash
cd demo_app
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your settings
python -m uvicorn app.main:app --host 0.0.0.0 --port 8001
```

### Fresh-database Credentials (existing local accounts have been rotated)

| Role | Email | Password |
|------|-------|----------|
| Admin | admin@demo.com | admin123 |
| Analyst | analyst@demo.com | analyst123 |
| Auditor | auditor@demo.com | auditor123 |
| Operator | operator@demo.com | operator123 |

### With Docker

```bash
docker build -t sessionlock-demo .
docker run -p 8001:8001 --env-file .env sessionlock-demo
```

## Architecture

```
demo_app/
├── app/
│   ├── main.py              # FastAPI application
│   ├── models.py            # SQLAlchemy models
│   ├── database.py          # Database setup & seeding
│   ├── security.py          # Auth, TOTP, tokens
│   └── sessionlock_client.py # SessionLock API client
├── templates/               # Jinja2 templates
│   ├── base.html           # Premium base template
│   ├── login.html          # Login with TOTP
│   ├── dashboard.html      # User dashboard
│   ├── transfer.html       # Protected transfer flow
│   ├── step_up.html        # Step-up verification
│   ├── admin.html          # Admin console
│   ├── audit.html          # Audit log viewer
│   ├── analyst.html        # Security analyst view
│   └── operator.html       # SOC operator view
├── static/
│   └── sessionlock-sdk.js  # Biometrics collection SDK
├── requirements.txt
├── Dockerfile
└── .env.example
```

## Endpoints

| Method | Path | Role | Description |
|--------|------|------|-------------|
| GET | / | Any | Redirect to dashboard/login |
| GET/POST | /login | Public | Login with TOTP |
| GET | /logout | User | Logout & revoke session |
| GET | /dashboard | User | Personal dashboard |
| GET/POST | /transfer | User | Risk-protected transfer |
| GET/POST | /step-up | User | TOTP verification |
| GET | /admin | Admin/Analyst | Admin console |
| GET | /audit | Admin/Auditor | Audit log viewer |
| GET | /analyst | Admin/Analyst | Security analytics |
| GET | /operator | Admin/Operator | SOC incident queue |
| POST | /api/biometrics | User | Biometrics collection |

## Risk Flow

1. User initiates transfer → `/transfer` GET
2. SessionLock assesses risk via `/api/v1/risk/assess`
3. **Allow**: Transfer proceeds
4. **Step-Up**: Redirect to `/step-up` for TOTP
5. **Deny**: Block with reason

## Biometrics SDK

The `sessionlock-sdk.js` automatically collects:
- Keystroke dynamics (dwell, flight times)
- Mouse behavior (velocity, acceleration, clicks)
- Touch interactions (pressure, area)

Data is sent to SessionLock API every 5 seconds.

## Customization

- Modify `TEMPLATES_DIR` in `main.py` for template location
- Adjust risk thresholds in SessionLock API config
- Add custom audit actions in `log_audit()` calls
- Extend `Role` enum for additional personas

## Security Notes

- Change `DEMO_APP_SECRET` in production
- Use PostgreSQL for production (`DEMO_DB_URL`)
- Enable HTTPS and secure cookies
- Rotate `SESSIONLOCK_API_KEY` regularly
- Review audit log integrity verification
## Local repairs (16 November 2026)

From the project root, run `./start_demo.sh` and open http://localhost:8001.
Stop only these demo processes with `./stop_demo.sh`. Logs and PID files are in
`work/run/`. Python dependencies use `.venv`; no Docker is required.

The launcher loads `demo_app/.env` for both services and creates private local
secrets only when that file does not exist. Existing settings are preserved.
The default database always resolves to `demo_app/demo.db`, regardless of the
current working directory. An explicit `DEMO_DB_URL` still takes precedence.

Local demo passwords and authenticator secrets were rotated during the intelligence upgrade; use the private access pack. Fresh-database defaults above do not apply to these rotated accounts. TOTP requires a real current
code. To obtain a local account's current code and authenticator enrollment URI:

```bash
.venv/bin/python scripts/demo_totp.py admin@demo.com
```

Keep that command's output private. New users can be created from Admin and
receive an authenticator enrollment QR code. Analysts have read access to Admin;
only admins can create users, change roles, and enable or disable accounts.
Users can revoke their own sessions; admins and operators can revoke other
sessions within their tenant.

Transfers are simulated records, not bank payments. They retain recipient and
amount server-side, expire after five minutes when awaiting verification, and
cannot be completed by replaying the same pending transfer. Revocation, alert,
unknown risk decisions, and service failures block completion. No arbitrary
six-digit TOTP bypass is supported. The API verification endpoint returns 501
because the identity application owns the real TOTP secrets.

Admin activity, analyst/operator figures, the dashboard risk chart, API summary,
and event exports use local records. Threat intelligence remains mock data;
API risk-trend, attack-heatmap and blocklist previews are explicitly labeled
synthetic. Persistent blocklist writes and retraining return 501 until a provider
or worker is configured. Backend in-memory sessions and learned baselines reset
on API restart; demo users, sessions, transfers and audit entries persist in
SQLite. Historical audit entries retain their original integrity format. New
events are signed and the launcher keeps per-tenant checkpoints under
`work/audit-checkpoints`. Preserve that directory and `DEMO_APP_SECRET` with
backups. Use separate access controls for checkpoints and database storage in
deployments that require an independent audit record.

## Ask SessionLock and model-assisted verification

- **General chat** streams from a configured OpenAI-compatible endpoint. It
  uses the current question and recent chat messages. Base64, hex, and URL
  decoding run inside SessionLock. To compare two snippets exactly, enter
  `diff path/to/file`, the original text, `=== AFTER ===` on its own line,
  and the updated text. Generated code and patches are drafts.
- **Workspace analyst** answers from role-scoped SessionLock data inside the
  application. The workspace context is kept on this application server.
- The launcher starts the optional local model when `work/local-chat/model.gguf`
  and `work/local-chat/llama-b12477/llama-server` are installed. Use
  `SESSIONLOCK_LOCAL_CHAT_BIN` and `SESSIONLOCK_LOCAL_CHAT_MODEL` for other
  local paths. To connect a separate endpoint, set `SESSIONLOCK_AI_BASE_URL`
  (including `/v1`), `SESSIONLOCK_AI_MODEL`, and `SESSIONLOCK_AI_API_KEY`.
- In **Policy Studio**, choose a scope and enable **Model-assisted step-up**.
  Preview **Behavioral drift**, then publish when ready. A high model score,
  anomaly result, and observed behavior can together require verification.
  The console records the model version, evidence, and policy version in the
  audit trail. Configured signal rules and stronger score thresholds take
  precedence. Existing policies require an administrator to enable this rule.
- Model 3.1.0 uses 12,000 synthetic training examples, with separate model
  selection, held-out evaluation, and shifted stress scenarios. ROC AUC was
  0.9933 on the holdout and 0.8322 on the stress set. Field performance needs
  evaluation on labeled real-world sessions.

### Reproduce the validation report

The Intelligence Studio report separates the CMU fixed-text human timing
evaluation from the synthetic policy comparison. The report contains only
aggregate counts and rates. Obtain the original CSV from the
[Carnegie Mellon benchmark](https://www.cs.cmu.edu/~keystroke/) and run from
the project root.

```bash
.venv/bin/python scripts/benchmark_review.py /path/to/DSL-StrongPasswordData.csv
```

The script selects the experimental cutoff on 20 participants and evaluates
it on 31 separate participants. Genuine and different-typist comparisons
use later, five-repetition windows with a fixed pairing. The threshold is
experimental and does not change live policy. Policy Studio previews the
current and draft decisions on 1,600 fixed shifted synthetic cases. These
cases model costs for challenging legitimate traffic as well as missed
attacks. Publishing is a separate operation.

### Research model 4.0

```bash
.venv/bin/python scripts/develop_risk_model.py
.venv/bin/python scripts/validate_research.py
```

The validation script expects the original CMU CSV at
`work/benchmark/cmu-keystrokes.csv`. It writes the aggregate research report
used in Intelligence Studio. Training writes `instance/models/triage-v4.joblib`.
Ship that artifact with the local project to enable the research policy preset.

The classifier is selected from logistic regression, Random Forest, and
histogram gradient boosting using development Brier score. Three independent
seeds govern training, model selection, and benign-budget threshold selection.
Previously reported stress scenarios are included in development for version 4.
The research report evaluates independent matched, previously exposed shifted,
and withheld-parameter synthetic cohorts. The downloadable report includes
model and dataset hashes, case counts, intervals, comparator results, feature
removal experiments, seeds, and scenario definitions. Inference latency varies
with the machine and concurrent load.

In Policy Studio, **Load research preset** selects probability scoring and
loads its development threshold. Its signal rules use score thresholds.
Inspect these changes and **Preview changes** before publishing for a scope.
Existing published policies continue to select their saved model and rules.
Administrators can retain explicit signal rules with the research model.
Probability-based score revocation additionally requires two changed signals.

The fixed-text research experiment compares scaled Manhattan and shrinkage
Mahalanobis distances using development participants. It evaluates the chosen
method on later sessions from 31 other participants. It uses ordered timing
features and 200 enrollment recordings per person. Passive browser summaries
have a different representation and retain their own published measurements.
Production traffic performance remains an open evaluation requirement.

For HTTPS deployments set `SESSIONLOCK_REQUIRE_HTTPS=1` and configure the
application server to receive the HTTPS scheme from a trusted TLS endpoint.
This also makes authenticator time steps single-use. To test replay protection
on loopback HTTP, set `SESSIONLOCK_OTP_REPLAY_PROTECTION=1`. The risk service
must have `SESSIONLOCK_API_KEY`, which the console uses to derive per-tenant
bearer credentials. Keep that root key on trusted servers.

Core demo styles are precompiled to `static/app.css`. To rebuild after changes:

```bash
npx --yes tailwindcss@3.4.17 -i demo_app/static/source.css -o demo_app/static/app.css --content './demo_app/templates/*.html' --minify
```

Alpine.js, Chart.js, fonts and particles still load from public CDNs; full offline
frontend operation requires vendoring those assets. Redis/PostgreSQL are optional
scaling/production integrations, not prerequisites for this local demo. An OTLP
collector is needed only to receive the optional tracing output from observability
tests. This local demo uses HTTP; hosted deployment still needs HTTPS, secure
cookies, a real tenant/API authorization policy and production secrets.

Regression checks: `python -m pytest tests/test_demo.py tests/test_api.py tests/test_risk_engine.py -q`.
Demo and API integration tests use disposable databases.


## Intelligence and case-management upgrade

Open `/intelligence` for local Random Forest and Isolation Forest inference, scenario presets, signal evidence and triage guidance. The persisted model bundle is in `instance/models/triage-v1.joblib`. Training uses 6,000 synthetic scenarios, with 4,500 training rows and a 1,500-row holdout. These are advisory demonstrations, not validated pretrained real-world attack detectors or a language model.

Open `/incidents` to create and update tenant-scoped cases with severity, status, owner and notes. Changes are audited. Admins, analysts and operators have access.

The new ocean/mint theme includes a shield logo, responsive sign-in, password visibility toggle, numeric authenticator input, code-length feedback and submission state. Rotated account enrollment is stored only in the private access pack outside the served application. `scripts/demo_totp.py EMAIL` displays current codes and enrollment URIs locally. `scripts/reset_demo_access.py OUTPUT_DIRECTORY` explicitly backs up the database, rotates the four seeded demo accounts and revokes their sessions. Do not run it again unless another reset is intended.

`scripts/seed_showcase.py` idempotently adds clearly marked simulated sessions and cases. It does not represent real attacks. Existing historical records remain intact.

## Self-service workspace signup

The login page now links to `/signup`. Registration collects full name, email,
password confirmation, organization name, unique workspace slug, industry,
country, global IANA time zone and team size. Passwords require at least 12
characters with letters and numbers (maximum 72 UTF-8 bytes).

Signup creates an expiring pending enrollment rather than an active account.
`/signup/enroll` presents an authenticator QR and manual setup key, then requires
a valid six-digit TOTP. The enrollment cookie is HttpOnly, SameSite Strict and
restricted to signup paths. Pending tokens are stored as hashes; passwords are
hashed. Enrollment expires after 15 minutes and locks after five failed attempts.
Successful verification atomically creates the workspace, owner/admin account,
initial session and audit entry. The pending secret is removed, and the owner
lands on `/workspace?welcome=1`. Duplicate emails/slugs and replayed enrollment
are rejected. An ordinary subsequent login uses the same password and TOTP.

`/workspace` is linked from the organization card in the sidebar. It shows
workspace details, membership count and setup status. Admins can save organization
name, industry, country, time zone and team size. Other members see read-only
settings. Time zone applies to console timestamps; exports retain explicit UTC.
Team creation continues through the existing admin user-management flow.

This local signup creates new isolated organizations; it does not grant access
to an existing organization. Users currently belong to one workspace. Email
ownership verification and email invitations are not configured; the UI states
this explicitly. No welcome email or external account is created.

## Security operations experience

The interface now uses a unified animated dark console, responsive layouts,
reduced-motion support and optional Web Audio interaction tones (off by default).
The login, dashboard, transfer/step-up, administration, forensic audit, analyst
and operator views share this system while supporting distinct workflows.

`/api/security/live` refreshes authenticated, tenant-scoped telemetry every five
seconds in the UI. It exposes active/elevated sessions, open-case counts, recent
audit events and local model inference for the current session. The measured
inputs are network/device changes and authenticated request rate; enrolled
biometric deviation is included when available. Unavailable features use neutral
defaults and are listed in the API response. These synthetic-trained models are
not calibrated production detectors. Transfer scoring takes the maximum of the
risk service score and a local ML contribution capped at 0.45. ML alone can
request step-up, but cannot revoke a session or override a denial.

`/biometrics` provides explicit opt-in enrollment, at least 30 dwell/flight timing
samples, a timing waveform and baseline statistics. No typed characters are
stored. Continuous collection only starts after enrollment, excludes password
and verification fields, and uses real keydown/keyup timings. Users can disable
collection and clear their baseline. Historical audit and collection records are
retained. HTTP submission of collection samples without enrollment is rejected.

`/api/threat-feed` fetches CISA Known Exploited Vulnerabilities from the public
CISA JSON source, falling back to CISA's official GitHub mirror. Source records
are cached for 15 minutes. The UI checks the local cache once a minute and
labels live, stale and unavailable states. No synthetic replacement is used.
These vulnerability advisories are separate from the existing mock IP provider.
Outbound requests only fetch the public catalog; session data is not sent to
CISA. No API key is required.

The audit page supports action filters, text search over action/IP/session/hash,
expandable evidence and chain hashes, pagination and CSV export. Pending transfers
can be explicitly cancelled; cancelled approvals cannot later be verified.
Optional sound preference is local to the browser and can be toggled in the
console header. No sound plays until enabled.

## Passkeys / WebAuthn

Use **http://localhost:8001** consistently for passkeys. The IP-address URL still
supports password/TOTP, but passkey endpoints are pinned to the configured
origin. Sign in on localhost, open **Passkeys** in the sidebar (also linked from
Workspace), enter a name and current authenticator code, then choose **Add
passkey** and approve your device/security-key prompt. Registration requests a
resident credential and requires user verification. No authenticator is selected
or enrolled automatically.

Later, choose **Sign in with a passkey** on the login page. The registered device
or security key verifies your identity; server-side WebAuthn signature, origin,
RP ID, challenge and counter checks must pass before a session is created.
Password/TOTP remains available. Workspace transfer policy is unchanged.

Management supports multiple named credentials, last-use metadata and removal.
Adding/removing credentials requires the current TOTP. Removal blocks future
sign-ins; revoke active sessions separately if needed. Public keys and metadata
are stored in SQLite; private keys are never received by the app. Each five-minute
ceremony is browser-bound, purpose-bound, single-use and, for registration,
bound to the authenticated user/session. Inactive users/workspaces cannot sign in.

For hosted use, configure both `WEBAUTHN_RP_ID` (domain without a scheme/port)
and `WEBAUTHN_ORIGIN` (exact HTTPS origin including a non-default port). Origin
is explicit configuration, not inferred from untrusted request headers. Changing
the RP domain requires enrolling credentials for the new domain. Install the
updated `demo_app/requirements.txt`; the launcher also detects missing WebAuthn.

Tests: `.venv/bin/python -m pytest tests/test_passkeys.py -q`. The tests generate
real P-256 credentials, attestation objects and signatures in isolated databases;
they test registration, sign-in, removal, counter rollback, replay, expiry,
origin/user-verification checks, browser binding and disabled accounts. Device
UI enrollment still requires the user's native approval.


### Passkey enrollment and device-prompt recovery

Passkey sign-in is now email-first. Enter your work email, then choose the passkey
button. Options list only credentials already registered for that account. If no
SessionLock credential exists, the app shows setup guidance before invoking the
device prompt. **Set up my first passkey** uses the ordinary password/TOTP form
and redirects to `/passkeys`. Successful device registration then opens the
dashboard. A fingerprint prompt for another localhost application's passkey is
not proof of SessionLock enrollment.

Authentication challenges are bound to the requested account, and authenticators
that omit the optional user handle in an account-scoped assertion are supported.
A supplied handle must still match. Signature, user verification, origin, RP ID,
counter and challenge checks remain required.


### Navigation and sound update

Passkeys is now the second main navigation item, directly below Overview, and
has a persistent shortcut in the top header. Desktop navigation scrolls so
additional sections remain reachable. The sound toggle, Web Audio code and
interaction tones have been removed at the user’s request. Earlier sound
instructions describe the previous interface and no longer apply.

### Presenting enforcement

Open http://localhost:8001/enforcement after signing in as an admin, analyst or
operator. Use the seeded history or run a new scenario. **Try protected request**
calls the replay access gate and records its actual HTTP status and audit hash.
For the legitimate IP change, verify with your current authenticator code and
try the request again. A revoked replay cannot be unlocked. Open an incident
from a replay or from a session's details to inspect and export its timeline.

Administrators can compare thresholds over the six fixed scenarios and activate
a new policy version. Network changes always require step-up. Revocation through
the adaptive policy requires corroborating network, device and behavioral signals.
The same policy runs for measured sessions during biometric collection and
protected transfers. An existing risk-engine denial still takes precedence.

On a pending simulated transfer, the passkey approval prompt uses a fresh
challenge tied to the server-owned recipient, amount, account and session.
The app rechecks policy before completing the transfer. Password, passkey login,
and TOTP approval remain available.

The pre-trained v2 model uses 12,000 generated session observations and 3,200
independently generated holdout rows. The lab displays AUC, the confusion-matrix
error counts, mean inference time, per-family errors, and replay-versus-training
signal averages. These results describe synthetic data. Regenerate locally with
`PYTHONPATH=demo_app .venv/bin/python -c 'from app.intelligence import train_models; train_models()'`.
Run `.venv/bin/python scripts/seed_enforcement.py` to seed missing presets in
the demo administrator's workspace.

### Session context enforcement

The active request gate and replay lab share the same policy. An IP change
requires authenticator step-up (403). An IP, country and ASN change with no
other flagged signals pauses the session (423). Other combinations of three or
more flagged signals revoke it (401). A paused session requires the account
password and current TOTP. Successful recovery rotates the session token and
retains its original expiration. Changes and recovery are audited.

Public network metadata is resolved locally from the November 2026 DB-IP Lite
Country and ASN databases in `instance/geoip/`. Private or unknown IPs remain
unresolved unless matched by the optional trusted `SESSIONLOCK_NETWORK_INVENTORY`
JSON CIDR map. The local launcher uses the socket peer address and disables
forwarded IP headers. Any hosted reverse proxy must be explicitly trusted before
using its client IP information.

The seven seeded replay scenarios use synthetic observations and documentation
IP ranges. Open the Enforcement Lab, select **IP, country and ASN change**,
and click **Try protected request** to see the pause and its audit entry.

IP geolocation by [DB-IP](https://db-ip.com/), CC BY 4.0.

## Console experience and Ask SessionLock

Every signed-in console page carries a **Pulse rail** under the topbar: a
rotating wry insight, an interaction heartbeat, the workspace clock, and a
page-specific accent colour. The visual layer is `static/editorial.css`
(warm paper, serif display type, ledger tables) plus `static/pulse.css` and
`static/pulse.js`. It is decorative and reads nothing from the session.

**Ask SessionLock** (`/assistant`, roles: admin, analyst, auditor, operator)
is a read-only workspace analyst with a streaming chat interface:

```bash
# Local engine (default, fully offline, grounded in this workspace's records)
# No configuration required.

# Any OpenAI-compatible model endpoint (DeepSeek, OpenAI, Ollama, vLLM):
export SESSIONLOCK_AI_BASE_URL=https://api.deepseek.com/v1
export SESSIONLOCK_AI_API_KEY=sk-...
export SESSIONLOCK_AI_MODEL=deepseek-chat

# Ollama needs no key:
export SESSIONLOCK_AI_BASE_URL=http://127.0.0.1:11434/v1
export SESSIONLOCK_AI_MODEL=llama3.1
```

With a model configured, the console sends a grounded JSON snapshot of the
workspace (sessions, incidents, connected websites, policy, audit activity) and
the user's question. Without one, a deterministic local analyst answers from
the same snapshot. Either way the assistant cannot change data; it advises
only. The endpoint is rate-limited to 30 requests per minute per user and is
scoped to the signed-in user's tenant.

The analyst answers **general security questions** as well as workspace ones:
zero trust, passkeys and WebAuthn, MFA, password storage, phishing, session
hijacking, anomaly detection, risk scoring, TLS, OWASP-class web bugs, RBAC,
incident response, threat modelling, SOC detection, OAuth/OIDC, ransomware,
API security, secrets, impossible travel, audit logging, vulnerability
management, encryption at rest, privacy, and supply chain. The offline engine
uses a curated knowledge base (`SECURITY_KB` in `app/assistant.py`); anything
outside it falls back to an explicit first-principles plan (asset, adversary,
control, evidence, decision) rather than inventing an answer. The reply states
clearly whether it is describing this workspace or established practice.

### Floating analyst on every page

Signed-in console pages (roles: admin, analyst, operator, auditor) include a
small floating **Ask SessionLock** bot in the bottom-right corner:
`templates/_assistant_widget.html`, `static/assistant-widget.css` and
`static/assistant-widget.js`. It reuses the same streaming endpoint, keeps the
thread in `sessionStorage` for the tab, offers role-aware starter prompts from
`GET /api/assistant/meta`, and supports `Esc` to close, `Enter` to send, and
`Shift+Enter` for a new line. It is hidden on `/assistant` to avoid a duplicate
chat surface. The widget is read-only and never renders unsanitised model
output — replies pass through an escaped, deliberately small markdown subset.

`GET /api/assistant/meta` returns the provider label, mode (`model` or
`local`), workspace name, viewer role, a live greeting and starter prompts.

## Live session inspection

`/inspection` compares the signed-in session's baseline with the current
request and now refreshes itself every five seconds from a **read-only**
endpoint, `GET /api/inspection/live`. The page (`templates/inspection.html`,
`static/inspection.js`, `static/security-review.css`) updates values in place,
flashes rows whose observed value changed, draws a 12-bucket cadence
sparkline, and offers Pause/Resume. Polling stops while the tab is hidden.

Signals shown, beyond IP, country and ASN:

| Signal | What it measures |
| --- | --- |
| Browser | User agent, reduced to browser and OS |
| Session fingerprint | SHA-256 of IP + user agent, truncated |
| Request cadence | Requests in the last minute, with a short history |
| Activity window | Current UTC hour against the 06:00–23:00 expectation |
| Session age | Minutes since sign-in |
| Authentication strength | Whether a second factor was completed |
| Transport | HTTPS, or plain HTTP in the local demo |

The endpoint only reads and scores; it never writes policy state or changes the
session. `unusual_hour` is now a measured model input (UTC 06:00–23:00 is
in-window), and the page reports coverage honestly: measured inputs are listed
separately from those the demo cannot observe (`failed_auth_attempts`, and
`biometric_deviation` until a profile and sample exist).

The chat streams Server-Sent Events from `POST /api/assistant/chat`:

```
data: {"delta": "Nothing is elevated right now."}

data: [DONE]
```
