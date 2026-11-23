# SessionLock Enterprise

Continuous session security with behavioral biometrics, threat intelligence, and graduated response.

## Overview

SessionLock Enterprise is a research and demonstration prototype for continuous session security. Its local console evaluates session context and enforces configured policies; production readiness has not been established. The repository also contains experimental components, which should be distinguished from the active console flow. Areas explored include:

- **Behavioral Biometrics**: Keystroke dynamics, mouse movement, touch patterns
- **Threat Intelligence**: IP reputation, ASN risk, geo-velocity, VPN/proxy detection
- **Heuristic Rules**: Velocity, geo-impossible travel, device fingerprinting
- **ML Anomaly Detection**: Isolation Forest, LOF, supervised models
- **Graduated Response**: Allow → Step-up (TOTP) → Revoke → Alert

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      SessionLock API                         │
├─────────────┬─────────────┬─────────────┬───────────────────┤
│  Risk       │  Response   │  Biometrics │  Threat Intel     │
│  Engine     │  Engine     │  Processor  │  Aggregator       │
└──────┬──────┴──────┬──────┴──────┬──────┴────────┬─────────┘
       │             │             │              │
       ▼             ▼             ▼              ▼
┌─────────────────────────────────────────────────────────────┐
│                    Multi-Tenant Core                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
│  │ Tenant   │  │ RBAC     │  │ Audit    │  │ Session    │  │
│  │ Isolation│  │ Manager  │  │ Log      │  │ Manager    │  │
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘  │
└─────────────────────────────────────────────────────────────┘
       │             │             │              │
       ▼             ▼             ▼              ▼
┌─────────────────────────────────────────────────────────────┐
│                  Horizontal Scaling Layer                    │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
│  │ Redis    │  │ Postgres │  │ Workers  │  │ Distributed│  │
│  │ Cache    │  │ Replicas │  │ (Pool)   │  │ Locks      │  │
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘  │
└─────────────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│                    Observability Stack                       │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
│  │ Prometheus│  │ Grafana  │  │ Jaeger   │  │ OpenTelemetry│
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.11+
- Docker & Docker Compose (for full stack)
- Redis (for caching/sessions)
- PostgreSQL (for persistence)

### Installation

```bash
# Clone and install
git clone <repo>
cd NEW/sessionlock-enterprise

# Install dependencies
make install

# Generate synthetic data
make data

# Run evaluation
make eval

# Generate paper figures/tables
make paper
```

### Docker Deployment (Full Stack)

```bash
# Start all services
make docker-up

# View logs
make docker-logs

# Access services:
# - API: http://localhost:8000
# - Grafana: http://localhost:3000 (admin/admin)
# - Jaeger: http://localhost:16686
# - Prometheus: http://localhost:9090
# - MinIO: http://localhost:9001 (minioadmin/minioadmin)

# Stop
make docker-down
```

### Local Development

```bash
# Run API server
python -m sessionlock.api.main

# Run worker
python -m sessionlock.worker

# Run tests
make test

# Run attack simulator
make attacks
```

## API Reference

### Risk Assessment

```bash
POST /api/v1/risk/assess
{
  "user_id": "user123",
  "tenant_id": "default",
  "session_id": "sess_abc",
  "ip": "192.168.1.1",
  "user_agent": "Mozilla/5.0...",
  "sensitivity": "standard",
  "biometrics": {
    "keystrokes": [{"dwell_time": 100, "flight_time": 50, "timestamp": 1234567890}],
    "mouse": [{"x": 100, "y": 200, "velocity": 10, "acceleration": 2, "timestamp": 1234567890}],
    "touch": []
  }
}
```

Response:
```json
{
  "action": "allow",
  "risk_score": {
    "combined_score": 0.15,
    "heuristic_score": 0.1,
    "behavioral_score": 0.05,
    "threat_score": 0.0,
    "biometric_score": 0.1,
    "confidence": 0.85,
    "threshold": 0.3,
    "exceeds_threshold": false,
    "anomalies": []
  },
  "reason": "Low risk session",
  "requires_totp": false,
  "session_id": "sess_abc"
}
```

### Step-up Verification

```bash
POST /api/v1/sessions/{session_id}/verify
{
  "user_id": "user123",
  "tenant_id": "default",
  "totp_code": "123456"
}
```

### Biometric Collection

```bash
POST /api/v1/biometrics/collect
{
  "user_id": "user123",
  "tenant_id": "default",
  "session_id": "sess_abc",
  "keystrokes": [...],
  "mouse": [...],
  "touch": [...]
}
```

### Threat Intelligence Check

```bash
POST /api/v1/threat/check
{
  "ip": "1.2.3.4",
  "tenant_id": "default"
}
```

### Analytics

```bash
GET /api/v1/analytics/summary
```

## SDKs

### Python

```python
from sessionlock_sdk import SessionLockClient

async with SessionLockClient("http://localhost:8000", api_key="your-key") as client:
    assessment = await client.assess_risk(
        user_id="user123",
        session_id="sess_abc",
        context={"ip": "192.168.1.1", "user_agent": "Mozilla/5.0"}
    )
    print(assessment.action, assessment.risk_score.combined_score)
```

### JavaScript/TypeScript

```typescript
import { SessionLockClient } from '@sessionlock/sdk';

const client = new SessionLockClient('http://localhost:8000', 'your-api-key');
const assessment = await client.assessRisk('user123', 'sess_abc', {
  ip: '192.168.1.1',
  user_agent: 'Mozilla/5.0'
});
```

### Go

```go
import "github.com/sessionlock/sdk-go"

client := sessionlock.NewClient("http://localhost:8000", "your-api-key")
assessment, err := client.AssessRisk(ctx, "user123", "sess_abc", "default", map[string]interface{}{
    "ip": "192.168.1.1",
    "user_agent": "Mozilla/5.0",
}, nil)
```

## Evaluation

The evaluation pipeline generates synthetic attack data and benchmarks multiple detection approaches:

```bash
# Full evaluation with figures
make eval

# Ablation study
make ablation

# Generate paper assets
make paper
```

### Attack Types Tested

1. **Credential Stuffing** - High-volume login attempts
2. **Session Hijack** - Session token theft and reuse
3. **IP Rotation** - Rapid IP changes (VPN/proxy)
4. **User Agent Spoofing** - Device fingerprint manipulation
5. **Insider Threat** - Legitimate credentials, anomalous behavior
6. **Behavioral Mimicry** - Attempted biometric imitation

### Baselines

- **Heuristic** - Rule-based velocity/geo/fingerprint checks
- **Isolation Forest** - Unsupervised anomaly detection
- **LOF** - Local Outlier Factor
- **Supervised RF** - Random Forest on labeled data

### Metrics

- F1 Score, AUC-PR, Precision@K
- Latency (p50, p95, p99)
- Cold-start performance
- SHAP explainability

## Multi-Tenancy

Each tenant gets:
- Isolated data storage (encrypted)
- Independent RBAC policies
- Separate audit log with hash chaining
- Custom threat intel providers
- Configurable sensitivity thresholds

## RBAC Roles

| Role | Permissions |
|------|-------------|
| Admin | Full tenant management, user management, settings |
| Analyst | View analytics, export data, view audit logs |
| Operator | Trigger responses, manage sessions |
| Auditor | Read-only audit log access |

## Audit Log

Immutable Merkle-chain audit log:
- Every event cryptographically linked to previous
- Tamper-evident with O(1) verification
- Hash chain: `H(event_n || H(event_{n-1}))`

## Observability

### Metrics (Prometheus)
- Request latency histograms
- Risk assessment counters by action
- Component risk scores
- Threat intel hit rates
- Biometric sample rates
- Model inference latency
- Active sessions gauge

### Tracing (Jaeger/OpenTelemetry)
- Full request traces
- Risk engine spans
- Threat intel provider calls
- Database queries
- Redis operations

### Logging (Structured JSON)
- Request/response logging
- Risk assessment decisions
- Audit events
- Error tracking with context

## Attack Simulation

Test your deployment against realistic attacks:

```bash
# Run all scenarios
python -m attacks.simulator --url http://localhost:8000 --scenario all

# Specific scenario
python -m attacks.simulator --url http://localhost:8000 --scenario credential_stuffing

# With custom reps
python -m attacks.simulator --url http://localhost:8000 --scenario all --reps 5
```

## Configuration

Environment variables:

```bash
SESSIONLOCK_ENV=production
SESSIONLOCK_SECRET_KEY=your-secret-key-32-chars-min
SESSIONLOCK_DATABASE_PATH=/data/sessionlock.sqlite3
SESSIONLOCK_REDIS_URL=redis://localhost:6379/0
SESSIONLOCK_POSTGRES_DSN=postgresql://user:pass@localhost:5432/sessionlock
SESSIONLOCK_JAEGER_ENDPOINT=http://localhost:14268/api/traces
SESSIONLOCK_OTLP_ENDPOINT=http://localhost:4317
SESSIONLOCK_LOG_LEVEL=INFO
SESSIONLOCK_MOCK_THREAT_INTEL=true
```

## Project Structure

```
sessionlock-enterprise/
├── sessionlock/
│   ├── api/           # FastAPI REST API
│   ├── core/          # Risk, Response, Biometrics, Session engines
│   ├── tenant/        # Multi-tenancy, RBAC, Audit log
│   ├── threat_intel/  # Threat intelligence providers
│   ├── observability/ # Metrics, Tracing, Logging
│   ├── scaling.py     # Horizontal scaling utilities
│   └── worker.py      # Background worker
├── evaluation/
│   ├── datasets/      # Synthetic data generator
│   ├── baselines/     # Detection baselines
│   ├── metrics/       # Evaluation metrics
│   └── experiments/   # Experiment runner
├── attacks/           # Attack simulator
├── sdk/
│   ├── python/        # Python SDK
│   ├── javascript/    # TypeScript SDK
│   └── go/            # Go SDK
├── tests/             # Unit & integration tests
├── grafana/           # Grafana dashboards & datasources
├── scripts/           # Database init scripts
├── paper/             # Paper generation (figures/tables)
├── docker-compose.yml # Full local stack
├── Dockerfile         # Container image
├── Makefile           # Common commands
└── pyproject.toml     # Python package config
```

## Research & Paper

The `paper/` directory contains scripts to generate publication-ready figures and LaTeX tables from evaluation results.

```bash
make paper
# Outputs:
# - paper/figures/*.pdf
# - paper/tables/*.tex
```

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make changes with tests
4. Run `make test` and `make lint`
5. Submit a pull request

## Support

For issues and questions, open a GitHub issue or contact the Vidhyantra AI team.
### Connect an organization website

Sign in as a workspace admin and open **Connected websites**. Register the origin and copy the one-time key into the website server’s secrets. Each key is scoped to its application. The console and the website use separate sign-in sessions.

| Website server event | SessionLock call | Enforcement |
| --- | --- | --- |
| Successful sign-in | `POST /api/integrations/v1/baseline` | Capture the reference context before granting access. |
| Protected request | `POST /api/integrations/v1/check` | Continue only on HTTP 200 with state `active`. Route 403 to step-up, 423 to recovery, and 401 with a session state to sign-in. Treat unexpected responses and outages as blocked. |
| Successful reauthentication for a challenged or paused session | `POST /api/integrations/v1/recover` | Supply a new opaque reference in `replacement`, then rotate the website session after HTTP 201. |

Send the key in `Authorization: Bearer ...` and the opaque server-generated reference in `X-Session-Reference`. Use JSON with `ip`, `device`, and optional `typing_ms`, `requests_per_minute`, and `failed_auth_attempts`. Resolve the IP from your server or configured trusted proxy. Send aggregate timing with user consent when it is available. SessionLock derives country, ASN, and public/private address scope server-side. Deploy the API behind HTTPS or over an authenticated private network that your website server can reach.

Admins can register websites, rotate or disable keys, and revoke individual sessions. Auditors can view baselines, drift, and the evidence timeline, and export the records as JSON. The practice portal includes synthetic corporate, residential, mobile, VPN, cloud, and IPv6 profiles.

For a separate local website, register `http://localhost:8010`. Set `SESSIONLOCK_WEBSITE_KEY`, `SESSIONLOCK_PORTAL_PASSWORD`, and `SESSIONLOCK_PORTAL_TOTP` (a Base32 authenticator secret) in your shell. With SessionLock running, launch the sample from the repo root:

```sh
.venv/bin/python -m uvicorn connected_portal:app --app-dir demo_app/examples --host 127.0.0.1 --port 8010
```

Open `http://localhost:8010`, sign in, and request the protected resource with different profiles. The example keeps its sessions in memory and simulates telemetry to demonstrate the integration. Monitor the resulting baseline and decisions in the registered website’s workspace.

### Set session policies and manage containment

Open **Policy studio** as an administrator. Choose **SessionLock workspace**, **Connected websites default**, or a specific website. Website overrides take priority. Sites without an override use the connected default when published and otherwise inherit the workspace policy.

Set ascending scores for step-up, pause, and revoke on the 0–100 scale. The balanced preset uses 32, 75, and 95. The first matching drift rule can choose an enforcement action directly or defer to the score. Use **Preview changes** to compare outcomes on synthetic scenarios before publishing. Version history can restore previous settings as a new audited revision.

Open **Manage workspace sessions** or select a connected session in the website console. **Pause session** places an administrative hold. **Allow verified recovery** lets the affected user reauthenticate and rotate the session. **Revoke** ends the session and requires a fresh sign-in. For website integrations, check the response state alongside HTTP 423. A `held` session waits for an administrator, and a `paused` session can start the website's verification flow.

### Demonstrate session recovery and enforcement

1. Sign in to the demo workspace and open **Policy studio**. Set the step-up, restriction, pause, and revocation scores in ascending order. Scores below step-up allow access. Set a direct action for browser user-agent changes or use the score thresholds. Preview and publish the policy.
2. Open **Session inspection**. The baseline and observed browser and network values are recorded. Change the user agent for the actual browser request and reload, or use **Browser override**. The local demo also provides a **VPN exit relocation** preset that submits a simulated context to the active policy.
3. Recover a challenged or paused session through the verification screen. An enrolled passkey can recover and rotate the session. Authenticator recovery uses the current code and also asks for the password on a paused session.
4. Start another challenge. Select **Cancel verification** three times. The server records each cancellation and revokes the old token on the third. The login page explains why the session ended. The dashboard and audit trail show the recorded decision.

A VPN only changes the live evaluation when the server observes a different client address. Loopback traffic stays local. The VPN preset changes policy input for the current session in the demo workspace, with the event marked as simulated.
