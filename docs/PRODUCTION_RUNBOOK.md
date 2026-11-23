# Production Runbook

This is a deployment checklist for taking the SessionLock demo to a managed environment. It does **not** make the current demo production-ready by itself.

## 1. Secrets

- Store `SESSIONLOCK_KEY`, DB credentials, provider keys, and session secrets in a secret manager / platform secret file.
- Never commit `.env` files with live credentials.
- Rotate integration keys on staff change, suspected exposure, or schedule. Rotation must invalidate old keys and sessions.

## 2. Deployment topology

- Run the console behind HTTPS with a managed reverse proxy.
- Use Postgres for persistent state; do not rely on SQLite for multi-instance deployments.
- Run workers/queues separately from request-serving API.
- Keep the integration API server-to-server only; reject browser-origin requests.

## 3. Observability

- Export OpenTelemetry traces/metrics/logs to your collector.
- Alert on: elevated 401/403/423 rates, conformance failures, decision latency p95, auth failures, audit write failures, tunnel/dependency outages.
- Keep audit logs tamper-evident and retained per policy.

## 4. Backups and restore

- Back up Postgres and audit storage on schedule.
- Test restore regularly. A backup never tested is not a control.
- Document RPO/RTO targets.

## 5. Rate limits and abuse controls

- Rate limit login, baseline/check/recover, and admin endpoints.
- Bound request body size and biometric sample counts.
- Apply per-tenant and per-key quotas.

## 6. Security checks before release

- [ ] Conformance suite passes against deployed host.
- [ ] No secrets in repo, images, logs, or browser responses.
- [ ] Integration keys are tenant-scoped and rotated.
- [ ] CORS/browser-origin protections verified.
- [ ] RBAC/tenant isolation tests pass.
- [ ] Retention/deletion jobs configured.
- [ ] Dependency scan and image scan clean or triaged.

## 7. Incident response

- Suspected key leak: rotate key, invalidate sessions, review audit, notify owners.
- Decision service outage: fail closed for protected routes; show explicit unavailable state.
- False-positive spike: lower enforcement level, inspect operating point, communicate, roll back policy.
