# Artifact Index

| Area | Artifact | Purpose |
|---|---|---|
| Contract | `docs/SESSION_RISK_API.md` | Integration contract |
| Contract | `docs/SESSION_RISK_STATE_MACHINE.md` | State transitions and client invariants |
| Contract | `docs/session-risk-openapi.yaml` | Machine-readable schema |
| Conformance | `scripts/conformance_check.py` | 9-check live contract verification |
| SDK | `sdk/python/sessionlock_risk.py` | Reference Python client |
| SDK | `sdk/python/fastapi_middleware.py` | Reference FastAPI guard |
| SDK | `sdk/javascript/sessionlock-risk.mjs` | Reference JS client |
| SDK | `sdk/javascript/express-middleware.mjs` | Reference Express guard |
| Reference app | Meridian portal (separate repo) | Independent deployed integration |
| Reference app | `examples/reference_checkout/` | Independent local integration #2 |
| Evaluation | `results/results.json` | Legacy model comparison |
| Evaluation | `demo_app/app/research_evidence.json` | Withheld/shift cohorts + CMU verifier |
| Evaluation | `results/decision_quality/decision_quality_report.md` | Cost/operating-point summary |
| Adversarial | `scripts/adversarial_eval.py` | Deterministic adaptive stress test |
| Adversarial | `results/adversarial/adversarial_report.md` | Generated adversarial findings |
| Privacy | `docs/PRIVACY_THREAT_MODEL.md` | Data inventory, retention, threats |
| Study | `docs/STUDY_PROTOCOL.md` | IRB/consent-ready human evaluation protocol |
| Production | `docs/PRODUCTION_RUNBOOK.md` | Deployment/ops checklist |
| Production | `deploy/docker-compose.prod.yml` | Reference managed topology |
