# SessionLock: implementation and evidence guide

## Demonstration sequence

1. Sign in at http://localhost:8001 and identify the workspace and role.
2. Open Session inspection. Explain baseline versus current observations and unavailable signals.
3. Trigger one local inspection scenario. These controls generate explicitly simulated observations; the resulting restriction applies to the actual authenticated demo session.
4. Confirm a protected request is blocked. Browser blur is only a visual indication; the server enforces access.
5. Recover with TOTP or an enrolled, origin-bound passkey. The application rotates the session token; the old token is rejected.
6. Show the matching audit event and policy version. Demonstrate revocation last because it ends access.
7. Explain Connected websites: the website backend captures a baseline, checks protected requests, enforces decisions, and performs its own user verification before calling recovery.
8. Open Verification evidence to show the current automated results, skips and source fingerprint. Open AI intelligence for evaluation protocols and trade-offs.

## Generate fresh verification

From the project root:

```bash
.venv/bin/python scripts/verify_project.py
```

When visual design work is still running, verify security separately:

```bash
.venv/bin/python scripts/verify_project.py --security-only
```

Open `/verification?scope=security`. This mode runs authentication, authorization, risk, connected-website, recovery, transfer, privacy and restart-persistence checks. It fingerprints backend source, tests, models and security-related browser scripts. HTML templates, CSS and the named decorative animation scripts are excluded. Consequently, a passing security report is not a claim that the evolving design has been validated. Changes to security code or passkey handlers still invalidate the security report.

The security runner writes `work/verification/security-report.json`, `security-tests.xml` and `security-tests.log`. The full project runner writes `work/verification/report.json`, `tests.xml` and `tests.log`. It uses disposable test databases and an isolated audit-checkpoint directory. It does not reset or seed the user's local database. The report excludes credentials, TOTP seeds, session tokens and test failure tracebacks. Detailed local logs are for debugging, not public distribution.

The console exposes the redacted report at `/verification` and `/api/verification/report` after role-authorized authentication. A source/model fingerprint mismatch marks the report as needing review. Model numbers are tied to the evaluated research artifact. The artifact check does not independently reproduce model training.

## Trust boundaries and security claims

| Boundary or threat | Implemented control | Limit |
|---|---|---|
| Stolen application session | Server-side state checks, contextual evaluation and enforced challenges/revocation | A takeover matching the original context may escape detection |
| Client changes page appearance | Protected routes independently check authenticated session state | Blur is presentation only |
| Browser/user-agent spoofing | Evidence is evaluated with other signals and explicit rules | User agent is a proxy, not hardware attestation |
| Replayed recovery or transfer approval | Browser-bound single-use WebAuthn challenges, conditional state transitions, session rotation and bound transfer fields | Real device availability still needs a browser check |
| Authentication guessing | Persistent login, passkey ceremony and transfer-TOTP request limits; session recovery failure limits | Distributed abuse and operational tuning need deployment testing |
| Cross-site browser writes | Origin scheme/host validation, Fetch Metadata rejection and SameSite cookies | The server and its configured origin/proxy boundary must be trusted |
| Connected application access | Per-website secret key and scoped random session references | The connected backend is trusted to derive observations and verify users before recovery |
| Tenant access | Tenant-scoped queries and backend role checks | Not an independent authorization audit |
| Audit modification | Signed new events, chained evidence and external checkpoint support | Database, signing secret and checkpoints require separately protected storage |
| Behavioral privacy | Opt-in timing collection; passwords and OTP fields excluded; baseline clearing | Timing can vary with fatigue, injury or a different device |

## What is measured

Live console signals include observed IP/browser context, application request counts, known-account authentication failures over five minutes and a fixed activity window evaluated in the workspace timezone. Behavioral deviation is included only when consent, enrollment and recent usable samples are available. A user-agent change remains labelled as a device proxy in provenance. Connected websites supply their observations through their own trusted backend.

The research risk candidate is evaluated on synthetic scenarios with separate development and evaluation cohorts. Its report includes false interruptions, missed attacks, comparator models and feature-removal experiments. CMU fixed-text human timing experiments are separate from passive live summary collection; those protocols must not be presented as the same model or as production detection rates.

## Persistence proof

`tests/test_restart_persistence.py` starts a separate local server with a disposable SQLite database and random secrets. It creates a connected website and session, challenges the session, terminates the process, restarts it and confirms that the restriction persists. It then exercises recovery, rejection of the old reference, acceptance of the replacement and audit integrity. This covers durable console/connected-website records; it does not imply that the separate risk API's in-memory learned state survives restart.

## Manual confirmation

On 18 November 2026, the project owner confirmed that the enrolled passkey opens the fingerprint/device prompt in Chrome and verification returns to the dashboard. This is a user-confirmed device check, separate from the automated suite. A source-bound record is stored in `work/verification/manual-checks.json`.

## Remaining deployment evaluation

- Demonstrate at desktop and mobile widths with actual users.
- Evaluate on prospective real-world sessions, including legitimate network changes.
- Validate deployed HTTPS, trusted proxy handling, secret management, backups and operational recovery before making a production claim.
