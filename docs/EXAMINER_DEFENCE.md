# Examiner defence

Every claim below is backed by an artifact in this repository. The rule for
the viva: **state the limitation first, then the evidence that bounds it.**
That is what separates a measured project from an overclaimed one.

---

## 1. “Your precision is 0.515, so half your alerts are wrong.”

**Answer.** Precision is not a property of the model; it is a property of the
threshold *and* the attack prevalence. The 0.515 figure is the legacy table at
a fixed 0.5 cut-off on a 21.9% attack cohort (`results/results.json`). The
shipped evaluation reports two operating points chosen by a benign-interruption
budget:

| Cohort | Policy | Benign interrupted | Attacks interrupted | AUC |
|---|---|---|---|---|
| Matched | Legacy | 45.7% | 97.0% | 0.993 |
| Matched | Research preset | **0.56%** (10 / 1,800) | 78.4% | 0.989 |
| Withheld scenarios | Research preset | **12.3%** | **88.9%** | 0.951 |

**Show them:** Intelligence → “Withheld scenario evaluation”. The 72% preset
threshold was selected on development data at a 5% benign-interruption budget,
not tuned on the test set.

**If pressed:** the honest sentence is “we ship a conservative and an
aggressive operating point and let policy choose; we do not claim production
precision from a synthetic cohort.”

---

## 2. “Synthetic data — the model learned your generator.”

**Answer.** We test exactly that. `withheld_scenarios` uses different scenario
parameters and independent random seeds, and `previously_exposed_shift` is a
separate stress cohort. Performance degrades the way it should — AUC 0.989 on
matched, 0.951 withheld, 0.917 shifted — but attack coverage stays at 88.9%
with 12.3% benign interruptions on withheld traffic.

**Show them:** Intelligence → “Withheld scenario evaluation”, plus
“Feature removal experiment” (ablations show which inputs carry the signal).

**If pressed:** “Synthetic evaluation bounds behaviour, it does not establish
production accuracy. A prospective deployment study is stated future work.”

---

## 3. “Behavioural biometrics is just one scalar.”

**Answer.** The live path now measures three independent timing channels in the
browser (`demo_app/static/sessionlock-sdk.js`):

- **Dwell** — key-down to key-up (how long a key is held).
- **Flight** — previous key-up to next key-down.
- **Digraph** — key-down to key-down between consecutive keys.

Each channel is enrolled as a per-user mean and standard deviation; deviation
is the mean normalised z-score across channels, clamped to `[0, 1]`
(`summarize_features` / `profile_deviation`). Enrolment requires at least 30
dwell and 30 flight samples. Keystroke *content* is never stored or
transmitted — only timings.

Separately, the ordered-timing verifier is evaluated on the public CMU
keystroke benchmark: 31 held-out participants, threshold frozen on 20
development participants.

| Metric | Value | 95% interval |
|---|---|---|
| ROC AUC | 0.907 | — |
| Equal error rate | 17.3% | — |
| Genuine flagged | 6.0% | 4.5–8.0% |
| Different typist flagged | 57.9% | 45.1–70.2% |

**Show them:** `/biometrics` → “Verification evidence”, and the Intelligence
page for the full protocol note.

**If pressed:** be precise — the live product uses passive summary statistics;
the ordered fixed-text verifier is an offline research result. They are
reported separately on purpose.

---

## 4. “Threat intelligence is mocked.”

**Answer.** Mock data can no longer appear silently. The engine builds
providers from environment keys:

- `ABUSEIPDB_API_KEY` → AbuseIPDB
- `CROWDSEC_API_KEY` → CrowdSec CTI
- `ALIENVAULT_API_KEY` → AlienVault OTX
- always → operator-maintained `instance/blocklist.json`

`MockProvider` is only added when `SESSIONLOCK_ALLOW_MOCK_INTEL=1`, and every
result it returns carries `is_mock: true`. `GET /api/v1/threat/status` and
`/health` report the active mode (`live`, `local`, `simulated`, `unavailable`).

**Show them:** hit `/api/v1/threat/status` live; it names the providers.

**If pressed:** “with no keys configured the mode is `local`, and the UI says
so. We never present simulated reputation as live intelligence.”

---

## 5. “Your demo dies if the laptop sleeps or the tunnel rotates.”

**Answer.** Five mitigations, each testable:

1. Meridian session state is written to SQLite after every request
   (`DurableSessions`), so a restart no longer signs everyone out.
2. The tunnel is supervised by a **launchd** agent
   (`~/Library/LaunchAgents/com.sessionlock.meridian-tunnel.plist`). That
   guarantees exactly one instance, restarts it after sleep or crash, and stops
   two copies from fighting over the tunnel — the earlier cause of URL churn.
3. The public address is republished to a small public feed, and the portal
   resolves it at runtime. A tunnel restart therefore needs **no redeploy**;
   measured recovery: tunnel killed → new address published → portal followed
   it, with no deployment.
4. `/healthz` on Meridian reports console reachability, the address source and
   the deployed commit, without secrets.
5. Login **fails closed with an explicit message** instead of looping between
   `/login` and `/app` when the engine is unreachable.

**If pressed:** “the tunnel is a demo convenience, not the architecture. The
contract is server-to-server and `scripts/conformance_check.py` proves it
against any host — it passes 9/9 through this tunnel today.”

---

## 6. “There are secrets in the repository.”

**Answer.** The repository is **private**, and the only credential is one demo
tenant's server-to-server key. It is there so the hosted demo can be
reproduced without dashboard access. The application supports the production
path: configuration is read from `MERIDIAN_ENV_FILE`, then
`/etc/secrets/meridian.env` (a platform secret file), then the bundled file —
only the last is a demo convenience. No third-party API keys, no customer data
and no production credentials are stored anywhere in the repository.

**If pressed:** “rotate the key in the console and every session it created is
invalidated immediately; the portal fails closed rather than continuing on a
stale credential. In production the key lives in the platform secret file, and
that path is already implemented and documented in `SECURITY.md`.”

**Do not claim** the repo never contained a key: git history does. Say the
repository is private, the key is tenant-scoped, rotation invalidates it, and
the managed-secret path is implemented.

---

## 7. “Continuous authentication is twenty years old — where is the novelty?”

**Answer.** The novelty is not the classifier; it is the **contract**. We
specify and conformance-test a vendor-neutral session-risk interface
(`docs/SESSION_RISK_API.md` + `scripts/conformance_check.py`) that any website
can implement, with explicit degradation semantics — verify, paused, sign in
again — and a reference client (Meridian) that shares no code, database, or
model. The contribution is “session risk as a service”, demonstrated end to
end.

**Show them:** the spec, the conformance run, and Meridian reacting to a real
policy decision.

---

## Numbers to memorise

| Thing | Value |
|---|---|
| Dataset | 605,984 rows · 100 users · 7 attack types |
| Split | per-user temporal 60/20/20 |
| Withheld AUC / detection / benign interruption | 0.951 / 88.9% / 12.3% |
| Conservative preset false interruptions | 0.56% (10 / 1,800) |
| CMU verifier EER | 17.3% |
| Inference p95 | 6.9 ms |
| Conformance suite | 9/9 checks against the live host |
| Test suite | 137 collected, 134 passed, 3 skipped |

## Sentences to avoid

- “Half our alerts are false.” → say “precision at the legacy 0.5 cut-off on a
  22% attack cohort; the shipped preset is chosen by interruption budget.”
- “Real-time threat intelligence.” → say “provider-backed when keys are
  configured; local blocklist otherwise.”
- “Behavioural biometrics identifies the user.” → say “a typing-timing signal
  that contributes to a risk decision.”
- “Production-ready.” → say “evaluated on synthetic and public benchmarks;
  production validation is future work.”
