# Human Evaluation Protocol (IRB/Consent-Ready Template)

**Status:** Protocol template — no human-subject data has been collected yet.  
**Purpose:** Replace synthetic-only evidence with a modest, ethical, real-user evaluation of SessionLock’s session-risk decisions.

## 1. Study question

Can SessionLock detect simulated account-takeover behaviour during normal web tasks while keeping benign interruption and user frustration low?

## 2. Design

| Item | Plan |
|---|---|
| Type | Within-subjects lab study with consented red-team scenarios |
| Participants | 20–30 adults (pilot: 8–12) |
| Duration | 45–60 minutes per participant, plus optional 7-day passive follow-up only with explicit separate consent |
| Environment | Instrumented demo app + SessionLock console; no real banking/employer accounts |
| Compensation | Fixed, not contingent on “passing” security checks |

## 3. Eligibility and ethics

- Adults able to give informed consent.
- Exclude participants who cannot safely use a keyboard/mouse/touch device as required by the task.
- No deception that causes harm; simulated attacks are explained during debrief.
- Participants may withdraw at any time; withdrawal deletes identifiable raw data unless already anonymized/aggregated.
- Obtain IRB/ethics review before any recruitment or data collection. This document is a protocol draft, not IRB approval.

## 4. Consent

Consent must be separate and explicit for:

1. **Task participation** — completing normal tasks in a demo application.
2. **Behavioral timing collection** — dwell/flight/digraph/pointer timing summaries. **No key content, passwords, message text, or form contents recorded.**
3. **Red-team simulation** — a researcher performing scripted takeover actions in a controlled session.
4. **Optional retention** — retaining anonymized aggregate features for model evaluation; raw events deleted after the retention window.

The consent form must state: purpose, procedures, risks, benefits, data categories, retention, deletion process, who can access data, and that declining optional collection does not affect compensation.

## 5. Data collected

| Category | Collected | Not collected |
|---|---|---|
| Behavioral timing | Dwell, flight, digraph, pointer velocity summaries; sample counts; timestamps | Key values, typed text, passwords, OTPs, clipboard, screenshots |
| Session context | Synthetic session ID, role, device class, coarse network category, request rates | Real IP geolocation beyond coarse lab/VPN category, personal identifiers |
| Decisions | Risk score, action, reason code, rule/policy, latency | Raw third-party threat-intel payloads with PII |
| User experience | Post-task survey: interruption clarity, frustration, trust, perceived safety | — |
| Ground truth | Scenario label: benign / scripted attack type / recovery | — |

## 6. Tasks

### Benign tasks (all participants)
- Sign in, view dashboard, review transactions, send a normal transfer, update a benign setting.
- Natural pauses and typing variation allowed.

### Scripted red-team scenarios (controlled, consented)
- **Credential misuse**: unfamiliar device/network context after baseline.
- **Session drift**: sudden IP/device/user-agent change.
- **Behavioral mismatch**: scripted rapid navigation or unusual timing profile.
- **Slow-and-low**: low-rate sensitive actions over time.
- **Recovery**: legitimate user completes step-up and rotates session.

No scenario uses real stolen credentials, real malware, or attacks against third-party systems.

## 7. Metrics

### Security
- Attack detection rate / recall by scenario.
- Time to first protective action.
- Recovery success rate after legitimate step-up.

### User harm
- Benign interruption rate (challenge / pause / revoke on benign tasks).
- False interruption burden per participant/session.
- Task completion rate and time.

### Experience
- NASA-TLX-lite or 5-point Likert: frustration, clarity, trust, perceived safety.
- Qualitative debrief notes (coded, anonymized).

### System
- p50/p95 decision latency.
- Conformance pass rate for integration contract.
- Audit completeness (every decision has reason/rule/timestamp).

## 8. Analysis plan

- Pre-register primary metrics before data collection: benign interruption rate, attack detection rate, task completion, frustration score.
- Report 95% confidence intervals (bootstrap by participant where appropriate).
- Report per-participant false-positive burden, not only aggregate.
- Compare operating points (legacy/conservative/aggressive) using the same cost model.
- Do **not** tune thresholds on the evaluation participants’ labeled attacks; development/tuning and evaluation partitions must be separated.
- Publish a limitations section even if results are positive.

## 9. Data handling

- Assign random participant IDs; keep identity key separate from research data.
- Encrypt raw data at rest; access limited to named study staff.
- Default raw retention: 30 days after verification of aggregates; aggregates retained per consent.
- Deletion requests honored for identifiable data; anonymized aggregates may be irreversibly de-identified.
- No data sold or used for advertising.

## 10. Stop rules

Pause the study if:
- any participant reports distress beyond minimal inconvenience;
- a software fault exposes unintended data;
- benign interruption rate exceeds a predeclared safety threshold (e.g., >30% of benign task blocks interrupted) in pilot.

## 11. Deliverables

- Anonymized aggregate dataset schema.
- Decision-quality report: detection, benign interruption, per-participant burden, latency, calibration.
- Qualitative usability summary.
- Updated limitations section in `docs/EXAMINER_DEFENCE.md` / presentation.
