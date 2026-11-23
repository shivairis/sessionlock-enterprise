# Session Risk State Machine

This document defines the portable state machine behind the Session Risk API. A conforming client renders outcomes; it does not invent them.

## States

| State | Meaning | Typical HTTP (check) | Client action |
|---|---|---:|---|
| `unknown` | No baseline for reference | 404 | Do not trust session; sign in/create baseline |
| `active` | Context acceptable | 200 | Continue |
| `challenged` | Verification needed | 403 | Run step-up; retry check after success |
| `restricted` | Access limited; retained until cleared | 403 | Show verify/restricted UX; do not auto-clear |
| `paused` | Administrative or policy hold | 423 | Show access paused; no retry loop |
| `revoked` | Session terminated | 401 | Destroy local session; sign in again |

## Transitions

```text
                 baseline
   (none) ─────────────────────▶ active
                                  │  │
                    drift/risk    │  │ admin/policy
                 ┌────────────────┘  └────────────────┐
                 ▼                                     ▼
            challenged/restricted                    paused
                 │                                     │
      step-up ok │ recover(new ref)            admin release
                 ▼                                     │
              active ◀─────────────────────────────────┘
                 │
        revoke / severe / invalid
                 ▼
              revoked ──▶ sign-in ──▶ baseline ──▶ active
```

## Invariants

1. **403 is retained, not advisory.** A challenged/restricted decision stays until cleared by recovery or administrative action.
2. **Recovery rotates reference.** Old reference becomes unusable; new reference gets a fresh baseline.
3. **401 means local session is dead.** Client must clear cookies/state.
4. **423 means stop retrying.** Show a paused state; do not hammer the API.
5. **404 means unknown, not forbidden.** Do not confuse with cross-tenant denial.
6. **No client-side risk interpretation.** The client renders the state; it does not expose scores/rules to end users.

## Conformance checks

`python scripts/conformance_check.py --base-url ... --key ...` verifies baseline, browser-origin rejection, duplicate baseline, check decision, recovery rotation, retired-reference rejection, successor honouring, and recovery replay refusal.
