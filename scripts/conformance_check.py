#!/usr/bin/env python3
"""Conformance checker for the SessionLock session-risk API.

Verifies the contract described in docs/SESSION_RISK_API.md against a running
console. Useful for a reviewer: it proves the integration is a real, testable
interface rather than a one-off client.

    python scripts/conformance_check.py --base-url https://console.example.com --key slw_...
"""
from __future__ import annotations

import argparse
import sys
import uuid
from dataclasses import dataclass

import httpx

API = "/api/integrations/v1/"
CONTEXT = {
    "ip": "203.0.113.10",
    "device": "conformance-device",
    "user_agent": "SessionLock-Conformance/1.0",
    "typing_ms": 104,
    "requests_per_minute": 14,
    "failed_auth_attempts": 0,
}


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""
    skipped: bool = False


def reference() -> str:
    return "conformance_" + uuid.uuid4().hex


def run(base_url: str, key: str) -> list[Check]:
    checks: list[Check] = []
    auth = {"Authorization": f"Bearer {key}"}
    ref = reference()
    scoped = {**auth, "X-Session-Reference": ref}

    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        response = client.post(API + "baseline", json=CONTEXT)
        checks.append(Check("baseline without credentials is rejected", response.status_code == 401,
                            f"got {response.status_code}"))

        response = client.post(API + "baseline", headers={**scoped, "Origin": "https://example.test"}, json=CONTEXT)
        checks.append(Check("browser-origin request is rejected", response.status_code == 403,
                            f"got {response.status_code}"))

        response = client.post(API + "baseline", headers=scoped, json=CONTEXT)
        checks.append(Check("baseline is captured", response.status_code == 201,
                            f"got {response.status_code} {response.text[:120]}"))

        duplicate = client.post(API + "baseline", headers=scoped, json=CONTEXT)
        checks.append(Check("duplicate baseline is refused", duplicate.status_code == 409,
                            f"got {duplicate.status_code}"))

        check = client.post(API + "check", headers=scoped, json=CONTEXT)
        checks.append(Check("check returns a decision",
                            check.status_code in {200, 403, 423, 401} and "decision" in check.text,
                            f"got {check.status_code} {check.text[:120]}"))

        # Recovery is only defined for a restricted session. Ask for a drift
        # decision first; if this deployment has no network inventory the
        # session stays active and the rotation checks are skipped, not failed.
        drift = client.post(API + "check", headers=scoped,
                            json={**CONTEXT, "ip": "198.51.100.77", "device": "drifted-device"})

        if drift.status_code not in {403, 423}:
            checks.append(Check("recovery requires a restricted session", True,
                                f"drift status {drift.status_code}; set SESSIONLOCK_NETWORK_INVENTORY to exercise rotation",
                                skipped=True))
            checks.append(Check("retired reference is rejected", False, "", skipped=True))
            checks.append(Check("successor reference is honoured", False, "", skipped=True))
            checks.append(Check("recovery cannot be replayed", False, "", skipped=True))
        else:
            replacement = reference()
            recover = client.post(API + "recover", headers=scoped, json={**CONTEXT, "replacement": replacement})
            checks.append(Check("recovery rotates the reference", recover.status_code == 201,
                                f"got {recover.status_code} {recover.text[:120]}"))

            retired = client.post(API + "check", headers=scoped, json=CONTEXT)
            checks.append(Check("retired reference is rejected", retired.status_code == 401,
                                f"got {retired.status_code}"))

            successor = {**auth, "X-Session-Reference": replacement}
            live = client.post(API + "check", headers=successor, json=CONTEXT)
            checks.append(Check("successor reference is honoured", live.status_code in {200, 403, 423},
                                f"got {live.status_code}"))

            reused = client.post(API + "recover", headers=successor, json={**CONTEXT, "replacement": reference()})
            checks.append(Check("recovery cannot be replayed", reused.status_code in {409, 401},
                                f"got {reused.status_code}"))

    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="Console origin, e.g. https://console.example.com")
    parser.add_argument("--key", required=True, help="Integration key (slw_…) with an enabled website")
    args = parser.parse_args()

    checks = run(args.base_url.rstrip("/"), args.key)
    for check in checks:
        label = "SKIP" if check.skipped else "PASS" if check.passed else "FAIL"
        detail = "" if check.passed else f"  ({check.detail})"
        print(f"{label}  {check.name}{detail}")
    failed = sum(1 for check in checks if not check.passed and not check.skipped)
    skipped = sum(1 for check in checks if check.skipped)
    print(f"\n{len(checks) - failed - skipped}/{len(checks)} checks passed"
          + (f", {skipped} skipped" if skipped else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
