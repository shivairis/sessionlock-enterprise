"""Run isolated tests and publish a redacted, source-bound review report."""

import json
import argparse
import hashlib
import os
import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "demo_app"))
from app.verification_artifacts import source_fingerprint


def model_evidence():
    report = json.loads((ROOT / "demo_app/app/research_evidence.json").read_text())
    artifact = hashlib.sha256((ROOT / "instance/models/triage-v4.joblib").read_bytes()).hexdigest()
    return {"version": report["risk"]["candidate"]["version"],
            "artifact_sha256": artifact,
            "artifact_matches_report": artifact == report["provenance"]["candidate_sha256"],
            "cohort": "Previously withheld synthetic scenarios; not production traffic",
            "modes": report["risk"]["cohorts"]["withheld_scenarios"]["modes"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-only", action="store_true", help="Verify security code independently of ongoing visual design")
    arguments = parser.parse_args()
    scope = "security" if arguments.security_only else "project"
    prefix = "security-" if arguments.security_only else ""
    destination = ROOT / "work/verification"
    destination.mkdir(parents=True, exist_ok=True)
    before = source_fingerprint(scope=scope)
    started = datetime.now(timezone.utc).isoformat()
    clock = perf_counter()
    # Tests use disposable databases; never initialize, seed or reset the user's database.
    command = [sys.executable, "-m", "pytest", "-q", "--junitxml=" + str(destination / (prefix + "tests.xml"))]
    if arguments.security_only:
        command.extend("tests/" + filename for filename in (
            "test_api.py", "test_assistant.py", "test_biometrics.py", "test_connected_websites.py",
            "test_demo.py", "test_enforcement.py", "test_passkeys.py", "test_policy_studio.py",
            "test_quality_upgrade.py", "test_research_policy.py", "test_restart_persistence.py",
            "test_risk_engine.py", "test_session_review.py", "test_tenant_isolation.py"))
    with tempfile.TemporaryDirectory(prefix="sessionlock-verification-") as isolated:
        environment = {**os.environ, "SESSIONLOCK_AUDIT_CHECKPOINT_DIR": str(Path(isolated) / "checkpoints"),
                       "SESSIONLOCK_REQUIRE_HTTPS": "0", "SESSIONLOCK_OTP_REPLAY_PROTECTION": "0"}
        with (destination / (prefix + "tests.log")).open("w") as log:
            result = subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT)
    elapsed = perf_counter() - clock
    suites = ET.parse(destination / (prefix + "tests.xml")).getroot().findall("testsuite")
    counts = {key: sum(int(suite.attrib.get(key, 0)) for suite in suites)
              for key in ("tests", "failures", "errors", "skipped")}
    cases = [{"name": case.attrib.get("classname", "") + "." + case.attrib.get("name", ""),
              "status": "failed" if case.find("failure") is not None else
                        "error" if case.find("error") is not None else
                        "skipped" if case.find("skipped") is not None else "passed"}
             for suite in suites for case in suite.findall("testcase")]
    report = {"schema": 1, "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
              "duration_seconds": round(elapsed, 2), "python": platform.python_version(),
              "source_sha256": before, "stable_source": before == source_fingerprint(scope=scope), "scope_id": scope,
              "exit_code": result.returncode, **counts, "cases": cases, "model_evaluation": model_evidence(),
              "scope": ("Security source and authentication scripts; visual design, HTML templates and decorative scripts excluded"
                        if arguments.security_only else "Automated local prototype checks against disposable test databases"),
              "limitations": ["A real device's fingerprint/passkey prompt requires manual confirmation.",
                              "Redis-dependent checks may skip when Redis is unavailable.",
                              "Synthetic model results do not establish production detection rates.",
                              "Passing tests are not an independent penetration test or certification."]}
    if arguments.security_only:
        report["limitations"].append("This security report does not validate ongoing visual design changes or HTML presentation.")
    with tempfile.NamedTemporaryFile(mode="w", dir=destination, delete=False) as staged:
        json.dump(report, staged, indent=2)
        temporary = staged.name
    os.replace(temporary, destination / (prefix + "report.json"))
    print(json.dumps({key: report[key] for key in (*counts, "duration_seconds", "stable_source", "exit_code")}))
    return result.returncode if report["stable_source"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
