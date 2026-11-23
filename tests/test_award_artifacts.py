import json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_adversarial_eval_generates_report(tmp_path):
    out = tmp_path / "adv"
    r = subprocess.run([sys.executable, "scripts/adversarial_eval.py", "--out", str(out)], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads((out / "adversarial_results.json").read_text())
    assert data["total"] == 7
    assert "attack_detection_rate" in data
    assert "threshold_sensitivity" in data
    assert (out / "adversarial_report.md").exists()


def test_decision_quality_report_generates():
    r = subprocess.run([sys.executable, "scripts/decision_quality_report.py"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    md = ROOT / "results/decision_quality/decision_quality_report.md"
    js = ROOT / "results/decision_quality/decision_quality_report.json"
    assert md.exists() and js.exists()
    data = json.loads(js.read_text())
    assert "legacy_fixed_threshold" in data
    assert "research_operating_points" in data


def test_reference_checkout_is_independent():
    app = (ROOT / "examples/reference_checkout/app.py").read_text()
    lines = [l.strip() for l in app.splitlines()]
    assert not any(l.startswith("import sessionlock") or l.startswith("from sessionlock") for l in lines)



def test_docs_exist():
    for p in [
        "docs/SESSION_RISK_API.md", "docs/SESSION_RISK_STATE_MACHINE.md", "docs/session-risk-openapi.yaml",
        "docs/PRIVACY_THREAT_MODEL.md", "docs/STUDY_PROTOCOL.md", "docs/PRODUCTION_RUNBOOK.md",
        "docs/ARTIFACT_INDEX.md", "sdk/python/sessionlock_risk.py", "sdk/javascript/sessionlock-risk.mjs",
    ]:
        assert (ROOT / p).exists(), p
