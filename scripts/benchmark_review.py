"""Reproduce the capstone's human-timing and policy benchmarks offline."""

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import numpy as np
from sklearn.metrics import roc_auc_score

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "demo_app"))

from app.intelligence import load_models
from app.live_security import profile_deviation, summarize_features
from app.policy import BEHAVIOR_DRIFT_THRESHOLD, RULE_ACTIONS
from app.policy_validation import compare_policies

CMU_SOURCE = "https://www.cs.cmu.edu/~keystroke/"
REVIEW_POLICY = {"challenge": .40, "restrict": .60, "revoke": .75, "score_revoke": .95,
                 "rules": RULE_ACTIONS}
MODEL_THRESHOLD = .85


def timings(path):
    sessions = defaultdict(list)
    with path.open(newline="") as file:
        rows = csv.DictReader(file)
        dwell = [key for key in rows.fieldnames if key.startswith("H.")]
        flight = [key for key in rows.fieldnames if key.startswith("UD.")]
        if len(dwell) != 11 or len(flight) != 10:
            raise ValueError("Expected the published CMU keystroke CSV columns")
        for row in rows:
            sessions[(row["subject"], int(row["sessionIndex"]))].append(
                (int(row["rep"]), [float(row[key]) * 1000 for key in dwell],
                 [float(row[key]) * 1000 for key in flight]))
    if len(sessions) != 51 * 8 or any(sorted(row[0] for row in session) != list(range(1, 51))
                                     for session in sessions.values()):
        raise ValueError("Expected 51 participants with eight complete sessions of 50 repetitions")
    return {key: sorted(rows) for key, rows in sessions.items()}


def feature_window(rows):
    dwell = [value for row in rows for value in row[1] if 10 < value < 1000]
    flight = [value for row in rows for value in row[2] if 10 < value < 1000]
    return {"keystroke_features": {"dwell_times": dwell, "flight_times": flight}}


def clustered_interval(rates):
    """Resample account owners so windows from one owner stay together."""
    if np.all(rates == 0) or np.all(rates == 1):
        return None
    rng = np.random.default_rng(4821)
    indices = rng.integers(len(rates), size=(2000, len(rates)))
    return [round(float(value), 4) for value in np.quantile(np.asarray(rates)[indices].mean(axis=1), [.025, .975])]


def measure_subjects(sessions, subjects):
    # Pair each enrolled owner with a different repeatable impostor, without reusing enrollment windows.
    permutation = list(np.random.default_rng(136).permutation(subjects))
    impostors = dict(zip(permutation, permutation[1:] + permutation[:1]))
    genuine, impostor = [], []
    for owner in subjects:
        enrollment = [*sessions[owner, 1][:20], *sessions[owner, 2][:20]]
        profile = SimpleNamespace(baseline=summarize_features(feature_window(enrollment)))

        def probe(person):
            return [profile_deviation(profile, feature_window(sessions[person, session][start:start + 5]))
                    for session in range(3, 9) for start in range(0, 50, 5)]

        genuine.append(probe(owner))
        impostor.append(probe(impostors[owner]))
    good, bad = np.asarray(genuine, dtype=float), np.asarray(impostor, dtype=float)
    if not np.isfinite(good).all() or not np.isfinite(bad).all():
        raise ValueError("Every benchmark window must provide usable timing evidence")
    return good, bad


def describe_timing(good, bad, cutoff):
    challenged = good >= cutoff
    detected = bad >= cutoff
    return {
        "drift_cutoff": cutoff, "genuine_flag_rate": round(float(challenged.mean()), 4),
        "genuine_flag_interval": clustered_interval(challenged.mean(axis=1)),
        "impostor_flag_rate": round(float(detected.mean()), 4),
        "impostor_flag_interval": clustered_interval(detected.mean(axis=1)),
    }


def human_benchmark(path):
    sessions = timings(path)
    subjects = sorted({person for person, _ in sessions})
    order = list(np.random.default_rng(3842).permutation(subjects))
    development, holdout = order[:20], order[20:]
    dev_good, _ = measure_subjects(sessions, development)
    good, bad = measure_subjects(sessions, holdout)
    candidates = np.arange(5, 61) / 100
    cutoff = next(float(value) for value in candidates if float((dev_good >= value).mean()) <= .05)
    return {
        "source": CMU_SOURCE, "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "participants": len(subjects), "recordings": sum(map(len, sessions.values())),
        "development_participants": len(development), "holdout_participants": len(holdout),
        "genuine_windows": good.size, "impostor_windows": bad.size,
        "auc": round(float(roc_auc_score([0] * good.size + [1] * bad.size, np.r_[good.ravel(), bad.ravel()])), 4),
        "default": describe_timing(good, bad, BEHAVIOR_DRIFT_THRESHOLD),
        "experimental": describe_timing(good, bad, cutoff),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cmu_csv", type=Path)
    parser.add_argument("--output", type=Path, default=PROJECT / "demo_app" / "app" / "review_evidence.json")
    args = parser.parse_args()
    bundle = load_models()
    configurations = [
        ("Signal rules and scores", REVIEW_POLICY, False),
        ("Combined scoring", REVIEW_POLICY, True),
        ("Combined with model step-up", {**REVIEW_POLICY, "ml_step_up": MODEL_THRESHOLD}, True),
    ]
    report = {"schema": 1, "model_version": bundle["metadata"]["version"], "human": human_benchmark(args.cmu_csv),
              "policy": {"thresholds": {"step_up": REVIEW_POLICY["challenge"], "restrict": REVIEW_POLICY["restrict"],
                                        "pause": REVIEW_POLICY["revoke"], "revoke": REVIEW_POLICY["score_revoke"],
                                        "model": MODEL_THRESHOLD},
                         "matched": compare_policies("matched", configurations),
                         "shifted": compare_policies("shifted", configurations)}}
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
