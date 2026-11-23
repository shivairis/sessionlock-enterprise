"""Compare frozen candidates and baselines using new synthetic evaluation seeds."""

import json
import math
import sys
import hashlib
import platform
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import perf_counter

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.metrics import brier_score_loss, roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "demo_app"))
from app.intelligence import FEATURES, Signals, load_models
from app.model_training import FAMILIES, STRESS, calibrate, examples
from app.policy import RULE_ACTIONS, decide
from benchmark_review import clustered_interval, timings

# These scenario parameters are withheld from fitting and threshold selection.
NOVEL = {
    "legitimate_remote_work": (.72, .25, 105, .25, .5, .45, 0),
    "legitimate_browser_update": (.30, .98, 33, .22, .3, .30, 0),
    "legitimate_peak_retries": (.10, .05, 170, .16, 1.4, .30, 0),
    "quiet_takeover": (.30, .20, 28, .68, 1.4, .40, 1),
    "automation_with_network_rotation": (.80, .30, 200, .61, 2.8, .55, 1),
    "same_network_browser_theft": (.02, .75, 57, .72, 1.2, .50, 1),
}


def metrics(y, scores, threshold):
    flags = scores >= threshold
    benign = y == 0
    return {"auc": round(float(roc_auc_score(y, scores)), 4),
            "brier": round(float(brier_score_loss(y, scores)), 4),
            "benign_interrupted": round(float(flags[benign].mean()), 4),
            "attacks_interrupted": round(float(flags[~benign].mean()), 4),
            "false_positives": int(flags[benign].sum()), "false_negatives": int((~flags[~benign]).sum()),
            "benign_count": int(benign.sum()), "attack_count": int((~benign).sum())}


def interval(successes, total):
    """Wilson score interval for a synthetic case-level proportion."""
    z = 1.95996398454
    rate = successes / total
    denominator = 1 + z * z / total
    centre = (rate + z * z / (2 * total)) / denominator
    radius = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / denominator
    return [round(max(0, centre - radius), 4), round(min(1, centre + radius), 4)]


def risk_evaluation():
    legacy, candidate = load_models(), load_models("4.0.0")
    threshold = math.ceil(candidate["metadata"]["threshold"] * 100) / 100
    policy = {"challenge": threshold, "restrict": .90, "revoke": .95, "score_revoke": .99,
              "rules": dict.fromkeys(RULE_ACTIONS, "score"), "risk_model": "4.0.0", "score_method": "model"}
    classic = {"challenge": .4, "restrict": .6, "revoke": .75, "score_revoke": .95, "rules": RULE_ACTIONS}
    result = {"candidate": candidate["metadata"], "threshold": threshold, "cohorts": {}}
    for name, families, seed in (("matched", FAMILIES, 481901), ("previously_exposed_shift", STRESS, 481902),
                                 ("withheld_scenarios", NOVEL, 481903)):
        x, y, names = examples(seed, 600, families)
        old = calibrate(legacy["calibrator"], legacy["classifier"].predict_proba(x)[:, 1])
        new = candidate["classifier"].predict_proba(x)[:, 1]
        signals = [Signals.model_validate(dict(zip(FEATURES, row))) for row in x]
        modes = {}
        for label, scores, config in (("Legacy policy", old, classic), ("Research preset", new, policy)):
            actions = np.asarray([decide(signal, float(score), config).action for signal, score in zip(signals, scores)])
            values = metrics(y, scores, threshold if config is policy else .5)
            values["benign_interrupted"] = round(float((actions[y == 0] != "allow").mean()), 4)
            values["attacks_interrupted"] = round(float((actions[y == 1] != "allow").mean()), 4)
            values["benign_revoked"] = round(float((actions[y == 0] == "revoke").mean()), 4)
            values["false_positives"] = int((actions[y == 0] != "allow").sum())
            values["false_negatives"] = int((actions[y == 1] == "allow").sum())
            values["benign_interval"] = interval(values["false_positives"], values["benign_count"])
            values["attack_interval"] = interval(values["attack_count"] - values["false_negatives"], values["attack_count"])
            modes[label] = values
        # A fixed probability threshold makes the old and new classifiers comparable separately from policies.
        classifiers = {"Legacy classifier at 0.5": metrics(y, old, .5),
                       "Candidate at development threshold": metrics(y, new, threshold)}
        for title, baseline in candidate["baselines"].items():
            probability = baseline["classifier"].predict_proba(x)[:, 1]
            classifiers[title] = metrics(y, probability, baseline["threshold"])
        ablations = {}
        for title, variant in candidate["ablations"].items():
            probability = variant["classifier"].predict_proba(x[:, variant["columns"]])[:, 1]
            ablations[title] = metrics(y, probability, variant["threshold"])
        breakdown = [{"name": family, "rows": int((names == family).sum()),
                      "interrupted": round(float((new[names == family] >= threshold).mean()), 4)} for family in families]
        result["cohorts"][name] = {"modes": modes, "classifiers": classifiers, "ablations": ablations, "breakdown": breakdown}
    latency = []
    for _ in range(60):
        start = perf_counter()
        candidate["classifier"].predict_proba(x[:1])
        candidate["anomaly"].predict(x[:1])
        latency.append((perf_counter() - start) * 1000)
    result["inference_p50_ms"], result["inference_p95_ms"] = map(float, np.quantile(latency, [.5, .95]))
    return result


def fixed_text_evaluation(path):
    sessions = timings(path)
    people = sorted({person for person, _ in sessions})
    order = list(np.random.default_rng(3842).permutation(people))
    groups = {"development": order[:20], "evaluation": order[20:]}

    def vectors(person, indices):
        rows = [row for index in indices for row in sessions[person, index]]
        return np.asarray([row[1] + row[2] + list(np.asarray(row[1][:-1]) + row[2]) for row in rows])

    def score_group(subjects):
        permutation = list(np.random.default_rng(136).permutation(subjects))
        impostors = dict(zip(permutation, permutation[1:] + permutation[:1]))
        methods = {"Scaled Manhattan": [[], []], "Shrinkage Mahalanobis": [[], []]}
        for person in subjects:
            enrollment = vectors(person, range(1, 5))
            genuine = vectors(person, range(5, 9))
            impostor = vectors(impostors[person], range(5, 9))
            centre = np.median(enrollment, axis=0)
            scale = np.maximum(np.std(enrollment, axis=0), 1)
            covariance = LedoitWolf().fit((enrollment - centre) / scale)
            for index, sample in enumerate((genuine, impostor)):
                normalized = (sample - centre) / scale
                methods["Scaled Manhattan"][index].append(np.abs(normalized).mean(axis=1))
                methods["Shrinkage Mahalanobis"][index].append(covariance.mahalanobis(normalized))
        return {name: tuple(np.asarray(scores) for scores in values) for name, values in methods.items()}

    development = score_group(groups["development"])
    selection = {name: float(roc_auc_score([0] * good.size + [1] * bad.size, np.r_[good.ravel(), bad.ravel()]))
                 for name, (good, bad) in development.items()}
    selected = max(selection, key=selection.get)
    threshold = float(np.quantile(development[selected][0], .95, method="higher"))
    # Freeze the method and threshold before scoring evaluation participants.
    evaluation = score_group(groups["evaluation"])
    good, bad = evaluation[selected]
    y = np.r_[np.zeros(good.size), np.ones(bad.size)]
    scores = np.r_[good.ravel(), bad.ravel()]
    fpr, tpr, _ = roc_curve(y, scores)
    point = np.argmin(np.abs(fpr - (1 - tpr)))
    return {"task": "Controlled fixed-text identity verification using 31 ordered timing features",
            "source": "https://www.cs.cmu.edu/~keystroke/", "selected_method": selected,
            "development_subjects": len(groups["development"]), "evaluation_subjects": len(groups["evaluation"]),
            "development_auc": selection, "threshold": threshold,
            "auc": round(float(roc_auc_score(y, scores)), 4),
            "eer": round(float((fpr[point] + 1 - tpr[point]) / 2), 4),
            "genuine_flag_rate": round(float((good >= threshold).mean()), 4),
            "impostor_flag_rate": round(float((bad >= threshold).mean()), 4),
            "genuine_flag_interval": clustered_interval((good >= threshold).mean(axis=1)),
            "impostor_flag_interval": clustered_interval((bad >= threshold).mean(axis=1)),
            "genuine_trials": good.size, "impostor_trials": bad.size,
            "deployment": "Offline research verifier. Passive browser summaries use a different representation."}


def main():
    report = {"schema": 1, "risk": risk_evaluation(),
              "fixed_text": fixed_text_evaluation(ROOT / "work" / "benchmark" / "cmu-keystrokes.csv")}
    report["provenance"] = {
        "python": platform.python_version(),
        "candidate_sha256": hashlib.sha256((ROOT / "instance/models/triage-v4.joblib").read_bytes()).hexdigest(),
        "cmu_sha256": hashlib.sha256((ROOT / "work/benchmark/cmu-keystrokes.csv").read_bytes()).hexdigest(),
        "evaluation_seeds": {"matched": 481901, "previously_exposed_shift": 481902, "withheld_scenarios": 481903},
        "withheld_definitions": NOVEL,
        "limits": ["Synthetic cohort proportions do not estimate deployment prevalence.",
                   "Previous stress families are development data for model 4.0.",
                   "CMU participant split was used in the earlier reported experiment.",
                   "Fixed-text verifier consumes ordered timings unavailable to passive summary collection."],
    }
    destination = ROOT / "demo_app" / "app" / "research_evidence.json"
    with NamedTemporaryFile(mode="w", dir=destination.parent, delete=False) as file:
        staged = Path(file.name)
        file.write(json.dumps(report, indent=2) + "\n")
    try:
        staged.replace(destination)
    finally:
        staged.unlink(missing_ok=True)
    print(json.dumps({"risk_cohorts": report["risk"]["cohorts"], "fixed_text": report["fixed_text"]}, indent=2))


if __name__ == "__main__":
    main()
