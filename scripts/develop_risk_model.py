"""Train a research candidate with independent synthetic development splits."""

import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.base import clone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "demo_app"))
from app.intelligence import FEATURES
from app.model_training import FAMILIES, STRESS, examples

# Previously reported shifted families are now explicitly development data.
DEVELOPMENT = {**FAMILIES, **STRESS,
    "legitimate_peak": (.25, .10, 145, .14, .3, .20, 0),
    "legitimate_retry": (.20, .10, 30, .17, 2.2, .20, 0),
    "travel_with_typing_drift": (.90, .80, 35, .31, .5, .50, 0),
    "same_browser_takeover": (.05, .05, 40, .78, .7, .25, 1),
}


def train():
    x, y, _ = examples(41801, 1600, DEVELOPMENT)
    selection_x, selection_y, _ = examples(41802, 300, DEVELOPMENT)
    calibration_x, calibration_y, _ = examples(41803, 300, DEVELOPMENT)
    candidates = {
        "Logistic regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
        "Random Forest": RandomForestClassifier(n_estimators=160, max_depth=12, min_samples_leaf=15, random_state=41),
        "Histogram gradient boosting": HistGradientBoostingClassifier(max_iter=160, max_leaf_nodes=15,
            l2_regularization=10, random_state=41),
    }
    selection = {}
    for name, model in candidates.items():
        model.fit(x, y)
        probability = model.predict_proba(selection_x)[:, 1]
        selection[name] = {"auc": float(roc_auc_score(selection_y, probability)),
                           "brier": float(brier_score_loss(selection_y, probability))}
    winner = min(selection, key=lambda name: selection[name]["brier"])
    classifier = candidates[winner]
    calibration_probability = classifier.predict_proba(calibration_x)[:, 1]
    # Choose a threshold using only benign development observations, before evaluation.
    threshold = float(np.quantile(calibration_probability[calibration_y == 0], .95, method="higher"))
    anomaly = IsolationForest(n_estimators=80, contamination=.04, random_state=41).fit(x[y == 0])
    ablations = {}
    for name, columns in {"Without behavior": [0, 1, 2, 4, 5], "Without network and device": [2, 3, 4, 5]}.items():
        estimator = clone(classifier).fit(x[:, columns], y)
        probability = estimator.predict_proba(calibration_x[:, columns])[:, 1]
        cutoff = float(np.quantile(probability[calibration_y == 0], .95, method="higher"))
        ablations[name] = {"classifier": estimator, "columns": columns, "threshold": cutoff}
    baselines = {}
    for name, estimator in candidates.items():
        probability = estimator.predict_proba(calibration_x)[:, 1]
        baselines[name] = {"classifier": estimator,
                           "threshold": float(np.quantile(probability[calibration_y == 0], .95, method="higher"))}
    bundle = {"classifier": classifier, "calibrator": None, "anomaly": anomaly, "metadata": {
        "version": "4.0.0", "classifier_name": winner, "training_rows": len(y),
        "selection_rows": len(selection_y), "calibration_rows": len(calibration_y),
        "training_source": "Synthetic development families including previously exposed stress scenarios",
        "features": FEATURES, "models": [winner, "Isolation Forest"],
        "threshold": round(threshold, 6), "development_benign_budget": .05,
        "selection": selection,
        "split_seeds": {"training": 41801, "selection": 41802, "threshold": 41803},
        "synthetic_families": DEVELOPMENT,
    }, "baselines": baselines, "ablations": ablations}
    directory = ROOT / "instance" / "models"
    directory.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=directory, delete=False) as file:
        staged = Path(file.name)
    try:
        joblib.dump(bundle, staged, compress=3)
        staged.replace(directory / "triage-v4.joblib")
    finally:
        staged.unlink(missing_ok=True)
    print(json.dumps(bundle["metadata"], indent=2))


if __name__ == "__main__":
    train()
