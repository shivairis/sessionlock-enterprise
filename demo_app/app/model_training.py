"""Reproducible synthetic training with scenario families and an untouched test split."""
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, confusion_matrix, roc_auc_score
from time import perf_counter

# Each row: network-change chance, device-change chance, request rate,
# behavioral deviation, auth failures, unusual-hour chance, attack label.
FAMILIES = {
    "normal": (.06, .04, 18, .10, .2, .10, 0),
    "legitimate_network_change": (.96, .09, 24, .14, .4, .25, 0),
    "device_upgrade": (.13, .90, 25, .19, .4, .15, 0),
    "ip_rotation": (.95, .23, 115, .28, 1.8, .38, 1),
    "device_spoofing": (.48, .92, 69, .50, 1.5, .45, 1),
    "behavioral_drift": (.20, .25, 43, .77, .8, .35, 1),
    "credential_stuffing": (.70, .50, 155, .35, 5.5, .50, 1),
    "session_hijack": (.94, .90, 110, .83, 3.5, .55, 1),
}

STRESS = {
    "busy_office_vpn": (.90, .15, 90, .18, .6, .30, 0),
    "accessibility_or_device_change": (.24, .82, 53, .36, .4, .20, 0),
    "same_context_automation": (.18, .15, 160, .52, 1.1, .30, 1),
    "low_and_slow_takeover": (.39, .44, 58, .62, 1.2, .29, 1),
}


def examples(seed, count, definitions=FAMILIES):
    rng = np.random.default_rng(seed)
    rows, labels, families = [], [], []
    for name, (ip, device, rate, drift, fails, hour, label) in definitions.items():
        rows.append(np.column_stack([
            rng.binomial(1, ip, count), rng.binomial(1, device, count),
            rng.gamma(3, rate / 3, count),
            rng.beta(1 + drift * 10, 1 + (1 - drift) * 10, count),
            rng.poisson(fails, count), rng.binomial(1, hour, count),
        ]))
        labels.extend([label] * count)
        families.extend([name] * count)
    return np.vstack(rows), np.array(labels), np.array(families)

def train(features):
    train_x, train_y, _ = examples(42, 1500)
    test_x, test_y, families = examples(20261117, 400)
    classifier = RandomForestClassifier(n_estimators=100, max_depth=10, min_samples_leaf=5, random_state=42).fit(train_x, train_y)
    anomaly = IsolationForest(n_estimators=80, contamination=.04, random_state=42).fit(train_x[train_y == 0])
    calibration_x, calibration_y, _ = examples(7712, 320)
    raw = classifier.predict_proba(calibration_x)[:, 1].reshape(-1, 1)
    selection_x, selection_y, _ = examples(7782, 240)
    raw_selection = classifier.predict_proba(selection_x)[:, 1]
    candidates = {
        "Uncalibrated": None,
        "Platt": LogisticRegression(C=100).fit(raw, calibration_y),
        "Isotonic": IsotonicRegression(out_of_bounds="clip").fit(raw.ravel(), calibration_y),
    }
    calibration = min(candidates, key=lambda name: brier_score_loss(selection_y, calibrate(candidates[name], raw_selection)))
    calibrator = candidates[calibration]
    raw_holdout = classifier.predict_proba(test_x)[:, 1]
    scores = calibrate(calibrator, raw_holdout)
    stress_x, stress_y, _ = examples(8814, 400, STRESS)
    stress_scores = calibrate(calibrator, classifier.predict_proba(stress_x)[:, 1])
    predicted = scores >= .5
    tn, fp, fn, tp = map(int, confusion_matrix(test_y, predicted).ravel())
    breakdown = []
    for family in FAMILIES:
        mask = families == family
        breakdown.append({"name": family.replace("_", " "), "rows": int(mask.sum()),
                          "errors": int((predicted[mask] != test_y[mask]).sum()),
                          "attack": bool(FAMILIES[family][-1])})
    model_input = test_x[:1]
    start = perf_counter()
    for _ in range(30):
        calibrate(calibrator, classifier.predict_proba(model_input)[:, 1])
        anomaly.predict(model_input)
    milliseconds = round((perf_counter() - start) * 1000 / 30, 2)
    return {"classifier": classifier, "anomaly": anomaly, "calibrator": calibrator, "metadata": {
        "version": "3.1.0", "training_source": "Synthetic scenarios with separate training, calibration, holdout and shifted stress scenarios",
        "training_rows": len(train_x), "holdout_rows": len(test_x), "holdout_auc": round(roc_auc_score(test_y, scores), 4),
        "calibration_rows": len(calibration_x), "selection_rows": len(selection_x), "calibration": calibration,
        "holdout_brier": round(brier_score_loss(test_y, scores), 4),
        "raw_holdout_brier": round(brier_score_loss(test_y, raw_holdout), 4),
        "stress_rows": len(stress_x), "stress_auc": round(roc_auc_score(stress_y, stress_scores), 4),
        "reference_means": dict(zip(features, map(float, train_x.mean(axis=0)))),
        "features": features, "models": ["Random Forest classifier", "Isolation Forest anomaly detector"],
        "false_positives": fp, "missed_attacks": fn, "true_negatives": tn, "true_positives": tp,
        "inference_ms": milliseconds, "breakdown": breakdown, "sklearn": sklearn.__version__,
    }}



def calibrate(calibrator, scores):
    if calibrator is None:
        return scores
    if hasattr(calibrator, "predict_proba"):
        return calibrator.predict_proba(scores.reshape(-1, 1))[:, 1]
    return calibrator.predict(scores)
