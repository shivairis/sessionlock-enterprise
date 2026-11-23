"""Replay the enforcement engine over reproducible, labeled synthetic traffic."""

from functools import lru_cache

import numpy as np

from app.intelligence import Signals, load_models
from app.model_training import FAMILIES, STRESS, calibrate, examples
from app.policy import decide

COHORTS = {"matched": (FAMILIES, 33171), "shifted": (STRESS, 33172)}


@lru_cache(maxsize=len(COHORTS) * 2)
def cohort(name, version="3.1.0"):
    definitions, seed = COHORTS[name]
    matrix, labels, _ = examples(seed, 400, definitions)
    bundle = load_models(version)
    risk = calibrate(bundle["calibrator"], bundle["classifier"].predict_proba(matrix)[:, 1])
    outliers = bundle["anomaly"].predict(matrix) == -1
    signals = [Signals.model_validate(dict(zip(bundle["metadata"]["features"], row))) for row in matrix]
    return labels, signals, risk, outliers


def compare_policies(name, configurations):
    modes = []
    for title, policy, uses_model in configurations:
        labels, signals, risk, outliers = cohort(name, policy.get("risk_model", "3.1.0"))
        benign = labels == 0
        attack = ~benign
        scores = risk if uses_model else np.zeros(len(risk))
        actions = np.asarray([decide(signal, score, policy, ml_anomalous=bool(outlier)).action
                              for signal, score, outlier in zip(signals, scores, outliers)])
        modes.append({"label": title, "benign_intervention_rate": round(float((actions[benign] != "allow").mean()), 4),
                      "attack_intervention_rate": round(float((actions[attack] != "allow").mean()), 4),
                      "benign_revoke_rate": round(float((actions[benign] == "revoke").mean()), 4)})
    return {"rows": len(labels), "benign": int(benign.sum()), "attack": int(attack.sum()), "modes": modes}
