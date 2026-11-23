"""Feature-group ablation: what does each family of signals contribute?

The earlier version of this file fabricated threat-intelligence and biometric
scores with ``np.random``. That is not evidence, so it has been replaced with a
real ablation over the observable feature groups in the dataset:

    network  : ip, asn, country
    device   : ua_fingerprint, tls_fingerprint
    timing   : hour, day_of_week, inter_request_time, session_duration
    context  : sensitivity

Each configuration trains the same supervised model (Random Forest) on the same
deterministic sample and scores the same held-out sample. The only thing that
changes is which feature group is available. This isolates the contribution of
each group instead of inventing one.

``decision`` is deliberately excluded: it is the console's own outcome and
therefore leaks the label.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
from sklearn.preprocessing import LabelEncoder

from .splits import session_temporal_split

FEATURE_GROUPS: dict[str, list[str]] = {
    "network": ["ip", "asn", "country"],
    "device": ["ua_fingerprint", "tls_fingerprint"],
    "timing": ["hour", "day_of_week", "inter_request_time", "session_duration"],
    "context": ["sensitivity"],
}

CATEGORICALS = ["ip", "asn", "country", "ua_fingerprint", "tls_fingerprint", "sensitivity"]

ALL_COLUMNS = sorted({column for group in FEATURE_GROUPS.values() for column in group})

ABLATION_CONFIGS: dict[str, list[str]] = {
    "Full model": [],
    "- Network signals": ["network"],
    "- Device signals": ["device"],
    "- Timing signals": ["timing"],
    "- Session context": ["context"],
    "Timing only": ["network", "device", "context"],
    "Network only": ["device", "timing", "context"],
}


def _encode(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    dropped_groups: list[str],
    fit: bool,
    encoders: Dict[str, LabelEncoder] | None = None,
) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Encode the surviving feature groups. Returns train, test, feature names."""
    remove = {column for group in dropped_groups for column in FEATURE_GROUPS[group]}
    columns = [column for column in ALL_COLUMNS if column not in remove]
    train = train_df[columns].copy()
    test = test_df[columns].copy()
    encoders = encoders or {}

    for column in [c for c in CATEGORICALS if c in columns]:
        if fit:
            encoder = LabelEncoder()
            train[column] = encoder.fit_transform(train[column].astype(str))
            encoders[column] = encoder
            test[column] = test[column].astype(str).map(
                lambda value, e=encoder: e.transform([value])[0] if value in e.classes_ else -1
            )
        else:
            encoder = encoders[column]
            train[column] = train[column].astype(str).map(
                lambda value, e=encoder: e.transform([value])[0] if value in e.classes_ else -1
            )
            test[column] = test[column].astype(str).map(
                lambda value, e=encoder: e.transform([value])[0] if value in e.classes_ else -1
            )

    return train.to_numpy(), test.to_numpy(), columns


def run_feature_ablation(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    output_dir: str | Path,
    max_train: int = 150_000,
    max_test: int = 80_000,
    random_state: int = 42,
) -> Dict[str, Dict[str, float]]:
    """Train one model per configuration on identical samples."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    rng = np.random.RandomState(random_state)
    if len(train_df) > max_train:
        keep = np.sort(rng.choice(len(train_df), max_train, replace=False))
        train_sample = train_df.iloc[keep].copy()
    else:
        train_sample = train_df.copy()
    if len(test_df) > max_test:
        keep = np.sort(rng.choice(len(test_df), max_test, replace=False))
        test_sample = test_df.iloc[keep].copy()
    else:
        test_sample = test_df.copy()

    y_train = train_sample["label"].to_numpy()
    y_test = test_sample["label"].to_numpy()

    results: Dict[str, Dict[str, float]] = {}
    for name, dropped in ABLATION_CONFIGS.items():
        X_train, X_test, columns = _encode(train_sample, test_sample, dropped, fit=True)
        model = RandomForestClassifier(
            n_estimators=60,
            max_depth=12,
            min_samples_split=10,
            min_samples_leaf=5,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        )
        model.fit(X_train, y_train)
        probabilities = model.predict_proba(X_test)[:, 1]
        predictions = (probabilities >= 0.5).astype(int)
        results[name] = {
            "features": len(columns),
            "feature_names": columns,
            "f1": float(f1_score(y_test, predictions, zero_division=0)),
            "auc_roc": float(roc_auc_score(y_test, probabilities)),
            "auc_pr": float(average_precision_score(y_test, probabilities)),
        }
        print(
            f"  {name:<20} features={len(columns):>2}  "
            f"F1={results[name]['f1']:.3f}  AUC-PR={results[name]['auc_pr']:.3f}"
        )

    payload = {
        "train_rows": int(len(train_sample)),
        "test_rows": int(len(test_sample)),
        "note": (
            "Same model, same sample; only the available feature group changes. "
            "decision/attack labels excluded to avoid leakage."
        ),
        "configurations": results,
    }
    with open(output_path / "ablation.json", "w") as handle:
        json.dump(payload, handle, indent=2)

    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\caption{Feature-group ablation (Random Forest, identical samples).}",
        r"\label{tab:ablation}",
        r"\begin{tabular}{lcccc}",
        r"\toprule",
        r"Configuration & Features & F1 & AUC-ROC & AUC-PR \\",
        r"\midrule",
    ]
    for name, values in results.items():
        lines.append(
            f"{name} & {values['features']} & {values['f1']:.3f} & "
            f"{values['auc_roc']:.3f} & {values['auc_pr']:.3f} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    (output_path / "ablation.tex").write_text("\n".join(lines) + "\n")

    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/test.parquet")
    parser.add_argument("--output", default="results/ablation")
    parser.add_argument("--train-sample", type=int, default=150_000)
    parser.add_argument("--test-sample", type=int, default=80_000)
    args = parser.parse_args()

    frame = pd.read_parquet(args.data)
    train, validation, test = session_temporal_split(frame)
    run_feature_ablation(
        pd.concat([train, validation]), test, args.output,
        max_train=args.train_sample, max_test=args.test_sample,
    )
