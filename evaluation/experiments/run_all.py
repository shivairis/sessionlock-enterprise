"""Main experiment runner: trains baselines, evaluates honestly, writes evidence.

Design notes (these matter for the report):

* Split: per-user, at session boundaries, in time order (60/20/20). Users have
  disjoint absolute time windows in this dataset, so a global time split would
  test on entirely unseen users and turn every baseline into a cold start.
  Thresholds and fusion weights are fitted on the validation slice and reported
  on the untouched test slice.
* Isolation Forest and LOF are calibrated once at fit time. Per-batch min-max
  normalisation (the old behaviour) destroyed global ranking and produced
  near-random AUC.
* The supervised Random Forest does not receive ``decision``: that column is
  the console's own outcome and leaks the label.
* Fusion is a validation-fitted logistic stack over ECDF-transformed base
  scores, not a hand-picked 0.5/0.5 blend.
* Every headline number is accompanied by a bootstrap 95% interval.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Optional

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

from evaluation.baselines import (
    HeuristicBaseline,
    IsolationForestBaseline,
    LOFBaseline,
    SupervisedRFBaseline,
)
from evaluation.metrics import DetectionMetrics, LatencyMetrics
from evaluation.experiments.splits import describe_split, session_temporal_split

try:  # matplotlib style names move between versions
    plt.style.use("seaborn-v0_8-whitegrid")
except OSError:  # pragma: no cover - cosmetic only
    plt.style.use("ggplot")
sns.set_context("paper", font_scale=1.2)

COLORS = {
    "heuristic": "#2E86AB",
    "isolation_forest": "#A23B72",
    "lof": "#F18F01",
    "supervised_rf": "#C73E1D",
    "sessionlock": "#28A745",
}
MODELS = ["heuristic", "isolation_forest", "lof", "supervised_rf", "sessionlock"]
LABELS = ["label", "attack_type", "attack_signal"]
LOF_REFERENCE_ROWS = 120_000


def load_data(data_path: str) -> pd.DataFrame:
    return pd.read_parquet(data_path)


def prepare_features(df: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    """Model-facing frame: everything except labels and attack annotations."""
    X = df.drop(columns=[c for c in LABELS if c in df.columns], errors="ignore")
    return X, df["label"].to_numpy()


def temporal_tri_split(
    df: pd.DataFrame, train_ratio: float = 0.6, val_ratio: float = 0.2
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Deprecated alias: see evaluation.experiments.splits."""
    return session_temporal_split(df, train_ratio, val_ratio)


def ecdf_reference(scores: np.ndarray) -> np.ndarray:
    return np.sort(np.asarray(scores, dtype=float))


def ecdf_transform(scores: np.ndarray, reference: np.ndarray) -> np.ndarray:
    """Map scores onto the reference CDF so different models are comparable."""
    scores = np.asarray(scores, dtype=float)
    return np.searchsorted(reference, scores, side="right") / max(len(reference), 1)


def bootstrap_ci(
    y_true: np.ndarray,
    y_scores: np.ndarray,
    threshold: float,
    n_boot: int = 200,
    seed: int = 42,
) -> dict:
    """Percentile bootstrap for F1 and AUC-ROC on the test window."""
    from sklearn.metrics import f1_score, roc_auc_score

    rng = np.random.RandomState(seed)
    f1s, aucs = [], []
    n = len(y_true)
    predictions = (y_scores > threshold).astype(int)
    for _ in range(n_boot):
        idx = rng.randint(0, n, n)
        y_b, p_b, s_b = y_true[idx], predictions[idx], y_scores[idx]
        if y_b.min() == y_b.max():
            continue
        f1s.append(f1_score(y_b, p_b, zero_division=0))
        aucs.append(roc_auc_score(y_b, s_b))
    return {
        "f1_ci95": [float(np.percentile(f1s, 2.5)), float(np.percentile(f1s, 97.5))],
        "auc_roc_ci95": [float(np.percentile(aucs, 2.5)), float(np.percentile(aucs, 97.5))],
        "bootstrap_samples": len(f1s),
    }


def score_in_batches(model, frame: pd.DataFrame, batch_size: int = 5000) -> tuple[np.ndarray, List[float]]:
    scores, latencies = [], []
    for start in range(0, len(frame), batch_size):
        batch = frame.iloc[start : start + batch_size]
        begin = time.perf_counter()
        batch_scores = model.score(batch)
        latencies.append((time.perf_counter() - begin) * 1000 / len(batch))
        scores.extend(batch_scores)
    return np.asarray(scores), latencies


def run_single_experiment(
    name: str,
    model,
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
) -> tuple[Dict, np.ndarray, np.ndarray, List[float]]:
    """Fit on train, tune on validation, report on test."""
    X_train, y_train = prepare_features(train_df)
    y_val = val_df["label"].to_numpy()
    y_test = test_df["label"].to_numpy()

    fit_frame, fit_y = train_df, y_train
    if name == "lof" and len(train_df) > LOF_REFERENCE_ROWS:
        # LOF needs a neighbourhood reference, not every row. Cap it
        # deterministically and record the cap in the results.
        benign = train_df[train_df["label"] == 0]
        if len(benign) > LOF_REFERENCE_ROWS:
            keep = np.random.RandomState(42).choice(len(benign), LOF_REFERENCE_ROWS, replace=False)
            fit_frame = benign.iloc[np.sort(keep)]
            fit_y = None

    start = time.perf_counter()
    if name == "heuristic":
        # Baselines must describe normal behaviour: fit on benign rows only.
        model.fit(fit_frame[fit_frame["label"] == 0])
    else:
        model.fit(fit_frame if fit_y is None else prepare_features(fit_frame)[0], fit_y)
    train_time = time.perf_counter() - start

    val_scores, _ = score_in_batches(model, val_df)
    test_scores, latencies = score_in_batches(model, test_df)

    # Threshold is chosen on validation only.
    threshold, validation_f1 = DetectionMetrics.find_optimal_threshold(y_val, val_scores, "f1")
    test_metrics = DetectionMetrics.compute(y_test, test_scores, threshold=threshold)
    default_metrics = DetectionMetrics.compute(y_test, test_scores, threshold=0.5)
    ci = bootstrap_ci(y_test, test_scores, threshold)

    results = {
        "model": name,
        "train_time_s": train_time,
        "threshold": threshold,
        "validation_f1": validation_f1,
        "f1": test_metrics.f1,
        "auc_roc": test_metrics.auc_roc,
        "auc_pr": test_metrics.auc_pr,
        "precision": test_metrics.precision,
        "recall": test_metrics.recall,
        "threshold_used": threshold,
        "precision_at_k": test_metrics.precision_at_k,
        "recall_at_k": test_metrics.recall_at_k,
        "f1_at_0.5": default_metrics.f1,
        "auc_roc_at_0.5": default_metrics.auc_roc,
        **ci,
    }
    results.update(LatencyMetrics.compute(np.asarray(latencies)).to_dict())
    return results, val_scores, test_scores, latencies


def fit_fusion(
    val_scores: Dict[str, np.ndarray],
    y_val: np.ndarray,
    test_scores: Dict[str, np.ndarray],
    y_test: np.ndarray,
) -> tuple[Dict, np.ndarray]:
    """Validation-fitted logistic stack over ECDF-transformed base scores."""
    from sklearn.linear_model import LogisticRegression

    base_models = [name for name in MODELS if name in val_scores and name != "sessionlock"]
    references = {name: ecdf_reference(val_scores[name]) for name in base_models}

    X_val = np.column_stack([ecdf_transform(val_scores[name], references[name]) for name in base_models])
    X_test = np.column_stack([ecdf_transform(test_scores[name], references[name]) for name in base_models])

    stack = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)
    stack.fit(X_val, y_val)
    val_fused = stack.predict_proba(X_val)[:, 1]
    test_fused = stack.predict_proba(X_test)[:, 1]

    threshold, validation_f1 = DetectionMetrics.find_optimal_threshold(y_val, val_fused, "f1")
    metrics = DetectionMetrics.compute(y_test, test_fused, threshold=threshold)
    ci = bootstrap_ci(y_test, test_fused, threshold)

    results = {
        "model": "sessionlock",
        "fusion": "logistic stack on validation ECDF scores",
        "weights": {name: float(weight) for name, weight in zip(base_models, stack.coef_[0])},
        "train_time_s": 0.0,
        "threshold": threshold,
        "validation_f1": validation_f1,
        "f1": metrics.f1,
        "auc_roc": metrics.auc_roc,
        "auc_pr": metrics.auc_pr,
        "precision": metrics.precision,
        "recall": metrics.recall,
        "threshold_used": threshold,
        "precision_at_k": metrics.precision_at_k,
        "recall_at_k": metrics.recall_at_k,
        "p50_ms": 0.0,
        "p95_ms": 0.0,
        "p99_ms": 0.0,
        **ci,
    }
    return results, test_fused


def per_attack_recall(test_df: pd.DataFrame, scores: np.ndarray, threshold: float) -> Dict[str, Dict]:
    labels = test_df["label"].to_numpy()
    predictions = (scores > threshold).astype(int)
    frame = pd.DataFrame({"attack_type": test_df["attack_type"].to_numpy(), "label": labels, "pred": predictions})
    out: Dict[str, Dict] = {}
    for attack, group in frame.groupby("attack_type"):
        if attack == "benign":
            out["benign"] = {
                "events": int(len(group)),
                "recall": float(1 - group["pred"].mean()),
                "note": "reported as specificity (share left alone)",
            }
        else:
            out[str(attack)] = {
                "events": int(len(group)),
                "recall": float(group["pred"].mean()),
            }
    return out


def run_all_experiments(
    data_path: str = "data/synthetic.parquet",
    output_dir: str = "results",
    generate_figures: bool = True,
    limit: Optional[int] = None,
    run_ablation: bool = False,
) -> Dict:
    output_path = Path(output_dir)
    (output_path / "figures").mkdir(parents=True, exist_ok=True)
    (output_path / "tables").mkdir(parents=True, exist_ok=True)

    print("Loading data...")
    df = load_data(data_path)
    if limit:
        df = df.sample(n=min(limit, len(df)), random_state=42).sort_values("timestamp").reset_index(drop=True)
        print(f"Limiting to a random sample of {len(df)} rows (smoke run).")
    print(f"Loaded {len(df)} events, {int(df['label'].sum())} attacks ({df['label'].mean()*100:.1f}%)")

    train_df, val_df, test_df = temporal_tri_split(df)
    print(f"Train: {len(train_df)} | Validation: {len(val_df)} | Test: {len(test_df)}")

    models = {
        "heuristic": HeuristicBaseline(),
        "isolation_forest": IsolationForestBaseline(contamination=0.1, n_estimators=200),
        "lof": LOFBaseline(contamination=0.1, n_neighbors=20),
        "supervised_rf": SupervisedRFBaseline(n_estimators=80, max_depth=10),
    }

    all_results: Dict[str, Dict] = {}
    val_scores: Dict[str, np.ndarray] = {}
    test_scores: Dict[str, np.ndarray] = {}

    print("\nRunning experiments...")
    for name, model in models.items():
        print(f"  {name}...")
        results, v_scores, t_scores, _ = run_single_experiment(name, model, train_df, val_df, test_df)
        all_results[name] = results
        val_scores[name] = v_scores
        test_scores[name] = t_scores
        print(
            f"    F1={results['f1']:.3f} [{results['f1_ci95'][0]:.3f}, {results['f1_ci95'][1]:.3f}]  "
            f"AUC-ROC={results['auc_roc']:.3f}  AUC-PR={results['auc_pr']:.3f}  "
            f"threshold={results['threshold']:.3f}"
        )

    print("\n  sessionlock (validation-fitted fusion)...")
    fusion_results, fused_test = fit_fusion(val_scores, val_df["label"].to_numpy(), test_scores, test_df["label"].to_numpy())
    all_results["sessionlock"] = fusion_results
    test_scores["sessionlock"] = fused_test
    print(
        f"    F1={fusion_results['f1']:.3f}  AUC-ROC={fusion_results['auc_roc']:.3f}  "
        f"AUC-PR={fusion_results['auc_pr']:.3f}"
    )

    attack_recall = per_attack_recall(test_df, fused_test, fusion_results["threshold"])

    dataset_info = {
        "source": data_path,
        "rows": int(len(df)),
        "attacks": int(df["label"].sum()),
        "attack_rate": float(df["label"].mean()),
        **describe_split(train_df, val_df, test_df),
        "split": "per-user session split, 60/20/20, time ordered within each user",
        "split_rationale": (
            "Users have disjoint absolute time windows in this dataset, so a global "
            "time split would train on one set of users and test on another. "
            "Splitting each user's sessions keeps the continuous-authentication "
            "task intact and prevents session leakage."
        ),
        "test_attack_types": {str(k): int(v) for k, v in test_df["attack_type"].value_counts().items()},
        "lof_reference_cap": LOF_REFERENCE_ROWS,
        "leakage_controls": [
            "per-user temporal split at session boundaries",
            "decision column excluded from supervised features",
            "thresholds and fusion weights fitted on validation only",
        ],
    }

    payload = {
        "dataset": dataset_info,
        "results": all_results,
        "per_attack_recall": attack_recall,
    }

    with open(output_path / "results.json", "w") as handle:
        json.dump(payload, handle, indent=2, default=str)

    pd.DataFrame(
        [
            {
                "model": name,
                **{
                    key: value
                    for key, value in result.items()
                    if key
                    in {
                        "f1", "auc_roc", "auc_pr", "precision", "recall",
                        "threshold", "validation_f1", "f1_at_0.5",
                        "p50_ms", "p95_ms", "p99_ms", "train_time_s",
                    }
                },
            }
            for name, result in all_results.items()
        ]
    ).to_csv(output_path / "results.csv", index=False)

    if generate_figures:
        print("\nGenerating figures and tables...")
        generate_figures_for_run(all_results, test_scores, test_df, output_path / "figures")
        generate_tables(payload, attack_recall, output_path / "tables")

    ablation_results = None
    if run_ablation:
        from evaluation.experiments.ablation import run_feature_ablation

        print("\nRunning feature-group ablation...")
        ablation_results = run_feature_ablation(train_df, test_df, output_path / "ablation")

    write_report(payload, attack_recall, ablation_results, output_path / "REPORT.md")

    print(f"\nResults saved to {output_path}")
    return payload


def generate_figures_for_run(
    results: Dict,
    scores: Dict,
    test_df: pd.DataFrame,
    fig_dir: Path,
) -> None:
    from sklearn.metrics import precision_recall_curve, roc_curve

    y_true = test_df["label"].to_numpy()

    # ROC
    fig, ax = plt.subplots(figsize=(6, 5))
    for name, y_scores in scores.items():
        fpr, tpr, _ = roc_curve(y_true, y_scores)
        ax.plot(fpr, tpr, label=f"{name.replace('_', ' ').title()} (AUC={results[name]['auc_roc']:.3f})",
                color=COLORS.get(name, "gray"), linewidth=2)
    ax.plot([0, 1], [0, 1], "k--", alpha=0.3)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC curves (test window)")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(fig_dir / "roc_curves.pdf", dpi=300, bbox_inches="tight")
    fig.savefig(fig_dir / "roc_curves.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # Precision-recall
    fig, ax = plt.subplots(figsize=(6, 5))
    for name, y_scores in scores.items():
        prec, rec, _ = precision_recall_curve(y_true, y_scores)
        ax.plot(rec, prec, label=f"{name.replace('_', ' ').title()} (AP={results[name]['auc_pr']:.3f})",
                color=COLORS.get(name, "gray"), linewidth=2)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-recall curves (test window)")
    ax.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(fig_dir / "pr_curves.pdf", dpi=300, bbox_inches="tight")
    fig.savefig(fig_dir / "pr_curves.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # Metric comparison
    fig, ax = plt.subplots(figsize=(10, 5))
    metric_names = ["f1", "auc_roc", "auc_pr", "precision", "recall"]
    labels = ["F1", "AUC-ROC", "AUC-PR", "Precision", "Recall"]
    x = np.arange(len(MODELS))
    width = 0.15
    for index, (metric, label) in enumerate(zip(metric_names, labels)):
        values = [results[name].get(metric, 0) for name in MODELS]
        ax.bar(x + index * width, values, width, label=label)
    ax.set_xticks(x + width * 2)
    ax.set_xticklabels([name.replace("_", " ").title() for name in MODELS], rotation=15, ha="right")
    ax.set_ylabel("Score")
    ax.set_ylim(0, 1.05)
    ax.set_title("Detection performance at validation-tuned thresholds")
    ax.legend(ncol=5, fontsize=8)
    fig.tight_layout()
    fig.savefig(fig_dir / "metrics_comparison.pdf", dpi=300, bbox_inches="tight")
    fig.savefig(fig_dir / "metrics_comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # Latency
    fig, ax = plt.subplots(figsize=(8, 5))
    latency_metrics = ["p50_ms", "p95_ms", "p99_ms"]
    x = np.arange(len(MODELS))
    width = 0.2
    for index, metric in enumerate(latency_metrics):
        values = [max(results[name].get(metric, 0), 1e-4) for name in MODELS]
        ax.bar(x + index * width, values, width, label=metric.replace("_", " ").upper())
    ax.set_xticks(x + width)
    ax.set_xticklabels([name.replace("_", " ").title() for name in MODELS], rotation=15, ha="right")
    ax.set_ylabel("Latency (ms, log scale)")
    ax.set_yscale("log")
    ax.set_title("Per-event inference latency")
    ax.legend()
    fig.tight_layout()
    fig.savefig(fig_dir / "latency_comparison.pdf", dpi=300, bbox_inches="tight")
    fig.savefig(fig_dir / "latency_comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # Precision@k
    fig, ax = plt.subplots(figsize=(8, 5))
    k_values = [10, 50, 100, 500, 1000]
    for name in MODELS:
        p_at_k = [results[name].get("precision_at_k", {}).get(k, 0) for k in k_values]
        ax.plot(k_values, p_at_k, "o-", label=name.replace("_", " ").title(),
                color=COLORS.get(name, "gray"), linewidth=2, markersize=6)
    ax.set_xscale("log")
    ax.set_xlabel("k (highest-scored events)")
    ax.set_ylabel("Precision@k")
    ax.set_title("Precision among the top-k alerts")
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(fig_dir / "precision_at_k.pdf", dpi=300, bbox_inches="tight")
    fig.savefig(fig_dir / "precision_at_k.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # Per-attack recall for the fusion model
    if "sessionlock" in scores:
        from evaluation.metrics import DetectionMetrics as DM

        frame = test_df.copy()
        frame["pred"] = (scores["sessionlock"] > results["sessionlock"]["threshold"]).astype(int)
        recalls = (
            frame[frame["attack_type"] != "benign"]
            .groupby("attack_type")["pred"]
            .mean()
            .sort_values(ascending=False)
        )
        fig, ax = plt.subplots(figsize=(7, 4))
        recalls.plot.barh(ax=ax, color=COLORS["sessionlock"])
        ax.set_xlabel("Recall at the fused threshold")
        ax.set_title("Per-attack-type recall (test window)")
        ax.set_xlim(0, 1)
        fig.tight_layout()
        fig.savefig(fig_dir / "per_attack_recall.pdf", dpi=300, bbox_inches="tight")
        fig.savefig(fig_dir / "per_attack_recall.png", dpi=300, bbox_inches="tight")
        plt.close(fig)


def generate_tables(payload: Dict, attack_recall: Dict, table_dir: Path) -> None:
    results = payload["results"]
    dataset = payload["dataset"]

    heading = (
        "% Generated by evaluation/experiments/run_all.py\n"
        f"% Test rows: {dataset['test_rows']} | attacks: {dataset['test_attack_types']}\n"
        f"% Split: {dataset['split']}\n"
    )

    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\caption{Detection performance on the held-out test window. Thresholds and fusion weights were fitted on validation.}",
        r"\label{tab:main_results}",
        r"\begin{tabular}{lcccc}",
        r"\toprule",
        r"Model & F1 (95\% CI) & AUC-ROC & AUC-PR & Precision / Recall \\",
        r"\midrule",
    ]
    for name in MODELS:
        r = results[name]
        low, high = r["f1_ci95"]
        lines.append(
            f"{name.replace('_', ' ').title()} & {r['f1']:.3f} [{low:.3f}, {high:.3f}] & "
            f"{r['auc_roc']:.3f} & {r['auc_pr']:.3f} & {r['precision']:.3f} / {r['recall']:.3f} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    (table_dir / "main_results.tex").write_text(heading + "\n".join(lines) + "\n")

    latency = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\caption{Per-event inference latency (milliseconds).}",
        r"\label{tab:latency}",
        r"\begin{tabular}{lccc}",
        r"\toprule",
        r"Model & p50 & p95 & p99 \\",
        r"\midrule",
    ]
    for name in MODELS:
        r = results[name]
        latency.append(
            f"{name.replace('_', ' ').title()} & {r.get('p50_ms', 0):.3f} & "
            f"{r.get('p95_ms', 0):.3f} & {r.get('p99_ms', 0):.3f} \\\\"
        )
    latency += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    (table_dir / "latency.tex").write_text(heading + "\n".join(latency) + "\n")

    recall_lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\caption{Per-attack-type recall for the fused model at its validation-tuned threshold.}",
        r"\label{tab:per_attack}",
        r"\begin{tabular}{lcc}",
        r"\toprule",
        r"Attack type & Events & Recall \\",
        r"\midrule",
    ]
    for attack, values in attack_recall.items():
        if attack == "benign":
            continue
        recall_lines.append(f"{attack.replace('_', ' ').title()} & {values['events']} & {values['recall']:.3f} \\\\")
    if "benign" in attack_recall:
        benign = attack_recall["benign"]
        recall_lines.append(
            f"Benign (specificity) & {benign['events']} & {benign['recall']:.3f} \\\\"
        )
    recall_lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    (table_dir / "per_attack_recall.tex").write_text(heading + "\n".join(recall_lines) + "\n")


def write_report(
    payload: Dict,
    attack_recall: Dict,
    ablation_results: Optional[Dict],
    path: Path,
) -> None:
    results = payload["results"]
    dataset = payload["dataset"]
    lines = [
        "# SessionLock evaluation report",
        "",
        "Generated by `evaluation/experiments/run_all.py`. Thresholds and fusion",
        "weights are fitted on the validation window; every number below is from the",
        "untouched test window.",
        "",
        "## Dataset",
        "",
        f"- Source: `{dataset['source']}`",
        f"- Rows: {dataset['rows']:,} ({dataset['attacks']:,} attacks, {dataset['attack_rate']*100:.1f}%)",
        f"- Split: {dataset['split']}",
        f"- Train / validation / test: {dataset['train_rows']:,} / {dataset['validation_rows']:,} / {dataset['test_rows']:,}",
        f"- LOF neighbourhood reference cap: {dataset['lof_reference_cap']:,} rows",
        "",
        "### Test-window composition",
        "",
        "| Attack type | Events |",
        "| --- | ---: |",
    ]
    for attack, count in dataset["test_attack_types"].items():
        lines.append(f"| {attack} | {count:,} |")

    lines += [
        "",
        "## Main results",
        "",
        "| Model | F1 (95% CI) | AUC-ROC | AUC-PR | Precision | Recall | Threshold |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name in MODELS:
        r = results[name]
        low, high = r["f1_ci95"]
        lines.append(
            f"| {name.replace('_', ' ').title()} | {r['f1']:.3f} [{low:.3f}, {high:.3f}] | "
            f"{r['auc_roc']:.3f} | {r['auc_pr']:.3f} | {r['precision']:.3f} | "
            f"{r['recall']:.3f} | {r['threshold']:.3f} |"
        )

    weights = results["sessionlock"].get("weights", {})
    lines += [
        "",
        "### Fusion weights",
        "",
        "Fitted logistic stack over validation ECDF scores (positive weight = more",
        "anomalous score increases risk):",
        "",
    ]
    for name, weight in weights.items():
        lines.append(f"- {name.replace('_', ' ').title()}: {weight:+.3f}")

    lines += [
        "",
        "## Per-attack-type recall (fused model)",
        "",
        "| Attack type | Events | Recall |",
        "| --- | ---: | ---: |",
    ]
    for attack, values in attack_recall.items():
        if attack == "benign":
            continue
        lines.append(f"| {attack.replace('_', ' ').title()} | {values['events']:,} | {values['recall']:.3f} |")
    if "benign" in attack_recall:
        lines.append(f"| Benign (specificity) | {attack_recall['benign']['events']:,} | {attack_recall['benign']['recall']:.3f} |")

    lines += [
        "",
        "## Latency",
        "",
        "| Model | p50 (ms) | p95 (ms) | p99 (ms) |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name in MODELS:
        r = results[name]
        lines.append(
            f"| {name.replace('_', ' ').title()} | {r.get('p50_ms', 0):.3f} | "
            f"{r.get('p95_ms', 0):.3f} | {r.get('p99_ms', 0):.3f} |"
        )

    if ablation_results:
        lines += [
            "",
            "## Feature-group ablation",
            "",
            "Same Random Forest, same sample; only the available feature group changes.",
            "",
            "| Configuration | Features | F1 | AUC-ROC | AUC-PR |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for name, values in ablation_results.items():
            lines.append(
                f"| {name} | {values['features']} | {values['f1']:.3f} | "
                f"{values['auc_roc']:.3f} | {values['auc_pr']:.3f} |"
            )

    lines += [
        "",
        "## Honesty notes",
        "",
        "- The dataset is synthetic; these numbers describe the generator, not a",
        "  production population. They are useful for relative comparison, not as a",
        "  deployment claim.",
        "- The supervised Random Forest never sees `decision` or the attack",
        "  annotations; using them would leak the label.",
        "- Unsupervised models are fitted on benign training rows only and are",
        "  calibrated once at fit time, so batching cannot reorder scores.",
        "- Thresholds are chosen to maximise F1 on validation. In production the",
        "  operating point should be chosen from a cost model, and the false-positive",
        "  rate at that point should be reported to users.",
        "- Fusion weights are fitted on validation data; the test window is never",
        "  used for tuning.",
        "",
    ]
    path.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/synthetic.parquet")
    parser.add_argument("--output", default="results")
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument("--limit", type=int, default=None, help="Smoke run on the most recent N rows")
    parser.add_argument("--ablation", action="store_true")
    args = parser.parse_args()

    run_all_experiments(
        args.data,
        args.output,
        not args.no_figures,
        limit=args.limit,
        run_ablation=args.ablation,
    )
