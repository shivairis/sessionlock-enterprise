"""Generate paper figures from evaluation results."""

import json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from pathlib import Path


def load_results(results_dir: Path):
    """Load evaluation results."""
    results = {}
    for file in results_dir.glob("*.json"):
        with open(file) as f:
            results[file.stem] = json.load(f)
    return results


def plot_model_comparison(results: dict, output_dir: Path):
    """Plot model comparison bar chart."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    metrics = ["f1", "auc_pr", "precision_at_10", "precision_at_100"]
    
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    axes = axes.flatten()
    
    for idx, metric in enumerate(metrics):
        ax = axes[idx]
        values = []
        errors = []
        
        for model in models:
            key = model.lower().replace(" ", "")
            if key in results and metric in results[key]:
                val = results[key][metric]
                values.append(val.get("mean", val) if isinstance(val, dict) else val)
                errors.append(val.get("std", 0) if isinstance(val, dict) else 0)
            else:
                values.append(0)
                errors.append(0)
        
        bars = ax.bar(models, values, yerr=errors, capsize=5, 
                      color=['#3498db', '#e74c3c', '#2ecc71', '#f39c12'])
        ax.set_title(metric.upper().replace("_", " "), fontsize=12)
        ax.set_ylabel("Score")
        ax.set_ylim(0, 1.05)
        ax.tick_params(axis='x', rotation=15)
        
        # Add value labels
        for bar, val in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.02,
                   f'{val:.3f}', ha='center', va='bottom', fontsize=10)
    
    plt.suptitle("Model Comparison on Synthetic Attack Data", fontsize=14)
    plt.tight_layout()
    plt.savefig(output_dir / "model_comparison.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def plot_attack_type_breakdown(results: dict, output_dir: Path):
    """Plot performance by attack type."""
    attack_types = [
        "credential_stuffing", "session_hijack", "ip_rotation",
        "user_agent_spoofing", "insider_threat", "behavioral_mimicry"
    ]
    
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    
    fig, axes = plt.subplots(2, 3, figsize=(15, 10))
    axes = axes.flatten()
    
    for idx, attack in enumerate(attack_types):
        ax = axes[idx]
        values = []
        
        for model in models:
            key = model.lower().replace(" ", "")
            if key in results and "per_attack" in results[key]:
                per_attack = results[key]["per_attack"]
                if attack in per_attack and "f1" in per_attack[attack]:
                    val = per_attack[attack]["f1"]
                    values.append(val.get("mean", val) if isinstance(val, dict) else val)
                else:
                    values.append(0)
            else:
                values.append(0)
        
        bars = ax.bar(models, values, color=['#3498db', '#e74c3c', '#2ecc71', '#f39c12'])
        ax.set_title(attack.replace("_", " ").title(), fontsize=11)
        ax.set_ylabel("F1 Score")
        ax.set_ylim(0, 1.05)
        ax.tick_params(axis='x', rotation=15)
    
    plt.suptitle("F1 Score by Attack Type", fontsize=14)
    plt.tight_layout()
    plt.savefig(output_dir / "attack_type_breakdown.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def plot_latency_comparison(results: dict, output_dir: Path):
    """Plot latency comparison."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    percentiles = ["p50", "p95", "p99"]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    x = np.arange(len(models))
    width = 0.25
    
    for i, pctl in enumerate(percentiles):
        values = []
        for model in models:
            key = model.lower().replace(" ", "")
            if key in results and "latency" in results[key]:
                latency = results[key]["latency"]
                if pctl in latency:
                    val = latency[pctl]
                    values.append(val.get("mean", val) if isinstance(val, dict) else val)
                else:
                    values.append(0)
            else:
                values.append(0)
        
        bars = ax.bar(x + i * width, values, width, label=pctl.upper(),
                      color=['#3498db', '#e74c3c', '#2ecc71'][i])
    
    ax.set_xlabel("Model")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Inference Latency Percentiles", fontsize=12)
    ax.set_xticks(x + width)
    ax.set_xticklabels(models, rotation=15)
    ax.legend()
    ax.set_yscale('log')
    
    plt.tight_layout()
    plt.savefig(output_dir / "latency_comparison.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def plot_cold_start(results: dict, output_dir: Path):
    """Plot cold-start performance."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    sample_sizes = [10, 50, 100, 500, 1000]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    for model in models:
        key = model.lower().replace(" ", "")
        if key in results and "cold_start" in results[key]:
            cold = results[key]["cold_start"]
            values = [cold.get(str(n), {}).get("f1", {}).get("mean", 0) for n in sample_sizes]
            ax.plot(sample_sizes, values, 'o-', label=model, linewidth=2, markersize=6)
    
    ax.set_xlabel("Training Samples per User")
    ax.set_ylabel("F1 Score")
    ax.set_title("Cold-Start Performance", fontsize=12)
    ax.set_xscale('log')
    ax.set_ylim(0, 1.05)
    ax.legend()
    ax.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(output_dir / "cold_start.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def plot_ablation(results: dict, output_dir: Path):
    """Plot ablation study."""
    components = ["Full", "-Heuristic", "-Behavioral", "-Threat", "-Biometric"]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    values = []
    for comp in components:
        if comp in results and "f1" in results[comp]:
            val = results[comp]["f1"]
            values.append(val.get("mean", val) if isinstance(val, dict) else val)
        else:
            values.append(0)
    
    bars = ax.bar(components, values, color=['#2c3e50', '#e74c3c', '#3498db', '#2ecc71', '#f39c12'])
    ax.set_ylabel("F1 Score")
    ax.set_title("Ablation Study: Component Contribution", fontsize=12)
    ax.set_ylim(0, 1.05)
    ax.tick_params(axis='x', rotation=15)
    
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.02,
               f'{val:.3f}', ha='center', va='bottom', fontsize=10)
    
    plt.tight_layout()
    plt.savefig(output_dir / "ablation.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def plot_roc_curves(results: dict, output_dir: Path):
    """Plot ROC curves."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    
    fig, ax = plt.subplots(figsize=(8, 8))
    
    for model in models:
        key = model.lower().replace(" ", "")
        if key in results and "roc_curve" in results[key]:
            roc = results[key]["roc_curve"]
            fpr = roc.get("fpr", [])
            tpr = roc.get("tpr", [])
            auc = roc.get("auc", 0)
            if len(fpr) > 0 and len(tpr) > 0:
                ax.plot(fpr, tpr, label=f"{model} (AUC={auc:.3f})", linewidth=2)
    
    ax.plot([0, 1], [0, 1], 'k--', alpha=0.5)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curves", fontsize=12)
    ax.legend()
    ax.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(output_dir / "roc_curves.pdf", dpi=300, bbox_inches='tight')
    plt.close()


def generate_all_figures(results_dir: str = "results", output_dir: str = "paper/figures"):
    """Generate all paper figures."""
    results_path = Path(results_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    results = load_results(results_path)
    
    if not results:
        print(f"No results found in {results_dir}. Run evaluation first.")
        return
    
    print("Generating figures...")
    plot_model_comparison(results, output_path)
    print("  - model_comparison.pdf")
    
    plot_attack_type_breakdown(results, output_path)
    print("  - attack_type_breakdown.pdf")
    
    plot_latency_comparison(results, output_path)
    print("  - latency_comparison.pdf")
    
    plot_cold_start(results, output_path)
    print("  - cold_start.pdf")
    
    plot_ablation(results, output_path)
    print("  - ablation.pdf")
    
    plot_roc_curves(results, output_path)
    print("  - roc_curves.pdf")
    
    print(f"\nAll figures saved to {output_dir}")


if __name__ == "__main__":
    generate_all_figures()