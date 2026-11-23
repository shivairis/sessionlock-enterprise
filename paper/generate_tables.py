"""Generate paper tables from evaluation results."""

import json
from pathlib import Path


def load_results(results_dir: Path):
    """Load evaluation results."""
    results = {}
    for file in results_dir.glob("*.json"):
        with open(file) as f:
            results[file.stem] = json.load(f)
    return results


def format_value(val, precision=3):
    """Format value for LaTeX."""
    if isinstance(val, dict):
        mean = val.get("mean", 0)
        std = val.get("std", 0)
        if std > 0:
            return f"{mean:.{precision}f} $\\pm$ {std:.{precision}f}"
        return f"{mean:.{precision}f}"
    return f"{val:.{precision}f}"


def generate_model_comparison_table(results: dict, output_path: Path):
    """Generate model comparison table."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    metrics = ["f1", "auc_pr", "precision_at_10", "precision_at_100", "latency_p50", "latency_p99"]
    
    latex = """\\begin{table}[htbp]
\\centering
\\caption{Model Comparison on Synthetic Attack Dataset}
\\label{tab:model_comparison}
\\begin{tabular}{lcccccc}
\\toprule
Model & F1 & AUC-PR & P@10 & P@100 & Latency p50 (ms) & Latency p99 (ms) \\\\
\\midrule
"""
    
    for model in models:
        key = model.lower().replace(" ", "")
        row = [model]
        
        for metric in metrics:
            if key in results:
                if metric in ["latency_p50", "latency_p99"]:
                    latency_key = metric.replace("latency_", "")
                    if "latency" in results[key] and latency_key in results[key]["latency"]:
                        row.append(format_value(results[key]["latency"][latency_key]))
                    else:
                        row.append("--")
                elif metric in results[key]:
                    row.append(format_value(results[key][metric]))
                else:
                    row.append("--")
            else:
                row.append("--")
        
        latex += " & ".join(row) + " \\\\\n"
    
    latex += """\\bottomrule
\\end{tabular}
\\end{table}
"""
    
    output_path.write_text(latex)
    print(f"Generated {output_path}")


def generate_attack_type_table(results: dict, output_path: Path):
    """Generate attack type breakdown table."""
    attack_types = [
        "credential_stuffing", "session_hijack", "ip_rotation",
        "user_agent_spoofing", "insider_threat", "behavioral_mimicry"
    ]
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    
    latex = """\\begin{table}[htbp]
\\centering
\\caption{F1 Score by Attack Type}
\\label{tab:attack_types}
\\begin{tabular}{lcccccc}
\\toprule
Attack Type & Heuristic & IsolationForest & LOF & SupervisedRF \\\\
\\midrule
"""
    
    for attack in attack_types:
        row = [attack.replace("_", " ").title()]
        
        for model in models:
            key = model.lower().replace(" ", "")
            if key in results and "per_attack" in results[key]:
                per_attack = results[key]["per_attack"]
                if attack in per_attack and "f1" in per_attack[attack]:
                    row.append(format_value(per_attack[attack]["f1"]))
                else:
                    row.append("--")
            else:
                row.append("--")
        
        latex += " & ".join(row) + " \\\\\n"
    
    latex += """\\bottomrule
\\end{tabular}
\\end{table}
"""
    
    output_path.write_text(latex)
    print(f"Generated {output_path}")


def generate_ablation_table(results: dict, output_path: Path):
    """Generate ablation study table."""
    components = ["Full", "-Heuristic", "-Behavioral", "-Threat", "-Biometric"]
    metrics = ["f1", "auc_pr", "precision_at_10", "precision_at_100"]
    
    latex = """\\begin{table}[htbp]
\\centering
\\caption{Ablation Study: Component Contribution}
\\label{tab:ablation}
\\begin{tabular}{lcccc}
\\toprule
Configuration & F1 & AUC-PR & P@10 & P@100 \\\\
\\midrule
"""
    
    for comp in components:
        row = [comp]
        
        for metric in metrics:
            if comp in results and metric in results[comp]:
                row.append(format_value(results[comp][metric]))
            else:
                row.append("--")
        
        latex += " & ".join(row) + " \\\\\n"
    
    latex += """\\bottomrule
\\end{tabular}
\\end{table}
"""
    
    output_path.write_text(latex)
    print(f"Generated {output_path}")


def generate_cold_start_table(results: dict, output_path: Path):
    """Generate cold-start table."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    sample_sizes = [10, 50, 100, 500, 1000]
    
    latex = """\\begin{table}[htbp]
\\centering
\\caption{Cold-Start Performance (F1 Score)}
\\label{tab:cold_start}
\\begin{tabular}{lccccc}
\\toprule
Model & 10 samples & 50 samples & 100 samples & 500 samples & 1000 samples \\\\
\\midrule
"""
    
    for model in models:
        key = model.lower().replace(" ", "")
        row = [model]
        
        for n in sample_sizes:
            if key in results and "cold_start" in results[key]:
                cold = results[key]["cold_start"]
                if str(n) in cold and "f1" in cold[str(n)]:
                    row.append(format_value(cold[str(n)]["f1"]))
                else:
                    row.append("--")
            else:
                row.append("--")
        
        latex += " & ".join(row) + " \\\\\n"
    
    latex += """\\bottomrule
\\end{tabular}
\\end{table}
"""
    
    output_path.write_text(latex)
    print(f"Generated {output_path}")


def generate_latency_table(results: dict, output_path: Path):
    """Generate latency table."""
    models = ["Heuristic", "IsolationForest", "LOF", "SupervisedRF"]
    percentiles = ["p50", "p95", "p99"]
    
    latex = """\\begin{table}[htbp]
\\centering
\\caption{Inference Latency Percentiles (ms)}
\\label{tab:latency}
\\begin{tabular}{lccc}
\\toprule
Model & p50 & p95 & p99 \\\\
\\midrule
"""
    
    for model in models:
        key = model.lower().replace(" ", "")
        row = [model]
        
        for pctl in percentiles:
            if key in results and "latency" in results[key]:
                latency = results[key]["latency"]
                if pctl in latency:
                    row.append(format_value(latency[pctl]))
                else:
                    row.append("--")
            else:
                row.append("--")
        
        latex += " & ".join(row) + " \\\\\n"
    
    latex += """\\bottomrule
\\end{tabular}
\\end{table}
"""
    
    output_path.write_text(latex)
    print(f"Generated {output_path}")


def generate_all_tables(results_dir: str = "results", output_dir: str = "paper/tables"):
    """Generate all paper tables."""
    results_path = Path(results_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    results = load_results(results_path)
    
    if not results:
        print(f"No results found in {results_dir}. Run evaluation first.")
        return
    
    print("Generating tables...")
    generate_model_comparison_table(results, output_path / "model_comparison.tex")
    generate_attack_type_table(results, output_path / "attack_types.tex")
    generate_ablation_table(results, output_path / "ablation.tex")
    generate_cold_start_table(results, output_path / "cold_start.tex")
    generate_latency_table(results, output_path / "latency.tex")
    
    print(f"\nAll tables saved to {output_dir}")


if __name__ == "__main__":
    generate_all_tables()