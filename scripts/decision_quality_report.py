#!/usr/bin/env python3
"""Decision-quality report from existing evaluation artifacts.

Reads results/results.json and demo_app/app/research_evidence.json and writes
a concise report focused on operating points, harm/cost, and detection quality.
No synthetic data is fabricated; metrics are derived only from existing files.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = json.loads((ROOT / "results/results.json").read_text())
RESEARCH = json.loads((ROOT / "demo_app/app/research_evidence.json").read_text())


def load():
    return RESULTS, RESEARCH


def cost_table(fpr, fnr, fp_cost=1.0, fn_cost=10.0, n=10000):
    # Expected cost per 10k events given rates and base prevalence from dataset.
    prev = RESULTS["dataset"]["attack_rate"]
    fp = (1 - prev) * fpr * n
    fn = prev * fnr * n
    return {
        "fp_per_10k": round(fp, 1),
        "fn_per_10k": round(fn, 1),
        "cost_per_10k": round(fp * fp_cost + fn * fn_cost, 1),
        "fp_cost": fp_cost,
        "fn_cost": fn_cost,
    }


def main():
    out_dir = ROOT / "results" / "decision_quality"
    out_dir.mkdir(parents=True, exist_ok=True)

    model = RESULTS["results"]["sessionlock"]
    legacy = {"precision": model["precision"], "recall": model["recall"], "f1": model["f1"], "auc_roc": model["auc_roc"], "threshold": model["threshold_used"]}
    per_attack = RESULTS["per_attack_recall"]

    cohorts = RESEARCH["risk"]["cohorts"]
    research_rows = []
    for cname, c in cohorts.items():
        for mode, m in c["modes"].items():
            research_rows.append({
                "cohort": cname,
                "mode": mode,
                "auc": m["auc"],
                "brier": m["brier"],
                "benign_interrupted": m["benign_interrupted"],
                "attacks_interrupted": m["attacks_interrupted"],
                "false_positives": m["false_positives"],
                "false_negatives": m["false_negatives"],
                "benign_count": m["benign_count"],
                "attack_count": m["attack_count"],
            })

    # Cost examples using withheld cohort research preset
    w = cohorts["withheld_scenarios"]["modes"]["Research preset"]
    fpr = w["false_positives"] / w["benign_count"]
    fnr = w["false_negatives"] / w["attack_count"]
    costs = [
        cost_table(fpr, fnr, fp_cost=1, fn_cost=10),
        cost_table(fpr, fnr, fp_cost=1, fn_cost=25),
        cost_table(fpr, fnr, fp_cost=1, fn_cost=50),
    ]

    report = {
        "legacy_fixed_threshold": legacy,
        "per_attack_recall": per_attack,
        "research_operating_points": research_rows,
        "cost_sensitivity_withheld_research_preset": {
            "fpr": round(fpr, 4), "fnr": round(fnr, 4), "scenarios": costs,
            "note": "Costs are illustrative per 10k events using dataset prevalence; replace with business-calibrated harm weights.",
        },
        "latency_ms": {k: RESULTS["results"][k].get("p95_ms") for k in ["heuristic", "isolation_forest", "lof", "supervised_rf"] if k in RESULTS["results"]},
        "quality_gates": [
            "Report benign interruption and per-attack detection, not only aggregate AUC.",
            "Select operating point by harm/cost and user burden, not by F1 alone.",
            "Report confidence intervals and withheld/shift cohorts.",
            "Treat synthetic metrics as bounded evidence, not production accuracy.",
        ],
    }
    (out_dir / "decision_quality_report.json").write_text(json.dumps(report, indent=2))

    md = ["# Decision Quality Report", "", "Derived from `results/results.json` and `demo_app/app/research_evidence.json`. No new synthetic data was generated.", "",
          "## Legacy fixed-threshold view (do not present alone)", "",
          "| Model | AUC-ROC | Precision | Recall | F1 | Threshold |", "|---|---:|---:|---:|---:|---:|",
          f"| SessionLock fusion | {legacy['auc_roc']:.3f} | {legacy['precision']:.3f} | {legacy['recall']:.3f} | {legacy['f1']:.3f} | {legacy['threshold']:.3f} |",
          "", "## Operating points (research evidence)", "", "| Cohort | Mode | AUC | Brier | Benign interrupted | Attacks interrupted | FP | FN |", "|---|---|---:|---:|---:|---:|---:|---:|"]
    for r in research_rows:
        md.append(f"| {r['cohort']} | {r['mode']} | {r['auc']:.3f} | {r['brier']:.3f} | {r['benign_interrupted']:.2%} | {r['attacks_interrupted']:.2%} | {r['false_positives']} | {r['false_negatives']} |")
    md += ["", "## Per-attack recall (legacy test split)", "", "| Attack type | Events | Recall / Specificity |", "|---|---:|---:|"]
    for k, v in per_attack.items():
        val = v['recall']
        note = " (specificity)" if k == "benign" else ""
        md.append(f"| {k} | {v['events']} | {val:.2%}{note} |")
    md += ["", "## Cost sensitivity (illustrative, withheld / research preset)", "",
           f"Using withheld cohort Research preset: FPR={fpr:.2%}, FNR={fnr:.2%}, dataset prevalence={RESULTS['dataset']['attack_rate']:.2%}.",
           "", "| FP cost | FN cost | FP / 10k events | FN / 10k events | Total cost / 10k |", "|---:|---:|---:|---:|---:|"]
    for c in costs:
        md.append(f"| {c['fp_cost']:.0f} | {c['fn_cost']:.0f} | {c['fp_per_10k']} | {c['fn_per_10k']} | {c['cost_per_10k']} |")
    md += ["", "## Quality gates", *[f"- {g}" for g in report["quality_gates"]],
           "", "## Latency (p95 ms, component models)", ""]
    for k, v in report["latency_ms"].items():
        if v is not None:
            md.append(f"- {k}: {v:.3f} ms")
    (out_dir / "decision_quality_report.md").write_text("\n".join(md) + "\n")
    print(out_dir / "decision_quality_report.md")


if __name__ == "__main__":
    main()
