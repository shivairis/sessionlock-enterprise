#!/usr/bin/env python3
"""Run full evaluation pipeline."""

import argparse
import subprocess
import sys
from pathlib import Path


def run_command(cmd: list, cwd: Path = None) -> bool:
    """Run a command and return success."""
    print(f"Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=cwd)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description="Run SessionLock evaluation pipeline")
    parser.add_argument("--data", default="data/synthetic.parquet", help="Input data file")
    parser.add_argument("--output", default="results", help="Output directory")
    parser.add_argument("--skip-data", action="store_true", help="Skip data generation")
    parser.add_argument("--skip-eval", action="store_true", help="Skip evaluation")
    parser.add_argument("--skip-ablation", action="store_true", help="Skip ablation study")
    parser.add_argument("--skip-paper", action="store_true", help="Skip paper generation")
    args = parser.parse_args()
    
    project_root = Path(__file__).parent.parent
    python = "/opt/homebrew/bin/python3.11"
    
    # Generate synthetic data
    if not args.skip_data:
        print("\n=== Generating Synthetic Data ===")
        success = run_command([
            python, "evaluation/datasets/generate_synthetic.py",
            "--users", "1000",
            "--tenants", "10",
            "--sessions", "20",
            "--attack-ratio", "0.3",
            "--seed", "42",
            "--output", args.data,
        ], cwd=project_root)
        if not success:
            print("Data generation failed!")
            sys.exit(1)
    
    # Run evaluation
    if not args.skip_eval:
        print("\n=== Running Evaluation ===")
        success = run_command([
            python, "-m", "evaluation.experiments.run_all",
            "--data", args.data,
            "--output", args.output,
        ], cwd=project_root)
        if not success:
            print("Evaluation failed!")
            sys.exit(1)
    
    # Run ablation
    if not args.skip_ablation:
        print("\n=== Running Ablation Study ===")
        success = run_command([
            python, "-m", "evaluation.experiments.ablation",
            "--data", args.data,
            "--output", f"{args.output}/ablation",
        ], cwd=project_root)
        if not success:
            print("Ablation study failed!")
            sys.exit(1)
    
    # Generate paper figures/tables
    if not args.skip_paper:
        print("\n=== Generating Paper Assets ===")
        success = run_command([
            python, "-m", "paper.generate_figures",
        ], cwd=project_root)
        if not success:
            print("Figure generation failed!")
            sys.exit(1)
        
        success = run_command([
            python, "-m", "paper.generate_tables",
        ], cwd=project_root)
        if not success:
            print("Table generation failed!")
            sys.exit(1)
    
    print("\n=== Pipeline Complete ===")
    print(f"Results: {args.output}")
    print(f"Figures: paper/figures/")
    print(f"Tables: paper/tables/")


if __name__ == "__main__":
    main()