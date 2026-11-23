#!/usr/bin/env python3
"""Run isolated demo regression tests; no credentials or live database changes."""
import subprocess
import sys
from pathlib import Path


if __name__ == "__main__":
    raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', 'tests/test_demo.py', '-q'], cwd=Path(__file__).resolve().parent))
