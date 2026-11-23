"""Load published aggregate benchmark evidence for the console."""

import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def load_review_evidence():
    path = Path(__file__).with_name("review_evidence.json")
    try:
        evidence = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    if evidence.get("schema") != 1:
        return None
    return evidence


@lru_cache(maxsize=1)
def load_research_evidence():
    path = Path(__file__).with_name("research_evidence.json")
    try:
        evidence = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    return evidence if evidence.get("schema") == 1 else None
