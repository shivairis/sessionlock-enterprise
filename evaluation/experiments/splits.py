"""Dataset splits.

The synthetic generator gives every user a separate, non-overlapping time
window. A global time split therefore produces *disjoint users*: the heuristic
baseline has no per-user history to compare against, and every test event looks
like a cold start. That is not the continuous-authentication task.

The primary split is therefore **per user, by session, in time order**: the
first 60% of each user's sessions train the baseline, the next 20% tune it, and
the last 20% are held out. Sessions are never split across windows.
"""

from __future__ import annotations

import numpy as np
import pandas as pd


def session_temporal_split(
    df: pd.DataFrame,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split each user's sessions into train/validation/test by start time."""
    frame = df.sort_values(["user_id", "timestamp"]).copy()
    sessions = (
        frame.groupby(["user_id", "session_id"], sort=False)["timestamp"]
        .min()
        .reset_index()
    )
    assignment: dict[str, str] = {}

    for _, group in sessions.groupby("user_id", sort=False):
        group = group.sort_values("timestamp")
        count = len(group)
        if count < 3:
            for session_id in group["session_id"]:
                assignment[session_id] = "train"
            continue
        train_end = max(1, int(round(count * train_ratio)))
        val_end = max(train_end + 1, int(round(count * (train_ratio + val_ratio))))
        val_end = min(val_end, count - 1)  # never leave test empty
        for index, session_id in enumerate(group["session_id"]):
            if index < train_end:
                assignment[session_id] = "train"
            elif index < val_end:
                assignment[session_id] = "validation"
            else:
                assignment[session_id] = "test"

    frame["_split"] = frame["session_id"].map(assignment).fillna("train")
    train = frame[frame["_split"] == "train"].drop(columns="_split")
    validation = frame[frame["_split"] == "validation"].drop(columns="_split")
    test = frame[frame["_split"] == "test"].drop(columns="_split")
    return train, validation, test


def temporal_tri_split(
    df: pd.DataFrame,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Global time split, kept for reference and cold-start experiments."""
    frame = df.sort_values("timestamp").reset_index(drop=True)
    train_end = int(len(frame) * train_ratio)
    val_end = int(len(frame) * (train_ratio + val_ratio))
    return frame.iloc[:train_end], frame.iloc[train_end:val_end], frame.iloc[val_end:]


def describe_split(train: pd.DataFrame, validation: pd.DataFrame, test: pd.DataFrame) -> dict:
    def users(part: pd.DataFrame) -> int:
        return int(part["user_id"].nunique()) if "user_id" in part else 0

    return {
        "train_rows": int(len(train)),
        "validation_rows": int(len(validation)),
        "test_rows": int(len(test)),
        "users_train": users(train),
        "users_validation": users(validation),
        "users_test": users(test),
        "user_overlap_train_test": int(
            len(set(train["user_id"]).intersection(set(test["user_id"])))
        ),
        "session_overlap_train_test": int(
            len(set(train["session_id"]).intersection(set(test["session_id"])))
        ),
    }
