"""Metrics and reporting for Lina's CIC-IDS2017 models."""

from __future__ import annotations

from typing import Iterable

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)


def evaluate_predictions(
    y_true: Iterable[str],
    y_pred: Iterable[str],
    labels: list[str],
) -> dict[str, object]:
    """Calculate overall, per-class, and false-positive metrics."""
    y_true_array = np.asarray(list(y_true), dtype=object)
    y_pred_array = np.asarray(list(y_pred), dtype=object)

    precision, recall, f1, support = precision_recall_fscore_support(
        y_true_array,
        y_pred_array,
        labels=labels,
        zero_division=0,
    )
    matrix = confusion_matrix(y_true_array, y_pred_array, labels=labels)
    per_class: dict[str, dict[str, float | int]] = {}

    for index, label in enumerate(labels):
        false_positives = int(matrix[:, index].sum() - matrix[index, index])
        false_negatives = int(matrix[index, :].sum() - matrix[index, index])
        denominator = int(matrix[:, index].sum())
        per_class[label] = {
            "precision": float(precision[index]),
            "recall": float(recall[index]),
            "f1": float(f1[index]),
            "support": int(support[index]),
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "false_positive_rate": (
                float(false_positives / denominator) if denominator else 0.0
            ),
        }

    return {
        "accuracy": float(accuracy_score(y_true_array, y_pred_array)),
        "macro_precision": float(precision.mean()),
        "macro_recall": float(recall.mean()),
        "macro_f1": float(f1.mean()),
        "weighted_f1": float(
            f1_score(y_true_array, y_pred_array, labels=labels, average="weighted", zero_division=0)
        ),
        "per_class": per_class,
        "labels": labels,
        "confusion_matrix": matrix.tolist(),
    }


def confusion_matrix_frame(report: dict[str, object]) -> pd.DataFrame:
    """Convert a confusion matrix report to a labeled DataFrame."""
    labels = list(report["labels"])
    return pd.DataFrame(report["confusion_matrix"], index=labels, columns=labels)


def evaluate_capture_days(
    features: pd.DataFrame,
    labels: pd.Series,
    timestamps: pd.Series,
    model: object,
) -> dict[str, object]:
    """Evaluate a fitted model on each capture date as an explicit leakage check."""
    if len(features) != len(labels) or len(features) != len(timestamps):
        raise ValueError("Features, labels, and timestamps must contain equal row counts.")

    by_day: dict[str, dict[str, object]] = {}
    known_days = sorted(
        timestamps.dropna().dt.date.astype(str).unique().tolist()
    )

    for day in known_days:
        mask = timestamps.dt.date.astype(str).eq(day)
        day_features = features.loc[mask]
        day_labels = labels.loc[mask]
        if day_features.empty:
            continue
        predictions = model.predict(day_features)
        by_day[day] = evaluate_predictions(
            day_labels.tolist(),
            predictions.tolist(),
            sorted(labels.unique().tolist()),
        )

    return {
        "capture_days": known_days,
        "by_day": by_day,
        "missing_days": [
            str(day)
            for day in sorted(timestamps.dropna().dt.date.unique().tolist())
            if str(day) not in by_day
        ],
    }


def document_class_reliability(
    report: dict[str, object],
    f1_threshold: float = 0.50,
    support_threshold: int = 100,
) -> dict[str, object]:
    """Flag classes that need caution instead of silently dropping them."""
    if not 0.0 <= f1_threshold <= 1.0:
        raise ValueError("f1_threshold must be in the inclusive range 0 to 1.")
    if support_threshold < 1:
        raise ValueError("support_threshold must be at least 1.")

    reliable: list[str] = []
    unreliable: list[dict[str, object]] = []
    for label, metrics in report["per_class"].items():
        reasons: list[str] = []
        if int(metrics["support"]) < support_threshold:
            reasons.append(f"support below {support_threshold}")
        if float(metrics["f1"]) < f1_threshold:
            reasons.append(f"F1 below {f1_threshold:.2f}")
        if reasons:
            unreliable.append(
                {
                    "class": label,
                    "reasons": reasons,
                    "support": int(metrics["support"]),
                    "f1": float(metrics["f1"]),
                    "recall": float(metrics["recall"]),
                }
            )
        else:
            reliable.append(label)

    return {
        "reliable_classes": reliable,
        "classes_needing_caution": unreliable,
        "f1_threshold": f1_threshold,
        "support_threshold": support_threshold,
    }
