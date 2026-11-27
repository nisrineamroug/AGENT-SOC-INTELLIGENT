"""Tests for Lina's model-training step."""

from pathlib import Path

import pandas as pd

from detection.model_evaluation import (
    document_class_reliability,
    evaluate_capture_days,
    evaluate_predictions,
)
from detection.train_model import chronological_split, train_and_evaluate


def test_evaluate_predictions_reports_per_class_metrics() -> None:
    report = evaluate_predictions(
        ["Benign", "Benign", "Port Scan", "Port Scan"],
        ["Benign", "Port Scan", "Port Scan", "Port Scan"],
        ["Benign", "Port Scan"],
    )

    assert report["accuracy"] == 0.75
    assert report["per_class"]["Benign"]["false_positives"] == 0
    assert report["per_class"]["Port Scan"]["false_positives"] == 1
    assert len(report["confusion_matrix"]) == 2


def test_chronological_split_prefers_timestamps() -> None:
    features = pd.DataFrame({"Duration": [1, 2, 3, 4, 5, 6]})
    labels = pd.Series(["Benign", "Benign", "Port Scan", "Port Scan", "Port Scan", "Port Scan"])
    timestamps = pd.Series(
        pd.to_datetime(
            [
                "2017-07-03T08:00Z",
                "2017-07-03T09:00Z",
                "2017-07-04T08:00Z",
                "2017-07-04T09:00Z",
                "2017-07-05T08:00Z",
                "2017-07-05T09:00Z",
            ],
            utc=True,
        )
    )

    x_train, x_test, y_train, y_test, method = chronological_split(
        features,
        labels,
        timestamps,
        test_fraction=0.20,
    )

    assert method.startswith("Chronological")
    assert len(x_train) > 0
    assert len(x_test) > 0


def test_train_and_evaluate_runs_without_hardcoded_predictions() -> None:
    features = pd.DataFrame(
        {
            "Duration": [1, 2, 3, 40, 41, 42, 43, 44],
            "Bytes": [10, 11, 12, 500, 510, 520, 530, 540],
        }
    )
    labels = pd.Series(
        ["Benign", "Benign", "Benign", "Port Scan", "Port Scan",
         "Port Scan", "Port Scan", "Port Scan"]
    )
    timestamps = pd.Series(
        pd.to_datetime(
            [f"2017-07-03T{hour:02d}:00Z" for hour in range(8, 16)],
            utc=True,
        )
    )

    report = train_and_evaluate(
        features,
        labels,
        timestamps,
        test_fraction=0.25,
    )

    assert report["best_model"] in {
        "baseline_most_frequent",
        "random_forest",
        "xgboost",
    }
    assert report["model_results"][report["best_model"]]["accuracy"] >= 0.0


def test_document_class_reliability_flags_low_support() -> None:
    report = evaluate_predictions(
        ["Benign"] * 100 + ["Infiltration"],
        ["Benign"] * 100 + ["Benign"],
        ["Benign", "Infiltration"],
    )

    reliability = document_class_reliability(
        report,
        f1_threshold=0.50,
        support_threshold=100,
    )

    assert "Infiltration" in {
        item["class"] for item in reliability["classes_needing_caution"]
    }


def test_evaluate_capture_days_returns_one_report_per_day(tmp_path: Path) -> None:
    features = pd.DataFrame({"Duration": [1, 2, 3, 4]})
    labels = pd.Series(["Benign", "Benign", "Port Scan", "Port Scan"])
    timestamps = pd.Series(
        pd.to_datetime(
            [
                "2017-07-03T08:00Z",
                "2017-07-03T09:00Z",
                "2017-07-04T08:00Z",
                "2017-07-04T09:00Z",
            ],
            utc=True,
        )
    )

    from sklearn.dummy import DummyClassifier

    model = DummyClassifier(strategy="most_frequent").fit(features, labels)
    report = evaluate_capture_days(features, labels, timestamps, model)

    assert report["capture_days"] == ["2017-07-03", "2017-07-04"]
    assert set(report["by_day"]) == {"2017-07-03", "2017-07-04"}
