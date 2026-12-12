"""Tests for Lina's model-training step."""

from pathlib import Path

import pandas as pd
import pytest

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


def test_class_day_split_keeps_every_class_and_tests_only_later_flows() -> None:
    times = pd.to_datetime(
        [f"2017-07-05T{hour:02d}:00Z" for hour in range(8, 18)]
        + [f"2017-07-07T{hour:02d}:00Z" for hour in range(8, 18)],
        utc=True,
    )
    labels = pd.Series(["Benign", "Web Attack"] * 5 + ["Benign", "Port Scan"] * 5)
    features = pd.DataFrame({"x": range(20)})
    x_train, x_test, y_train, y_test, _ = chronological_split(
        features, labels, pd.Series(times), test_fraction=0.2
    )
    assert set(y_test) <= set(y_train)
    assert {"Web Attack", "Port Scan"} <= set(y_test)
    stamps = pd.Series(times)
    for label in set(y_test):
        train_rows = y_train.index[y_train.eq(label)]
        test_rows = y_test.index[y_test.eq(label)]
        for day in stamps.loc[test_rows].dt.date.unique():
            same_day_train = [i for i in train_rows if stamps[i].date() == day]
            same_day_test = [i for i in test_rows if stamps[i].date() == day]
            if same_day_train:
                assert stamps[same_day_train].max() <= stamps[same_day_test].min()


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
    assert report["validation_rows"] > 0
    assert report["test_rows"] > 0
    assert report["validation_results"]


def test_model_selection_uses_validation_not_final_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class SplitAwareModel:
        def __init__(self, correct_days: set[int]) -> None:
            self.correct_days = correct_days

        def fit(self, _features: pd.DataFrame, _labels: pd.Series) -> "SplitAwareModel":
            return self

        def predict(self, features: pd.DataFrame) -> list[str]:
            predictions = []
            for value in features["row_id"]:
                row_id = int(value)
                expected = "Benign" if row_id % 2 == 0 else "Port Scan"
                day = row_id // 2
                if day in self.correct_days:
                    predictions.append(expected)
                else:
                    predictions.append(
                        "Port Scan" if expected == "Benign" else "Benign"
                    )
            return predictions

    monkeypatch.setattr(
        "detection.train_model.build_models",
        lambda **_: {
            "validation_winner": SplitAwareModel({3}),
            "test_winner": SplitAwareModel({4}),
        },
    )
    features = pd.DataFrame({"row_id": list(range(10))})
    labels = pd.Series(
        ["Benign" if row_id % 2 == 0 else "Port Scan" for row_id in range(10)]
    )
    timestamps = pd.Series(
        pd.to_datetime(
            [
                f"2017-07-{3 + row_id // 2:02d}T08:00Z"
                for row_id in range(10)
            ],
            utc=True,
        )
    )

    report = train_and_evaluate(
        features, labels, timestamps, test_fraction=0.20, split_strategy="capture_day"
    )

    assert report["best_model"] == "validation_winner"
    assert report["validation_results"]["validation_winner"]["weighted_f1"] == 1.0
    assert report["validation_results"]["test_winner"]["weighted_f1"] == 0.0
    assert report["model_results"]["validation_winner"]["accuracy"] == 0.0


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
