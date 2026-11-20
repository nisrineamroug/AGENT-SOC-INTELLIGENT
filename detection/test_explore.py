"""Tests for Lina's Step 2 exploratory data analysis."""

from pathlib import Path
import tempfile

import pandas as pd

from detection.explore import load_prepared_data, run_eda, summarize_dataset


def test_load_prepared_data_validates_matching_rows(tmp_path: Path) -> None:
    features = tmp_path / "features.csv.gz"
    labels = tmp_path / "labels.csv"
    pd.DataFrame({"Duration": [1, 2]}).to_csv(features, index=False, compression="gzip")
    pd.DataFrame({"Canonical Label": ["Benign", "Port Scan"]}).to_csv(labels, index=False)

    loaded_features, loaded_labels = load_prepared_data(features, labels)

    assert len(loaded_features) == 2
    assert loaded_labels.tolist() == ["Benign", "Port Scan"]


def test_load_prepared_data_rejects_row_mismatch(tmp_path: Path) -> None:
    features = tmp_path / "features.csv.gz"
    labels = tmp_path / "labels.csv"
    pd.DataFrame({"Duration": [1]}).to_csv(features, index=False, compression="gzip")
    pd.DataFrame({"Canonical Label": ["Benign", "Port Scan"]}).to_csv(labels, index=False)

    try:
        load_prepared_data(features, labels)
    except ValueError as error:
        assert "row counts differ" in str(error)
    else:
        raise AssertionError("A row-count mismatch must be rejected.")


def test_summarize_dataset_reports_binary_and_class_counts() -> None:
    features = pd.DataFrame(
        {
            "Duration": [1.0, 20.0, 2.0, 40.0],
            "Bytes": [10.0, 100.0, 11.0, 200.0],
        }
    )
    labels = pd.Series(["Benign", "Port Scan", "Benign", "DoS/DDoS"])

    summary = summarize_dataset(features, labels)

    assert summary["row_count"] == 4
    assert summary["benign_count"] == 2
    assert summary["malicious_count"] == 2
    assert summary["class_counts"]["Port Scan"] == 1
    assert "Duration" in summary["key_features_by_median_separation"]


def test_run_eda_creates_report_and_all_charts() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        features = root / "features.csv.gz"
        labels = root / "labels.csv"
        pd.DataFrame({"Duration": [1.0, 20.0], "Bytes": [10.0, 100.0]}).to_csv(
            features,
            index=False,
            compression="gzip",
        )
        pd.DataFrame({"Canonical Label": ["Benign", "Port Scan"]}).to_csv(
            labels,
            index=False,
        )

        report = run_eda(features, labels, root / "eda")

        assert (root / "eda" / "eda_report.json").exists()
        for chart_name in (
            "binary_chart",
            "class_chart",
            "feature_chart",
            "correlation_chart",
        ):
            assert Path(report["chart_files"][chart_name]).exists()
