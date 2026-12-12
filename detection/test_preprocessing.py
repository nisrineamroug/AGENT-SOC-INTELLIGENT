"""Tests for Lina's CIC-IDS2017 preprocessing step."""

from pathlib import Path
import tempfile

import pandas as pd

from detection.preprocessing import (
    combine_raw_csv_files,
    expand_csv_paths,
    normalize_label,
    prepare_dataset,
)


def test_normalize_label_canonicalizes_attack_families() -> None:
    assert normalize_label("BENIGN") == "Benign"
    assert normalize_label("SSH-Patator") == "Brute Force"
    assert normalize_label("Web Attack � Brute Force") == "Web Attack"
    assert normalize_label("Portscan") == "Port Scan"
    assert normalize_label("Bot") == "Botnet"


def test_prepare_dataset_cleans_and_saves_outputs() -> None:
    frame = pd.DataFrame(
        {
            " Source IP ": ["192.0.2.1", "192.0.2.2", "192.0.2.1"],
            " Destination IP ": ["198.51.100.1", "198.51.100.2", "198.51.100.1"],
            " Timestamp ": ["4/7/2017 1:15", "4/7/2017 1:16", "4/7/2017 1:15"],
            " Label ": ["BENIGN", "Portscan", "BENIGN"],
            "Flow Duration": [10.0, 20.0, 10.0],
            "Flow Bytes/s": [100.0, float("inf"), 100.0],
            "All Missing": [float("nan"), float("nan"), float("nan")],
        }
    )

    with tempfile.TemporaryDirectory() as temporary_directory:
        root = Path(temporary_directory)
        csv_path = root / "traffic.csv"
        frame.to_csv(csv_path, index=False)

        report = prepare_dataset(
            csv_files=[csv_path],
            output_dir=root / "processed",
            pipeline_path=root / "models" / "preprocessing_pipeline.pkl",
            max_rows_per_class=10,
            chunk_size=2,
        )

        assert report["rows_saved"] == 2
        assert report["duplicates_removed"] == 1
        assert report["unknown_labels"] == 0
        assert set(report["class_counts"]) == {"Benign", "Port Scan"}
        assert (root / "processed" / "cicids2017_clean.csv.gz").exists()
        assert (root / "processed" / "model_features.csv.gz").exists()
        assert (root / "models" / "preprocessing_pipeline.pkl").exists()


def test_combine_raw_csv_files_accepts_latin1(tmp_path: Path) -> None:
    frame = pd.DataFrame({" Label ": ["Web Attack - XSS"], " Flow Duration ": [5]})
    csv_path = tmp_path / "latin.csv"
    frame.to_csv(csv_path, index=False, encoding="latin-1")

    combined = combine_raw_csv_files([csv_path])

    assert len(combined) == 1
    assert "Label" in combined.columns


def test_expand_csv_paths_expands_patterns_on_windows(tmp_path: Path) -> None:
    first = tmp_path / "Monday.csv"
    second = tmp_path / "Tuesday.csv"
    first.write_text("Label\nBENIGN\n", encoding="utf-8")
    second.write_text("Label\nPortscan\n", encoding="utf-8")

    expanded = expand_csv_paths([tmp_path / "*.csv"])

    assert expanded == [first, second]
