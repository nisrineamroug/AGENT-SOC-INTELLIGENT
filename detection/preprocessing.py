"""CIC-IDS2017 loading, cleaning, label normalization, and preprocessing."""

from __future__ import annotations

import json
import logging
import argparse
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler


LOGGER = logging.getLogger(__name__)

CANONICAL_LABELS = {
    "benign": "Benign",
    "brute force": "Brute Force",
    "ssh-patator": "Brute Force",
    "ftp-patator": "Brute Force",
    "dos": "DoS/DDoS",
    "ddos": "DoS/DDoS",
    "slowloris": "DoS/DDoS",
    "slowhttptest": "DoS/DDoS",
    "hulk": "DoS/DDoS",
    "goldeneye": "DoS/DDoS",
    "heartbleed": "DoS/DDoS",
    "web attack": "Web Attack",
    "cross site scripting": "Web Attack",
    "sql injection": "Web Attack",
    "portscan": "Port Scan",
    "port scan": "Port Scan",
    "bot": "Botnet",
    "botnet": "Botnet",
    "infiltration": "Infiltration",
}

METADATA_COLUMNS = {
    "source ip",
    "destination ip",
    "timestamp",
    "timestamp utc",
    "source port",
    "destination port",
    "protocol",
}

DROP_COLUMNS = {
    "label",
    "attack_label",
    "canonical_label",
    "source ip",
    "destination ip",
    "timestamp",
    "flow id",
    "id",
}


def normalize_column_names(frame: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace and normalize the duplicated header convention."""
    frame = frame.copy()
    frame.columns = [str(column).strip() for column in frame.columns]
    frame = frame.loc[:, ~frame.columns.duplicated()]
    return frame


def normalize_label(label: object) -> str:
    """Map raw CIC-IDS2017 labels to the shared canonical attack classes."""
    if pd.isna(label):
        return "Unknown"

    text = " ".join(str(label).strip().replace("�", "-").split())
    text = text.lower().replace("_", " ").replace("-", " ")
    text = " ".join(text.split())

    if text in {"benign", "normal"}:
        return "Benign"
    if text.startswith("web attack"):
        return "Web Attack"
    if "port scan" in text or "portscan" in text:
        return "Port Scan"
    if "brute force" in text or "patator" in text:
        return "Brute Force"
    if "dos" in text or "ddos" in text or "slowloris" in text or "slowhttptest" in text:
        return "DoS/DDoS"
    if "bot" in text:
        return "Botnet"
    if "infiltration" in text:
        return "Infiltration"

    return CANONICAL_LABELS.get(text, "Unknown")


def find_column(frame: pd.DataFrame, name: str) -> str | None:
    normalized = {str(column).strip().lower(): str(column) for column in frame.columns}
    return normalized.get(name.lower())


def convert_timestamp(series: pd.Series) -> pd.Series:
    """Convert CIC day-first, 12-hour-style timestamps to UTC ISO 8601."""
    parsed = pd.to_datetime(
        series,
        errors="coerce",
        dayfirst=True,
        format="mixed",
    )
    if getattr(parsed.dt, "tz", None) is not None:
        utc = parsed.dt.tz_convert("UTC")
    else:
        # CIC-IDS2017 capture timestamps are documented by this project as UTC-3.
        utc = parsed.dt.tz_localize("Etc/GMT+3", ambiguous="NaT", nonexistent="shift_forward")
        utc = utc.dt.tz_convert("UTC")
    return utc


def replace_nonfinite(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    numeric_columns = frame.select_dtypes(include=["number"]).columns
    frame[numeric_columns] = frame[numeric_columns].replace([np.inf, -np.inf], np.nan)
    return frame


def combine_raw_csv_files(
    csv_files: Iterable[Path],
    encodings: tuple[str, ...] = ("utf-8", "cp1252", "latin-1"),
) -> pd.DataFrame:
    """Load and combine CIC CSV files, using a latin-1 fallback when needed."""
    frames: list[pd.DataFrame] = []
    for csv_file in csv_files:
        frame = None
        last_error: UnicodeDecodeError | pd.errors.ParserError | OSError | None = None
        for encoding in encodings:
            try:
                frame = pd.read_csv(csv_file, encoding=encoding, low_memory=False)
                break
            except (UnicodeDecodeError, pd.errors.ParserError, OSError) as error:
                last_error = error
        if frame is None:
            raise ValueError(f"Could not read {csv_file}: {last_error}")
        frames.append(normalize_column_names(frame))

    if not frames:
        raise ValueError("No CIC-IDS2017 CSV files were supplied.")

    combined = pd.concat(frames, ignore_index=True, sort=False)
    combined = normalize_column_names(combined)
    return combined


def drop_columns_with_leakage(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """Drop answer and identity fields that must not be model features."""
    lower_to_original = {str(column).lower(): str(column) for column in frame.columns}
    to_drop = [
        original
        for lower, original in lower_to_original.items()
        if lower in DROP_COLUMNS
    ]
    return frame.drop(columns=to_drop, errors="ignore"), to_drop


def stratified_limit(
    frame: pd.DataFrame,
    label_column: str,
    max_rows_per_class: int = 10_000,
    random_state: int = 42,
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Limit very large classes while preserving every small class."""
    if max_rows_per_class < 1:
        raise ValueError("max_rows_per_class must be at least 1.")

    counts_before = frame[label_column].value_counts(dropna=False).astype(int).to_dict()
    sampled_parts: list[pd.DataFrame] = []
    counts_after: dict[str, int] = {}

    for label, group in frame.groupby(label_column, sort=False, dropna=False):
        if len(group) > max_rows_per_class:
            kept = group.sample(n=max_rows_per_class, random_state=random_state)
        else:
            kept = group
        sampled_parts.append(kept)
        counts_after[str(label)] = len(kept)

    sampled = pd.concat(sampled_parts, ignore_index=True)
    LOGGER.info("Before class limits: %s", counts_before)
    LOGGER.info("After class limits: %s", counts_after)
    return sampled, counts_after


def prepare_dataset(
    csv_files: Iterable[Path],
    output_dir: Path,
    pipeline_path: Path,
    max_rows_per_class: int | None = 10_000,
    random_state: int = 42,
) -> dict[str, object]:
    """Run Lina's Step 1 end to end and save audit-friendly outputs."""
    combined = combine_raw_csv_files(csv_files)
    combined = normalize_column_names(combined)
    combined = replace_nonfinite(combined)

    label_column = find_column(combined, "label")
    if label_column is None:
        raise ValueError("The CIC CSV files must contain a 'Label' column.")

    raw_label = combined[label_column]
    missing_label_mask = raw_label.isna() | raw_label.astype(str).str.strip().eq("")
    missing_label_count = int(missing_label_mask.sum())
    if missing_label_count:
        LOGGER.warning(
            "Dropping %d rows with missing labels (empty CSV tail or missing Label value).",
            missing_label_count,
        )
    combined = combined.loc[~missing_label_mask].copy()

    combined["Canonical Label"] = combined[label_column].map(normalize_label)
    unknown_count = int(combined["Canonical Label"].eq("Unknown").sum())
    if unknown_count:
        raw_unknown = sorted(combined.loc[combined["Canonical Label"].eq("Unknown"), label_column].dropna().unique())
        LOGGER.warning("Unknown raw labels retained for review: %s", raw_unknown)

    timestamp_column = find_column(combined, "timestamp")
    if timestamp_column is not None:
        combined["Timestamp UTC"] = convert_timestamp(combined[timestamp_column])

    before_duplicates = len(combined)
    combined = combined.drop_duplicates()
    duplicates_removed = before_duplicates - len(combined)

    if max_rows_per_class is not None:
        combined, class_counts_after = stratified_limit(
            combined,
            "Canonical Label",
            max_rows_per_class=max_rows_per_class,
            random_state=random_state,
        )
    else:
        class_counts_after = combined["Canonical Label"].value_counts().astype(int).to_dict()

    feature_frame, dropped_feature_columns = drop_columns_with_leakage(combined)
    numeric_feature_columns: list[str] = []
    converted_columns: list[str] = []
    for column in feature_frame.columns:
        if column == "Canonical Label" or str(column).strip().lower() in METADATA_COLUMNS:
            continue
        original = pd.to_numeric(feature_frame[column], errors="coerce")
        if original.notna().sum() > 0:
            feature_frame[column] = original
            numeric_feature_columns.append(str(column))
        else:
            converted_columns.append(str(column))
    feature_frame = feature_frame[numeric_feature_columns]

    if not numeric_feature_columns:
        raise ValueError("No numeric model features remain after cleaning.")

    all_missing_columns = [
        column
        for column in numeric_feature_columns
        if feature_frame[column].isna().all()
    ]
    if all_missing_columns:
        feature_frame = feature_frame.drop(columns=all_missing_columns)
        numeric_feature_columns = [
            column for column in numeric_feature_columns if column not in all_missing_columns
        ]

    if feature_frame.shape[1] == 0:
        raise ValueError("No usable model features remain after missing-value checks.")

    pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    pipeline.fit(feature_frame)

    output_dir.mkdir(parents=True, exist_ok=True)
    pipeline_path.parent.mkdir(parents=True, exist_ok=True)

    output_frame = combined.copy()
    output_frame = output_frame.drop(columns=dropped_feature_columns, errors="ignore")
    output_frame = output_frame.drop(columns=["Canonical Label"], errors="ignore")
    output_frame["Canonical Label"] = combined["Canonical Label"]
    output_frame.to_csv(output_dir / "cicids2017_clean.csv.gz", index=False, compression="gzip")

    feature_frame.to_csv(output_dir / "model_features.csv.gz", index=False, compression="gzip")
    combined["Canonical Label"].to_csv(
        output_dir / "model_labels.csv",
        index=False,
        header=["Canonical Label"],
    )

    joblib.dump(
        {
            "pipeline": pipeline,
            "feature_columns": numeric_feature_columns,
            "label_column": "Canonical Label",
            "canonical_labels": sorted(combined["Canonical Label"].unique().tolist()),
            "source_files": [str(path) for path in csv_files],
        },
        pipeline_path,
    )

    report = {
        "rows_combined": int(before_duplicates),
        "duplicates_removed": int(duplicates_removed),
        "rows_saved": int(len(combined)),
        "unknown_labels": int(unknown_count),
        "missing_labels_removed": missing_label_count,
        "class_counts": class_counts_after,
        "dropped_feature_columns": sorted(dropped_feature_columns),
        "all_missing_columns_removed": sorted(all_missing_columns),
        "non_numeric_or_empty_columns_removed": sorted(converted_columns),
        "numeric_feature_count": len(numeric_feature_columns),
        "numeric_feature_columns": numeric_feature_columns,
        "timestamp_conversion": "CIC local capture time interpreted as UTC-3 fixed offset, then converted to UTC",
        "max_rows_per_class": max_rows_per_class,
        "random_state": random_state,
    }
    (output_dir / "preprocessing_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return report


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Prepare CIC-IDS2017 CSV files for Lina's detection model."
    )
    parser.add_argument(
        "csv_files",
        nargs="+",
        type=Path,
        help="CIC-IDS2017 CSV files to combine.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data") / "processed",
        help="Processed data output directory.",
    )
    parser.add_argument(
        "--pipeline",
        type=Path,
        default=Path("models") / "preprocessing_pipeline.pkl",
        help="Where to save the preprocessing pipeline.",
    )
    parser.add_argument(
        "--max-rows-per-class",
        type=int,
        default=10_000,
        help="Maximum retained rows per canonical class; use 0 for all rows.",
    )
    parser.add_argument("--random-state", type=int, default=42)
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    arguments = build_argument_parser().parse_args()
    max_rows = arguments.max_rows_per_class
    report = prepare_dataset(
        csv_files=arguments.csv_files,
        output_dir=arguments.output_dir,
        pipeline_path=arguments.pipeline,
        max_rows_per_class=None if max_rows == 0 else max_rows,
        random_state=arguments.random_state,
    )
    LOGGER.info("Preprocessing report: %s", json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
