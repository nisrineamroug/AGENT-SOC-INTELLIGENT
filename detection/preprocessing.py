"""CIC-IDS2017 loading, cleaning, label normalization, and preprocessing."""

from __future__ import annotations

import json
import logging
import argparse
import sqlite3
import tempfile
from contextlib import closing
from glob import glob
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


def expand_csv_paths(csv_files: Iterable[Path]) -> list[Path]:
    """Expand CSV path patterns consistently on Windows, macOS, and Linux."""
    expanded: list[Path] = []
    for csv_file in csv_files:
        matches = sorted(
            Path(match)
            for match in glob(str(csv_file))
            if Path(match).is_file()
        )
        if not matches and csv_file.is_file():
            matches = [csv_file]
        if not matches:
            raise FileNotFoundError(f"No CSV files matched: {csv_file}")
        expanded.extend(matches)
    if not expanded:
        raise ValueError("No CIC-IDS2017 CSV files were supplied.")
    return list(dict.fromkeys(expanded))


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


def _read_limited_dataset(
    csv_files: list[Path],
    max_rows_per_class: int,
    random_state: int,
    chunk_size: int,
) -> tuple[pd.DataFrame, dict[str, object]]:
    if max_rows_per_class < 1:
        raise ValueError("max_rows_per_class must be at least 1.")
    if chunk_size < 1:
        raise ValueError("chunk_size must be at least 1.")

    columns: list[str] = []
    for csv_file in csv_files:
        header = pd.read_csv(csv_file, nrows=0, encoding="latin-1")
        for column in normalize_column_names(header).columns:
            if column not in columns:
                columns.append(column)

    label_column = find_column(pd.DataFrame(columns=columns), "label")
    if label_column is None:
        raise ValueError("The CIC CSV files must contain a 'Label' column.")
    timestamp_column = find_column(pd.DataFrame(columns=columns), "timestamp")

    rng = np.random.default_rng(random_state)
    reservoirs: dict[str, pd.DataFrame] = {}
    class_counts: dict[str, int] = {}
    missing_labels = 0
    valid_rows = 0
    unknown_rows = 0
    unique_rows = 0
    row_position = 0

    with tempfile.TemporaryDirectory(prefix="cicids-deduplicate-") as temporary_dir:
        seen_path = Path(temporary_dir) / "seen.sqlite3"
        with closing(sqlite3.connect(seen_path)) as connection:
            connection.execute("PRAGMA journal_mode=OFF")
            connection.execute("PRAGMA synchronous=OFF")
            connection.execute(
                """
                CREATE TABLE seen (
                    fingerprint INTEGER PRIMARY KEY,
                    first_position INTEGER NOT NULL UNIQUE
                )
                """
            )
            connection.execute(
                "CREATE INDEX seen_position ON seen(first_position)"
            )

            for csv_file in csv_files:
                try:
                    chunks = pd.read_csv(
                        csv_file,
                        encoding="latin-1",
                        low_memory=False,
                        chunksize=chunk_size,
                    )
                    for chunk in chunks:
                        chunk = normalize_column_names(chunk).reindex(columns=columns)
                        chunk = replace_nonfinite(chunk)
                        raw_labels = chunk[label_column]
                        missing_mask = (
                            raw_labels.isna()
                            | raw_labels.astype(str).str.strip().eq("")
                        )
                        missing_labels += int(missing_mask.sum())
                        chunk = chunk.loc[~missing_mask].copy()
                        if chunk.empty:
                            row_position += len(raw_labels)
                            continue

                        valid_rows += len(chunk)
                        chunk["Canonical Label"] = chunk[label_column].map(normalize_label)
                        unknown_rows += int(chunk["Canonical Label"].eq("Unknown").sum())
                        if timestamp_column is not None:
                            chunk["Timestamp UTC"] = convert_timestamp(
                                chunk[timestamp_column]
                            )

                        chunk_positions = np.arange(
                            row_position,
                            row_position + len(raw_labels),
                            dtype=np.int64,
                        )[~missing_mask.to_numpy()]
                        row_position += len(raw_labels)
                        fingerprints = (
                            pd.util.hash_pandas_object(chunk, index=False)
                            .to_numpy(dtype=np.uint64)
                            .view(np.int64)
                        )
                        with connection:
                            connection.executemany(
                                """
                                INSERT OR IGNORE INTO seen
                                    (fingerprint, first_position)
                                VALUES (?, ?)
                                """,
                                zip(
                                    fingerprints.tolist(),
                                    chunk_positions.tolist(),
                                ),
                            )
                            unique_positions = {
                                int(row[0])
                                for row in connection.execute(
                                    """
                                    SELECT first_position FROM seen
                                    WHERE first_position >= ? AND first_position < ?
                                    """,
                                    (
                                        int(chunk_positions.min()),
                                        int(chunk_positions.max()) + 1,
                                    ),
                                )
                            }
                        unique_mask = np.isin(
                            chunk_positions,
                            np.fromiter(unique_positions, dtype=np.int64),
                        )
                        chunk = chunk.loc[unique_mask].copy()
                        chunk.index = chunk_positions[unique_mask]
                        unique_rows += len(chunk)

                        for label, group in chunk.groupby(
                            "Canonical Label",
                            sort=False,
                            dropna=False,
                        ):
                            label = str(label)
                            seen_before = class_counts.get(label, 0)
                            total_seen = seen_before + len(group)
                            existing = reservoirs.get(label)
                            if total_seen <= max_rows_per_class:
                                selected = (
                                    pd.concat([existing, group])
                                    if existing is not None
                                    else group
                                )
                            else:
                                new_sample_size = int(
                                    rng.hypergeometric(
                                        len(group),
                                        seen_before,
                                        max_rows_per_class,
                                    )
                                )
                                old_sample_size = max_rows_per_class - new_sample_size
                                selected_parts: list[pd.DataFrame] = []
                                if old_sample_size and existing is not None:
                                    selected_parts.append(
                                        existing.sample(
                                            n=old_sample_size,
                                            random_state=int(
                                                rng.integers(0, np.iinfo(np.int32).max)
                                            ),
                                        )
                                    )
                                if new_sample_size:
                                    selected_parts.append(
                                        group.sample(
                                            n=new_sample_size,
                                            random_state=int(
                                                rng.integers(0, np.iinfo(np.int32).max)
                                            ),
                                        )
                                    )
                                selected = pd.concat(selected_parts)
                            reservoirs[label] = selected
                            class_counts[label] = total_seen

                except (UnicodeDecodeError, pd.errors.ParserError, OSError) as error:
                    raise ValueError(
                        f"Could not read CIC CSV {csv_file}: {error}"
                    ) from error

    if not valid_rows:
        raise ValueError("No labeled CIC-IDS2017 rows were found.")

    sampled = pd.concat(list(reservoirs.values())).sort_index().reset_index(drop=True)
    class_counts_after = {
        label: min(count, max_rows_per_class)
        for label, count in class_counts.items()
    }
    return sampled, {
        "rows_combined": valid_rows,
        "duplicates_removed": valid_rows - unique_rows,
        "rows_saved": len(sampled),
        "unknown_labels": unknown_rows,
        "missing_labels_removed": missing_labels,
        "class_counts": class_counts_after,
    }


def prepare_dataset(
    csv_files: Iterable[Path],
    output_dir: Path,
    pipeline_path: Path,
    max_rows_per_class: int | None = 10_000,
    random_state: int = 42,
    chunk_size: int = 20_000,
) -> dict[str, object]:
    """Run Lina's Step 1 end to end and save audit-friendly outputs."""
    csv_files = list(csv_files)
    if max_rows_per_class is not None:
        combined, preparation_stats = _read_limited_dataset(
            csv_files,
            max_rows_per_class=max_rows_per_class,
            random_state=random_state,
            chunk_size=chunk_size,
        )
        rows_combined = int(preparation_stats["rows_combined"])
        duplicates_removed = int(preparation_stats["duplicates_removed"])
        unknown_count = int(preparation_stats["unknown_labels"])
        missing_label_count = int(preparation_stats["missing_labels_removed"])
        class_counts_after = preparation_stats["class_counts"]
    else:
        combined = combine_raw_csv_files(csv_files)
        combined = normalize_column_names(combined)
        combined = replace_nonfinite(combined)

        label_column = find_column(combined, "label")
        if label_column is None:
            raise ValueError("The CIC CSV files must contain a 'Label' column.")

        raw_label = combined[label_column]
        missing_label_mask = raw_label.isna() | raw_label.astype(str).str.strip().eq("")
        missing_label_count = int(missing_label_mask.sum())
        combined = combined.loc[~missing_label_mask].copy()
        combined["Canonical Label"] = combined[label_column].map(normalize_label)
        unknown_count = int(combined["Canonical Label"].eq("Unknown").sum())

        timestamp_column = find_column(combined, "timestamp")
        if timestamp_column is not None:
            combined["Timestamp UTC"] = convert_timestamp(combined[timestamp_column])

        rows_combined = len(combined)
        combined = combined.drop_duplicates()
        duplicates_removed = rows_combined - len(combined)
        class_counts_after = (
            combined["Canonical Label"].value_counts().astype(int).to_dict()
        )

    if missing_label_count:
        LOGGER.warning(
            "Dropping %d rows with missing labels (empty CSV tail or missing Label value).",
            missing_label_count,
        )
    if unknown_count:
        label_column = find_column(combined, "label")
        raw_unknown = sorted(
            combined.loc[
                combined["Canonical Label"].eq("Unknown"), label_column
            ].dropna().unique()
        )
        LOGGER.warning("Unknown raw labels retained for review: %s", raw_unknown)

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
        "rows_combined": int(rows_combined),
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
        "chunk_size": chunk_size if max_rows_per_class is not None else None,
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
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=20_000,
        help="Rows per CSV chunk while applying the per-class cap.",
    )
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    arguments = build_argument_parser().parse_args()
    max_rows = arguments.max_rows_per_class
    report = prepare_dataset(
        csv_files=expand_csv_paths(arguments.csv_files),
        output_dir=arguments.output_dir,
        pipeline_path=arguments.pipeline,
        max_rows_per_class=None if max_rows == 0 else max_rows,
        random_state=arguments.random_state,
        chunk_size=arguments.chunk_size,
    )
    LOGGER.info("Preprocessing report: %s", json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
