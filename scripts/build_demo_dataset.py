"""Build the held-out demo traffic file shipped with the application.

The deployed app cannot ship the 800 MB CIC-IDS2017 download, so it ships a small
sample of *raw* flows (with IPs, ports and timestamps) taken only from the held-out
test period of the training split:

* for every (capture day, class) the training split keeps the earliest flows; this
  script only keeps raw flows strictly later than the last training flow of the same
  day and class;
* any flow whose 77 model features exactly match a training flow is dropped, so the
  demo never replays a duplicate of something the model was trained on.

Usage (after preprocessing and training)::

    python -m scripts.build_demo_dataset data/raw/cicids2017/TrafficLabelling/*.csv
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from detection.preprocessing import (
    convert_timestamp,
    find_column,
    normalize_column_names,
    normalize_label,
    replace_nonfinite,
)
from detection.train_model import chronological_split, load_training_data

LOGGER = logging.getLogger(__name__)

DEFAULT_QUOTAS = {
    "Benign": 2500,
    "DoS/DDoS": 500,
    "Port Scan": 500,
    "Brute Force": 400,
    "Web Attack": 300,
    "Botnet": 300,
    "Infiltration": 50,
}


def _feature_hashes(frame: pd.DataFrame, feature_columns: list[str]) -> pd.Series:
    values = frame[feature_columns].apply(pd.to_numeric, errors="coerce").round(6)
    return pd.util.hash_pandas_object(values, index=False)


def training_cutoffs(
    features_path: Path,
    labels_path: Path,
    clean_path: Path,
) -> tuple[dict[tuple[object, str], pd.Timestamp], set[int], list[str]]:
    """Recompute the training split and return per-(day, class) cutoffs."""
    features, labels, timestamps = load_training_data(features_path, labels_path, clean_path)
    if timestamps is None:
        raise ValueError("Timestamps are required to locate the held-out period.")
    x_train, _x_test, y_train, _y_test, _ = chronological_split(
        features, labels, timestamps, test_fraction=0.20
    )
    train_times = timestamps.loc[x_train.index]
    frame = pd.DataFrame({"day": train_times.dt.date, "label": y_train, "time": train_times})
    cutoffs = {
        (day, label): group["time"].max()
        for (day, label), group in frame.groupby(["day", "label"])
    }
    feature_columns = list(features.columns)
    hashes = set(_feature_hashes(features, feature_columns).tolist())
    return cutoffs, hashes, feature_columns


def build_demo_dataset(
    csv_files: list[Path],
    cutoffs: dict[tuple[object, str], pd.Timestamp],
    training_hashes: set[int],
    feature_columns: list[str],
    quotas: dict[str, int],
    random_state: int = 7,
    chunk_size: int = 50_000,
) -> pd.DataFrame:
    rng = np.random.default_rng(random_state)
    kept: dict[str, list[pd.DataFrame]] = {label: [] for label in quotas}
    stats = {"held_out_rows_seen": 0, "dropped_training_duplicates": 0}

    for csv_file in csv_files:
        for chunk in pd.read_csv(csv_file, encoding="latin-1", low_memory=False, chunksize=chunk_size):
            chunk = normalize_column_names(chunk)
            label_column = find_column(chunk, "label")
            timestamp_column = find_column(chunk, "timestamp")
            if label_column is None or timestamp_column is None:
                continue
            chunk = chunk.loc[chunk[label_column].notna() & chunk[label_column].astype(str).str.strip().ne("")]
            if chunk.empty:
                continue
            chunk = replace_nonfinite(chunk)
            canonical = chunk[label_column].map(normalize_label)
            stamps = convert_timestamp(chunk[timestamp_column])
            cutoff = [
                cutoffs.get((stamp.date(), label)) if pd.notna(stamp) else None
                for stamp, label in zip(stamps, canonical)
            ]
            held_out = np.array(
                [c is not None and pd.notna(s) and s > c for s, c in zip(stamps, cutoff)],
                dtype=bool,
            )
            chunk = chunk.loc[held_out].copy()
            if chunk.empty:
                continue
            chunk["Canonical Label"] = canonical.loc[held_out].to_numpy()
            stats["held_out_rows_seen"] += len(chunk)
            duplicate = _feature_hashes(chunk, feature_columns).isin(training_hashes).to_numpy()
            stats["dropped_training_duplicates"] += int(duplicate.sum())
            chunk = chunk.loc[~duplicate]
            for label, group in chunk.groupby("Canonical Label"):
                if label in kept:
                    kept[label].append(group)

    samples: list[pd.DataFrame] = []
    for label, frames in kept.items():
        if not frames:
            LOGGER.warning("No held-out flows found for %s", label)
            continue
        pool = pd.concat(frames, ignore_index=True)
        take = min(quotas[label], len(pool))
        chosen = rng.choice(len(pool), size=take, replace=False)
        samples.append(pool.iloc[np.sort(chosen)])
        LOGGER.info("%s: %d held-out flows available, kept %d", label, len(pool), take)

    demo = pd.concat(samples, ignore_index=True)
    demo["_order"] = convert_timestamp(demo[find_column(demo, "timestamp")])
    demo = demo.sort_values("_order", kind="stable").drop(columns=["_order", "Canonical Label"])
    LOGGER.info("Demo stats: %s", json.dumps(stats))
    return demo.reset_index(drop=True)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("csv_files", nargs="+", type=Path)
    parser.add_argument("--features", type=Path, default=Path("data/processed/model_features.csv.gz"))
    parser.add_argument("--labels", type=Path, default=Path("data/processed/model_labels.csv"))
    parser.add_argument("--clean", type=Path, default=Path("data/processed/cicids2017_clean.csv.gz"))
    parser.add_argument("--output", type=Path, default=Path("data/demo/heldout_flows.csv.gz"))
    args = parser.parse_args()

    cutoffs, hashes, feature_columns = training_cutoffs(args.features, args.labels, args.clean)
    pipeline = joblib.load(Path("models/preprocessing_pipeline.pkl"))
    if list(pipeline["feature_columns"]) != feature_columns:
        raise ValueError("Processed features do not match the saved preprocessing pipeline.")
    demo = build_demo_dataset(args.csv_files, cutoffs, hashes, feature_columns, DEFAULT_QUOTAS)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    demo.to_csv(args.output, index=False, compression="gzip")
    print(json.dumps({"rows": len(demo), "output": str(args.output)}))


if __name__ == "__main__":
    main()
