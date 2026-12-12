"""Reusable prediction and alert generation for Lina's CIC-IDS2017 model."""

from __future__ import annotations

import argparse
import json
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Mapping

import joblib
import pandas as pd

from detection.preprocessing import convert_timestamp


def utc_timestamp(value: object) -> str | None:
    """Convert a source timestamp to contract-compatible UTC ISO 8601."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    parsed = convert_timestamp(pd.Series([value]))
    if pd.isna(parsed.iloc[0]):
        return None
    return parsed.iloc[0].isoformat().replace("+00:00", "Z")


def get_source_field(record: Mapping[str, object], names: Iterable[str]) -> object | None:
    """Find a source field without depending on CIC header whitespace."""
    normalized_names = {name.strip().lower(): name for name in record.keys()}
    for name in names:
        found = normalized_names.get(name.strip().lower())
        if found is not None:
            return record[found]
    return None


def normalize_alert_record(record: Mapping[str, object]) -> pd.Series:
    """Convert a mapping to a row while preserving model feature names."""
    return pd.Series(dict(record))


SOURCE_FIELD_NAMES = {
    "source ip", "destination ip", "timestamp", "source port",
    "destination port", "protocol", "label",
}


@lru_cache(maxsize=4)
def _load_artifacts(model_path: str, preprocessing_path: str, _model_mtime: float) -> tuple[object, dict]:
    return joblib.load(model_path), joblib.load(preprocessing_path)


def load_artifacts(model_path: Path, preprocessing_path: Path) -> tuple[object, dict]:
    """Load (and cache) the model and preprocessing metadata; reloads if the file changes."""
    return _load_artifacts(str(model_path), str(preprocessing_path), model_path.stat().st_mtime)


def _json_safe(value: object) -> object:
    if isinstance(value, float) and (pd.isna(value) or value in (float("inf"), float("-inf"))):
        return None
    if hasattr(value, "item"):
        return _json_safe(value.item())
    return value


def generate_alert(
    record: Mapping[str, object],
    attack_type: str,
    confidence: float,
    alert_id: str,
    model_output: Mapping[str, object] | None = None,
) -> dict[str, object] | None:
    """Generate one schema-compatible alert or reject missing IP provenance."""
    source_ip = get_source_field(record, ("Source IP", "source_ip"))
    destination_ip = get_source_field(record, ("Destination IP", "destination_ip"))
    timestamp_value = get_source_field(record, ("Timestamp", "timestamp"))

    if source_ip is None or destination_ip is None or timestamp_value is None:
        return None

    timestamp = utc_timestamp(timestamp_value)
    if not timestamp:
        return None

    canonical_attack = str(attack_type)
    is_malicious = canonical_attack.lower() not in {"benign", "normal"}
    alert: dict[str, object] = {
        "alert_id": alert_id,
        "timestamp": timestamp,
        "source_ip": str(source_ip),
        "destination_ip": str(destination_ip),
        "attack_type": canonical_attack if is_malicious else "Benign",
        "prediction": "Malicious" if is_malicious else "Benign",
        "confidence": float(max(0.0, min(1.0, confidence))),
        "source_fields": {
            key: _json_safe(value)
            for key, value in record.items()
            if str(key).strip().lower() in SOURCE_FIELD_NAMES
        },
    }
    if model_output:
        alert["model_output"] = dict(model_output)
    return alert


def predict_alerts(
    records: pd.DataFrame,
    model_path: Path,
    preprocessing_path: Path,
    alert_prefix: str = "ALT",
    start_index: int = 1,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Predict alert payloads and return valid alerts plus documented rejections."""
    if not model_path.exists():
        raise FileNotFoundError(
            f"Missing model: {model_path}. Run python -m detection.train_model first."
        )
    if not preprocessing_path.exists():
        raise FileNotFoundError(
            f"Missing preprocessing pipeline: {preprocessing_path}. "
            "Run python -m detection.preprocessing first."
        )

    model, preprocessing = load_artifacts(model_path, preprocessing_path)
    feature_columns = preprocessing["feature_columns"]
    missing_columns = [column for column in feature_columns if column not in records.columns]
    if missing_columns:
        raise ValueError(
            "New traffic is missing model features: " + ", ".join(missing_columns[:20])
        )

    model_input = records[feature_columns].replace([float("inf"), float("-inf")], float("nan"))
    predictions = model.predict(model_input)

    confidences: list[float]
    top_classes: list[dict[str, float]] = [{} for _ in range(len(predictions))]
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(model_input)
        confidences = [
            float(max(probability))
            for probability in probabilities
        ]
        classes = [str(label) for label in getattr(model, "classes_", [])]
        if len(classes) == len(probabilities[0]):
            for row, probability in enumerate(probabilities):
                ranked = sorted(zip(classes, probability), key=lambda item: -item[1])[:3]
                top_classes[row] = {label: round(float(value), 4) for label, value in ranked}
    else:
        confidences = [1.0] * len(predictions)

    alerts: list[dict[str, object]] = []
    rejected: list[dict[str, object]] = []
    for offset, (record_index, record) in enumerate(records.iterrows()):
        mapping = record.to_dict()
        alert_id = f"{alert_prefix}-{start_index + offset:04d}"
        attack_type = str(predictions[offset])
        alert = generate_alert(
            mapping,
            attack_type,
            confidences[offset],
            alert_id,
            {"top_classes": top_classes[offset]} if top_classes[offset] else None,
        )
        if alert is None:
            rejected.append(
                {
                    "record_index": record_index,
                    "reason": "Missing Source IP, Destination IP, or Timestamp",
                }
            )
        else:
            alerts.append(alert)

    return alerts, rejected


def load_csv_records(csv_paths: Iterable[Path]) -> pd.DataFrame:
    """Load new traffic CSV files and normalize their column names."""
    frames: list[pd.DataFrame] = []
    for path in csv_paths:
        if not path.exists():
            raise FileNotFoundError(f"Missing traffic CSV: {path}")
        frame = None
        last_error: UnicodeDecodeError | pd.errors.ParserError | OSError | None = None
        for encoding in ("utf-8", "cp1252", "latin-1"):
            try:
                frame = pd.read_csv(path, encoding=encoding, low_memory=False)
                break
            except (UnicodeDecodeError, pd.errors.ParserError, OSError) as error:
                last_error = error
        if frame is None:
            raise ValueError(f"Could not read traffic CSV {path}: {last_error}")
        frame.columns = [str(column).strip() for column in frame.columns]
        frames.append(frame)
    if not frames:
        raise ValueError("No traffic CSV files were supplied.")
    return pd.concat(frames, ignore_index=True, sort=False)


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate standardized SOC alerts from CIC traffic records."
    )
    parser.add_argument("csv_files", nargs="+", type=Path)
    parser.add_argument("--model", type=Path, default=Path("models") / "best_model.pkl")
    parser.add_argument(
        "--preprocessing",
        type=Path,
        default=Path("models") / "preprocessing_pipeline.pkl",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("outputs") / "alerts" / "sample_alerts.json",
    )
    parser.add_argument(
        "--rejected",
        type=Path,
        default=Path("outputs") / "alerts" / "rejected_records.json",
    )
    parser.add_argument("--limit", type=int, default=100)
    return parser


def main() -> None:
    args = build_argument_parser().parse_args()
    records = load_csv_records(args.csv_files)
    if args.limit > 0:
        records = records.head(args.limit)
    alerts, rejected = predict_alerts(
        records,
        args.model,
        args.preprocessing,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.rejected.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(alerts, indent=2, ensure_ascii=False), encoding="utf-8")
    args.rejected.write_text(
        json.dumps(rejected, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(json.dumps({"alert_count": len(alerts), "rejected_count": len(rejected)}))


if __name__ == "__main__":
    main()
