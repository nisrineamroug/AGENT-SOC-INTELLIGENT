"""Train and compare Lina's CIC-IDS2017 detection models."""

from __future__ import annotations

import argparse
import json
import logging
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import make_scorer, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from detection.model_evaluation import evaluate_predictions
from detection.xgb_classifier import CanonicalLabelXGBClassifier


LOGGER = logging.getLogger(__name__)


def load_training_data(
    feature_path: Path,
    label_path: Path,
    clean_path: Path | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.Series | None]:
    """Load processed features and labels and, if available, UTC timestamps."""
    if not feature_path.exists():
        raise FileNotFoundError(
            f"Missing processed features: {feature_path}. "
            "Run python -m detection.preprocessing first."
        )
    if not label_path.exists():
        raise FileNotFoundError(
            f"Missing processed labels: {label_path}. "
            "Run python -m detection.preprocessing first."
        )

    features = pd.read_csv(feature_path, low_memory=False)
    labels_frame = pd.read_csv(label_path)
    if "Canonical Label" not in labels_frame:
        raise ValueError("The label file must contain 'Canonical Label'.")
    labels = labels_frame["Canonical Label"]

    if len(features) != len(labels):
        raise ValueError(
            f"Feature/label row mismatch: {len(features)} vs {len(labels)}."
        )

    timestamps: pd.Series | None = None
    if clean_path is not None and clean_path.exists():
        clean = pd.read_csv(clean_path, compression="infer", low_memory=False)
        timestamp_column = next(
            (column for column in clean.columns if str(column).lower() == "timestamp utc"),
            None,
        )
        if timestamp_column is not None and len(clean) == len(features):
            timestamps = pd.to_datetime(clean[timestamp_column], errors="coerce", utc=True)

    return features, labels, timestamps


def chronological_split(
    features: pd.DataFrame,
    labels: pd.Series,
    timestamps: pd.Series | None,
    test_fraction: float = 0.20,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, str]:
    """Prefer a chronological split so later capture traffic stays out of training."""
    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be between 0 and 1.")

    if timestamps is not None and timestamps.notna().sum() >= 2:
        valid = timestamps.notna()
        features_valid = features.loc[valid].copy()
        labels_valid = labels.loc[valid].copy()
        timestamps_valid = timestamps.loc[valid].copy()
        order = timestamps_valid.sort_values(kind="stable").index
        features_valid = features_valid.loc[order]
        labels_valid = labels_valid.loc[order]

        unique_dates = timestamps_valid.loc[order].dt.date.unique()
        if len(unique_dates) >= 2:
            split_date_index = max(1, int(len(unique_dates) * (1.0 - test_fraction)))
            split_date = unique_dates[split_date_index]
            train_mask = timestamps_valid.loc[order].dt.date < split_date
            test_mask = ~train_mask
            split_description = (
                f"Chronological capture-date split before/at/after "
                f"{split_date.isoformat()}"
            )
        else:
            split_index = int(len(features_valid) * (1.0 - test_fraction))
            split_index = max(1, min(split_index, len(features_valid) - 1))
            train_mask = pd.Series(False, index=features_valid.index)
            train_mask.iloc[:split_index] = True
            test_mask = ~train_mask
            split_description = "Chronological row split"

        x_train = features_valid.loc[train_mask]
        x_test = features_valid.loc[test_mask]
        y_train = labels_valid.loc[train_mask]
        y_test = labels_valid.loc[test_mask]
        for absent_class in set(y_test.unique()) - set(y_train.unique()):
            candidate_index = y_test.index[y_test.eq(absent_class)][0]
            train_mask.loc[candidate_index] = True
            test_mask.loc[candidate_index] = False
        x_train = features_valid.loc[train_mask]
        x_test = features_valid.loc[test_mask]
        y_train = labels_valid.loc[train_mask]
        y_test = labels_valid.loc[test_mask]
        if (
            y_train.nunique() >= 2
            and set(y_test.unique()).issubset(set(y_train.unique()))
        ):
            return x_train, x_test, y_train, y_test, split_description

    if timestamps is not None and timestamps.notna().sum() >= 2:
        valid = timestamps.notna()
        features_valid = features.loc[valid].copy()
        labels_valid = labels.loc[valid].copy()
        timestamps_valid = timestamps.loc[valid].copy()

        train_index: set[object] = set()
        test_index: set[object] = set()
        for capture_day in timestamps_valid.dt.date.unique():
            day_rows = timestamps_valid.loc[
                timestamps_valid.dt.date.eq(capture_day)
            ].sort_values(kind="stable")
            split_index = int(len(day_rows) * (1.0 - test_fraction))
            split_index = max(1, min(split_index, len(day_rows) - 1))
            ordered_index = day_rows.index
            train_index.update(ordered_index[:split_index].tolist())
            test_index.update(ordered_index[split_index:].tolist())

        train_mask = pd.Series(features_valid.index.isin(train_index), index=features_valid.index)
        test_mask = pd.Series(features_valid.index.isin(test_index), index=features_valid.index)
        x_train = features_valid.loc[train_mask]
        x_test = features_valid.loc[test_mask]
        y_train = labels_valid.loc[train_mask]
        y_test = labels_valid.loc[test_mask]
        for absent_class in set(y_test.unique()) - set(y_train.unique()):
            candidate_index = y_test.index[y_test.eq(absent_class)][0]
            train_mask.loc[candidate_index] = True
            test_mask.loc[candidate_index] = False
        x_train = features_valid.loc[train_mask]
        x_test = features_valid.loc[test_mask]
        y_train = labels_valid.loc[train_mask]
        y_test = labels_valid.loc[test_mask]
        if (
            y_train.nunique() >= 2
            and y_test.nunique() >= 2
            and set(y_test.unique()).issubset(set(y_train.unique()))
        ):
            return (
                x_train,
                x_test,
                y_train,
                y_test,
                "Per-capture-day chronological split",
            )

    # Synthetic or timestamp-deficient inputs use a deterministic stratified split.
    if timestamps is None or timestamps.notna().sum() < 2:
        from sklearn.model_selection import train_test_split

        x_train, x_test, y_train, y_test = train_test_split(
            features,
            labels,
            test_size=test_fraction,
            random_state=42,
            stratify=labels if labels.nunique() >= 2 else None,
        )
        return x_train, x_test, y_train, y_test, "Stratified fallback; timestamps unavailable"

    # The per-capture-day fallback above should cover real timestamped data.
    from sklearn.model_selection import train_test_split

    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=test_fraction,
        random_state=42,
        stratify=labels,
    )
    split_description = "Stratified fallback; no leak-free chronological split was possible"
    return x_train, x_test, y_train, y_test, split_description


def build_models(random_state: int = 42) -> dict[str, Any]:
    """Build a baseline, Random Forest, and XGBoost if available."""
    preprocessing = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    models: dict[str, Any] = {
        "baseline_most_frequent": Pipeline(
            [
                ("preprocessing", preprocessing),
                ("classifier", DummyClassifier(strategy="most_frequent")),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("preprocessing", Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scaler", StandardScaler()),
                    ]
                )),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=300,
                        random_state=random_state,
                        class_weight="balanced_subsample",
                        n_jobs=-1,
                    ),
                ),
            ]
        ),
    }

    try:
        models["xgboost"] = Pipeline(
            [
                (
                    "preprocessing",
                    Pipeline(
                        [
                            ("imputer", SimpleImputer(strategy="median")),
                            ("scaler", StandardScaler()),
                        ]
                    ),
                ),
                (
                    "classifier",
                    CanonicalLabelXGBClassifier(
                        objective="multi:softprob",
                        n_estimators=300,
                        learning_rate=0.1,
                        max_depth=8,
                        subsample=0.8,
                        colsample_bytree=0.8,
                        random_state=random_state,
                        n_jobs=-1,
                        eval_metric="mlogloss",
                    ),
                ),
            ]
        )
    except ImportError:
        LOGGER.warning("XGBoost is unavailable; continuing without XGBoost.")

    return models


def train_and_evaluate(
    features: pd.DataFrame,
    labels: pd.Series,
    timestamps: pd.Series | None = None,
    test_fraction: float = 0.20,
    random_state: int = 42,
) -> dict[str, object]:
    """Train candidates, select the best weighted-F1 model, and return a report."""
    if features.empty:
        raise ValueError("No training rows were supplied.")
    if labels.nunique() < 2:
        raise ValueError("At least two classes are required for training.")

    x_train, x_test, y_train, y_test, split_method = chronological_split(
        features,
        labels,
        timestamps,
        test_fraction=test_fraction,
    )
    canonical_labels = sorted(y_train.unique().tolist())

    unknown_test_labels = sorted(set(y_test.unique()) - set(canonical_labels))
    if unknown_test_labels:
        raise ValueError(
            "The test split contains classes absent from training: "
            f"{unknown_test_labels}"
        )

    all_models = build_models(random_state=random_state)
    results: dict[str, dict[str, object]] = {}
    fitted_models: dict[str, Any] = {}

    for name, model in all_models.items():
        if name == "xgboost":
            # XGBoost 3.2 accepts string labels for the pipeline used here.
            pass
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                model.fit(x_train, y_train)
            predictions = model.predict(x_test)
        except (ValueError, TypeError) as error:
            results[name] = {
                "error": f"{type(error).__name__}: {error}",
                "fit_failed": True,
            }
            LOGGER.error("Could not train %s: %s", name, error)
            continue

        report = evaluate_predictions(y_test, predictions, canonical_labels)
        report["fit_failed"] = False
        results[name] = report
        fitted_models[name] = model

    successful = {
        name: result
        for name, result in results.items()
        if not result.get("fit_failed")
    }
    if not successful:
        raise RuntimeError("Every model candidate failed to train.")

    best_name = max(
        successful,
        key=lambda name: (
            float(successful[name]["weighted_f1"]),
            float(successful[name]["macro_recall"]),
        ),
    )
    best_model = fitted_models[best_name]

    return {
        "split_method": split_method,
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "labels": canonical_labels,
        "missing_classes_from_test": [
            label for label in canonical_labels if label not in set(y_test)
        ],
        "model_results": results,
        "best_model": best_name,
        "best_model_object": best_model,
        "test_labels": y_test.tolist(),
        "test_predictions": best_model.predict(x_test).tolist(),
    }


def save_training_outputs(
    report: dict[str, object],
    model_path: Path,
    report_path: Path,
    confusion_path: Path,
    predictions_path: Path,
) -> None:
    """Save the model, evaluation JSON, confusion matrix, and prediction sample."""
    model_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    confusion_path.parent.mkdir(parents=True, exist_ok=True)
    predictions_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(report["best_model_object"], model_path)

    serializable = {
        key: value
        for key, value in report.items()
        if key not in {"best_model_object", "test_labels", "test_predictions"}
    }
    if "model_results" in serializable:
        serializable["model_results"] = serializable["model_results"]

    report_path.write_text(
        json.dumps(serializable, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    best_name = str(report["best_model"])
    best_result = serializable["model_results"][best_name]
    confusion = pd.DataFrame(
        best_result["confusion_matrix"],
        index=best_result["labels"],
        columns=best_result["labels"],
    )
    confusion.to_csv(confusion_path)

    sample_size = min(100, len(report["test_labels"]))
    pd.DataFrame(
        {
            "actual_label": report["test_labels"][:sample_size],
            "predicted_label": report["test_predictions"][:sample_size],
        }
    ).to_csv(predictions_path, index=False)


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare Lina's CIC-IDS2017 detection models."
    )
    parser.add_argument(
        "--features",
        type=Path,
        default=Path("data") / "processed" / "model_features.csv.gz",
    )
    parser.add_argument(
        "--labels",
        type=Path,
        default=Path("data") / "processed" / "model_labels.csv",
    )
    parser.add_argument(
        "--clean",
        type=Path,
        default=Path("data") / "processed" / "cicids2017_clean.csv.gz",
    )
    parser.add_argument(
        "--test-fraction",
        type=float,
        default=0.20,
    )
    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("models") / "best_model.pkl",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("outputs") / "training" / "evaluation.json",
    )
    parser.add_argument(
        "--confusion",
        type=Path,
        default=Path("outputs") / "training" / "confusion_matrix.csv",
    )
    parser.add_argument(
        "--predictions",
        type=Path,
        default=Path("outputs") / "training" / "sample_predictions.csv",
    )
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = build_argument_parser().parse_args()
    features, labels, timestamps = load_training_data(
        args.features,
        args.labels,
        args.clean,
    )
    report = train_and_evaluate(
        features,
        labels,
        timestamps,
        test_fraction=args.test_fraction,
        random_state=args.random_state,
    )
    save_training_outputs(
        report,
        args.model,
        args.report,
        args.confusion,
        args.predictions,
    )
    LOGGER.info("Selected model: %s", report["best_model"])
    LOGGER.info(
        "Evaluation report: %s",
        json.dumps(
            {
                key: value
                for key, value in report.items()
                if key not in {"best_model_object", "test_labels", "test_predictions"}
            },
            indent=2,
        ),
    )


if __name__ == "__main__":
    main()
