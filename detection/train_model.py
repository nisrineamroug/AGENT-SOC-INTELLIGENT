"""Train and compare Lina's CIC-IDS2017 detection models."""

from __future__ import annotations

import argparse
import json
import logging
import warnings
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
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
    strategy: str = "class_day",
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, str]:
    """Split so that every test flow happens after the training flows it is compared to.

    ``class_day`` (default): inside each capture day and each class, the earliest
    flows go to training and the latest ``test_fraction`` go to test. Every class is
    learned before it is tested, and no future flow of a campaign leaks into training.

    ``capture_day``: hold out whole later capture days. In CIC-IDS2017 each attack
    family was recorded on a single day, so this measures generalisation to attack
    families never seen in training; it is reported as a stress test, not used to
    pick the deployed model.
    """
    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be between 0 and 1.")
    if strategy not in {"class_day", "capture_day"}:
        raise ValueError("strategy must be 'class_day' or 'capture_day'.")

    if timestamps is None or timestamps.notna().sum() < 2:
        from sklearn.model_selection import train_test_split

        x_train, x_test, y_train, y_test = train_test_split(
            features,
            labels,
            test_size=test_fraction,
            random_state=42,
            stratify=labels if labels.nunique() >= 2 and labels.value_counts().min() >= 2 else None,
        )
        return x_train, x_test, y_train, y_test, "Stratified fallback; timestamps unavailable"

    valid = timestamps.notna()
    stamps = timestamps.loc[valid]
    valid_labels = labels.loc[valid]
    train_index: list[object] = []
    test_index: list[object] = []

    if strategy == "capture_day":
        days = sorted(stamps.dt.date.unique())
        if len(days) >= 2:
            split_at = max(1, min(len(days) - 1, int(round(len(days) * (1.0 - test_fraction)))))
            test_days = set(days[split_at:])
            in_test = stamps.dt.date.isin(test_days)
            train_index = stamps.index[~in_test].tolist()
            test_index = stamps.index[in_test].tolist()
            description = f"Chronological capture-day holdout (test days from {days[split_at].isoformat()})"
        else:
            strategy = "class_day"

    if strategy == "class_day":
        groups = pd.DataFrame({"day": stamps.dt.date, "label": valid_labels, "time": stamps})
        for _, group in groups.groupby(["day", "label"], sort=False):
            ordered = group.sort_values("time", kind="stable").index
            if len(ordered) == 1:
                train_index.extend(ordered.tolist())
                continue
            cut = int(len(ordered) * (1.0 - test_fraction))
            cut = max(1, min(cut, len(ordered) - 1))
            train_index.extend(ordered[:cut].tolist())
            test_index.extend(ordered[cut:].tolist())
        description = "Chronological per-class split within each capture day (earliest flows train, latest test)"

    x_train = features.loc[train_index]
    x_test = features.loc[test_index]
    y_train = labels.loc[train_index]
    y_test = labels.loc[test_index]
    return x_train, x_test, y_train, y_test, description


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
    split_strategy: str = "class_day",
) -> dict[str, object]:
    """Select on validation data, then evaluate the refitted model on held-out data."""
    if features.empty:
        raise ValueError("No training rows were supplied.")
    if labels.nunique() < 2:
        raise ValueError("At least two classes are required for training.")
    if not 0.0 < test_fraction <= 0.5:
        raise ValueError("test_fraction must be greater than 0 and at most 0.5.")

    x_development, x_test, y_development, y_test, split_method = chronological_split(
        features,
        labels,
        timestamps,
        test_fraction=test_fraction,
        strategy=split_strategy,
    )
    validation_fraction = test_fraction / (1.0 - test_fraction)
    development_timestamps = (
        timestamps.loc[x_development.index]
        if timestamps is not None
        else None
    )
    x_train, x_validation, y_train, y_validation, validation_split_method = (
        chronological_split(
            x_development,
            y_development,
            development_timestamps,
            test_fraction=validation_fraction,
            strategy=split_strategy,
        )
    )
    canonical_labels = sorted(y_train.unique().tolist())

    unknown_validation_labels = sorted(
        set(y_validation.unique()) - set(canonical_labels)
    )
    if unknown_validation_labels and split_strategy != "capture_day":
        raise ValueError(
            "The validation split contains classes absent from training: "
            f"{unknown_validation_labels}"
        )
    unknown_test_labels = sorted(set(y_test.unique()) - set(canonical_labels))
    if unknown_test_labels and split_strategy != "capture_day":
        raise ValueError(
            "The final test split contains classes absent from training: "
            f"{unknown_test_labels}"
        )

    all_models = build_models(random_state=random_state)
    validation_results: dict[str, dict[str, object]] = {}

    for name, model in all_models.items():
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                model.fit(x_train, y_train)
                predictions = model.predict(x_validation)
        except (ValueError, TypeError) as error:
            validation_results[name] = {
                "error": f"{type(error).__name__}: {error}",
                "fit_failed": True,
            }
            LOGGER.error("Could not validate %s: %s", name, error)
            continue

        report = evaluate_predictions(y_validation, predictions, canonical_labels)
        report["fit_failed"] = False
        validation_results[name] = report

    successful = {
        name: result
        for name, result in validation_results.items()
        if not result.get("fit_failed")
    }
    if not successful:
        raise RuntimeError("Every model candidate failed validation.")

    best_name = max(
        successful,
        key=lambda name: (
            float(successful[name]["weighted_f1"]),
            float(successful[name]["macro_recall"]),
        ),
    )
    best_model = build_models(random_state=random_state)[best_name]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        best_model.fit(x_development, y_development)
    test_predictions = best_model.predict(x_test)
    test_report = evaluate_predictions(y_test, test_predictions, canonical_labels)
    test_report["fit_failed"] = False

    return {
        "split_method": split_method,
        "validation_split_method": validation_split_method,
        "train_rows": int(len(x_development)),
        "validation_rows": int(len(x_validation)),
        "test_rows": int(len(x_test)),
        "labels": canonical_labels,
        "missing_classes_from_test": [
            label
            for label in sorted(y_development.unique().tolist())
            if label not in set(y_test)
        ],
        "validation_results": validation_results,
        "model_results": {best_name: test_report},
        "best_model": best_name,
        "best_model_object": best_model,
        "test_labels": y_test.tolist(),
        "test_predictions": list(test_predictions),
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
        "--split-strategy",
        choices=("class_day", "capture_day"),
        default="class_day",
        help=(
            "class_day: earliest 80%% of each class per capture day trains, latest 20%% tests. "
            "capture_day: hold out whole later days (unseen attack families stress test)."
        ),
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("models") / "best_model.pkl",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("models") / "evaluation.json",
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
        split_strategy=args.split_strategy,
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
