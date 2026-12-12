"""CLI evaluation for Lina's selected CIC-IDS2017 model."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

import joblib
import pandas as pd

from detection.model_evaluation import (
    document_class_reliability,
    evaluate_capture_days,
    evaluate_predictions,
)
from detection.train_model import chronological_split, load_training_data


LOGGER = logging.getLogger(__name__)


def evaluate_saved_model(
    model_path: Path,
    feature_path: Path,
    label_path: Path,
    clean_path: Path,
    test_fraction: float = 0.20,
    f1_threshold: float = 0.50,
    support_threshold: int = 100,
) -> dict[str, object]:
    """Recreate the held-out split and report the saved model comprehensively."""
    if not model_path.exists():
        raise FileNotFoundError(
            f"Missing model: {model_path}. Run python -m detection.train_model first."
        )

    features, labels, timestamps = load_training_data(
        feature_path,
        label_path,
        clean_path,
    )
    _x_train, x_test, y_train, y_test, split_method = chronological_split(
        features,
        labels,
        timestamps,
        test_fraction=test_fraction,
    )
    model = joblib.load(model_path)
    predictions = model.predict(x_test)
    canonical_labels = sorted(y_train.unique().tolist())
    overall = evaluate_predictions(y_test, predictions, canonical_labels)
    reliability = document_class_reliability(
        overall,
        f1_threshold=f1_threshold,
        support_threshold=support_threshold,
    )

    capture_day_report: dict[str, object] = {"not_available": True}
    if timestamps is not None:
        test_timestamps = timestamps.loc[x_test.index]
        capture_day_report = evaluate_capture_days(
            x_test,
            y_test,
            test_timestamps,
            model,
        )

    return {
        "model_path": str(model_path),
        "split_method": split_method,
        "test_rows": int(len(x_test)),
        "overall": overall,
        "class_reliability": reliability,
        "capture_day_evaluation": capture_day_report,
        "selection_rule": (
            "The model was selected using validation weighted F1 with macro "
            "recall as the tie-breaker; these metrics are from the held-out test."
        ),
    }


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate Lina's selected CIC-IDS2017 model."
    )
    parser.add_argument("--model", type=Path, default=Path("models") / "best_model.pkl")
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
    parser.add_argument("--test-fraction", type=float, default=0.20)
    parser.add_argument("--f1-threshold", type=float, default=0.50)
    parser.add_argument("--support-threshold", type=int, default=100)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("outputs") / "evaluation" / "model_evaluation.json",
    )
    parser.add_argument(
        "--confusion",
        type=Path,
        default=Path("outputs") / "evaluation" / "confusion_matrix.csv",
    )
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = build_argument_parser().parse_args()
    report = evaluate_saved_model(
        model_path=args.model,
        feature_path=args.features,
        label_path=args.labels,
        clean_path=args.clean,
        test_fraction=args.test_fraction,
        f1_threshold=args.f1_threshold,
        support_threshold=args.support_threshold,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.confusion.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    overall = report["overall"]
    pd.DataFrame(
        overall["confusion_matrix"],
        index=overall["labels"],
        columns=overall["labels"],
    ).to_csv(args.confusion)
    LOGGER.info("Evaluation report: %s", args.output)


if __name__ == "__main__":
    main()
