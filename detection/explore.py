"""CIC-IDS2017 exploratory data analysis for Lina."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go


LOGGER = logging.getLogger(__name__)


def load_prepared_data(
    feature_path: Path,
    label_path: Path,
) -> tuple[pd.DataFrame, pd.Series]:
    """Load the processed feature and label tables with explicit validation."""
    if not feature_path.exists():
        raise FileNotFoundError(
            f"Missing processed features: {feature_path}. "
            "Run python -m detection.preprocessing on the CIC-IDS2017 CSV files first."
        )
    if not label_path.exists():
        raise FileNotFoundError(
            f"Missing processed labels: {label_path}. "
            "Run python -m detection.preprocessing on the CIC-IDS2017 CSV files first."
        )

    features = pd.read_csv(feature_path, low_memory=False)
    labels = pd.read_csv(label_path)
    if "Canonical Label" not in labels.columns:
        raise ValueError("The label file must contain a 'Canonical Label' column.")
    if len(features) != len(labels):
        raise ValueError(
            "Feature and label row counts differ: "
            f"{len(features)} features vs {len(labels)} labels."
        )
    return features, labels["Canonical Label"]


def summarize_dataset(features: pd.DataFrame, labels: pd.Series) -> dict[str, object]:
    """Build text and machine-readable class and feature summaries."""
    class_counts = labels.value_counts().astype(int).to_dict()
    class_percentages = (
        labels.value_counts(normalize=True).mul(100).round(3).to_dict()
    )
    analysis = pd.DataFrame(features, copy=True)
    analysis["Canonical Label"] = labels.to_numpy()

    benign_medians = analysis.loc[
        analysis["Canonical Label"].eq("Benign")
    ].median(numeric_only=True)
    malicious_medians = analysis.loc[
        ~analysis["Canonical Label"].eq("Benign")
    ].median(numeric_only=True)

    differences = (
        (malicious_medians - benign_medians).abs()
        .divide((analysis.median(numeric_only=True).abs() + 1e-9))
        .replace([float("inf"), float("-inf")], 0.0)
        .fillna(0.0)
        .sort_values(ascending=False)
    )
    key_features = differences.head(20).round(6).to_dict()

    return {
        "row_count": int(len(analysis)),
        "feature_count": int(features.shape[1]),
        "class_counts": class_counts,
        "class_percentages": class_percentages,
        "benign_count": int(labels.eq("Benign").sum()),
        "malicious_count": int((~labels.eq("Benign")).sum()),
        "missing_feature_values": int(features.isna().sum().sum()),
        "infinite_feature_values": int(
            features.select_dtypes(include="number")
            .isin([float("inf"), float("-inf")])
            .sum()
            .sum()
        ),
        "key_features_by_median_separation": key_features,
    }


def make_visualizations(
    features: pd.DataFrame,
    labels: pd.Series,
    output_dir: Path,
) -> dict[str, Path]:
    """Create HTML charts for class balance, attack distribution, and correlations."""
    output_dir.mkdir(parents=True, exist_ok=True)
    analysis = pd.DataFrame(features, copy=True)
    analysis["Canonical Label"] = labels.to_numpy()
    binary = labels.eq("Benign").map({True: "Benign", False: "Malicious"})

    binary_counts = binary.value_counts().rename_axis("Traffic").reset_index(name="Count")
    fig_binary = px.bar(
        binary_counts,
        x="Traffic",
        y="Count",
        title="Benign vs malicious traffic",
        color="Traffic",
        text="Count",
    )

    class_counts = labels.value_counts().rename_axis("Class").reset_index(name="Count")
    fig_classes = px.bar(
        class_counts,
        x="Count",
        y="Class",
        orientation="h",
        title="Attack type and class imbalance",
        text="Count",
    )
    fig_classes.update_layout(yaxis={"categoryorder": "total ascending"})

    numeric = features.select_dtypes(include="number").replace(
        [float("inf"), float("-inf")], float("nan")
    )
    correlation = numeric.corr()
    fig_correlation = go.Figure(
        data=go.Heatmap(
            z=correlation.to_numpy(),
            x=correlation.columns,
            y=correlation.index,
            zmin=-1,
            zmax=1,
            colorscale="RdBu",
            colorbar={"title": "Correlation"},
        )
    )
    fig_correlation.update_layout(
        title="Feature correlation matrix",
        height=max(700, 18 * len(correlation.columns)),
        width=max(900, 18 * len(correlation.columns)),
    )

    benign_medians = analysis.loc[
        analysis["Canonical Label"].eq("Benign")
    ].median(numeric_only=True)
    malicious_medians = analysis.loc[
        ~analysis["Canonical Label"].eq("Benign")
    ].median(numeric_only=True)
    separation = (
        (malicious_medians - benign_medians).abs()
        .divide((analysis.median(numeric_only=True).abs() + 1e-9))
        .replace([float("inf"), float("-inf")], 0.0)
        .fillna(0.0)
        .sort_values(ascending=False)
        .head(20)
        .rename_axis("Feature")
        .reset_index(name="Relative median separation")
    )
    fig_features = px.bar(
        separation,
        x="Relative median separation",
        y="Feature",
        orientation="h",
        title="Key features by median benign/malicious separation",
        text="Relative median separation",
    )
    fig_features.update_layout(yaxis={"categoryorder": "total ascending"})

    paths = {
        "binary_chart": output_dir / "benign_vs_malicious.html",
        "class_chart": output_dir / "attack_distribution.html",
        "feature_chart": output_dir / "key_features.html",
        "correlation_chart": output_dir / "feature_correlations.html",
    }
    fig_binary.write_html(paths["binary_chart"], include_plotlyjs="cdn")
    fig_classes.write_html(paths["class_chart"], include_plotlyjs="cdn")
    fig_features.write_html(paths["feature_chart"], include_plotlyjs="cdn")
    fig_correlation.write_html(paths["correlation_chart"], include_plotlyjs="cdn")
    return paths


def run_eda(
    feature_path: Path,
    label_path: Path,
    output_dir: Path,
) -> dict[str, object]:
    """Run EDA and persist a JSON report plus HTML charts."""
    features, labels = load_prepared_data(feature_path, label_path)
    summary = summarize_dataset(features, labels)
    chart_paths = make_visualizations(features, labels, output_dir)

    output_dir.mkdir(parents=True, exist_ok=True)
    report = {
        **summary,
        "chart_files": {name: str(path) for name, path in chart_paths.items()},
        "method": {
            "benign_vs_malicious": "Canonical Benign compared with every non-Benign label",
            "class_imbalance": "Observed row count for each canonical label",
            "key_features": "Relative absolute difference between benign and malicious medians",
            "correlation": "Pearson correlation across numeric model features",
        },
    }
    (output_dir / "eda_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return report


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Explore Lina's prepared CIC-IDS2017 data.")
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
        "--output-dir",
        type=Path,
        default=Path("outputs") / "eda",
    )
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    arguments = build_argument_parser().parse_args()
    report = run_eda(arguments.features, arguments.labels, arguments.output_dir)
    LOGGER.info("EDA report: %s", json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
