"""Tests for Lina's standardized alert prediction step."""

from pathlib import Path
import tempfile

import joblib
import pandas as pd
from jsonschema import Draft202012Validator, FormatChecker

from detection.predict import generate_alert, predict_alerts


class DemoModel:
    def predict(self, records: pd.DataFrame) -> list[str]:
        return ["Benign" if value < 20 else "Port Scan" for value in records["Duration"]]

    def predict_proba(self, records: pd.DataFrame) -> list[list[float]]:
        predictions = self.predict(records)
        return [
            [0.95, 0.05] if prediction == "Benign" else [0.05, 0.95]
            for prediction in predictions
        ]


def test_generate_alert_uses_real_provenance() -> None:
    record = {
        "Source IP": "192.0.2.10",
        "Destination IP": "198.51.100.20",
        "Timestamp": "4/7/2017 1:15",
        "Source Port": 22,
    }

    alert = generate_alert(record, "Brute Force", 0.96, "ALT-0001")

    assert alert is not None
    assert alert["alert_id"] == "ALT-0001"
    assert alert["source_ip"] == "192.0.2.10"
    assert alert["prediction"] == "Malicious"
    assert alert["confidence"] == 0.96


def test_generate_alert_rejects_missing_provenance() -> None:
    assert generate_alert(
        {"Source IP": "192.0.2.10", "Timestamp": "4/7/2017 1:15"},
        "Port Scan",
        0.90,
        "ALT-0001",
    ) is None


def test_predict_alerts_are_contract_valid(tmp_path: Path) -> None:
    records = pd.DataFrame(
        {
            "Duration": [10.0, 30.0],
            "Source IP": ["192.0.2.10", "192.0.2.11"],
            "Destination IP": ["198.51.100.20", "198.51.100.21"],
            "Timestamp": ["4/7/2017 1:15", "4/7/2017 1:16"],
        }
    )
    model_path = tmp_path / "model.pkl"
    preprocessing_path = tmp_path / "preprocessing.pkl"
    joblib.dump(DemoModel(), model_path)
    joblib.dump({"feature_columns": ["Duration"]}, preprocessing_path)

    alerts, rejected = predict_alerts(records, model_path, preprocessing_path)

    assert len(alerts) == 2
    assert len(rejected) == 0
    schema = __import__("json").load(
        open("contracts/alert_schema.json", encoding="utf-8")
    )
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    for alert in alerts:
        validator.validate(alert)
