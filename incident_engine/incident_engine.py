"""Convert validated malicious alerts into incident-contract payloads."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import timedelta
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .correlation import correlate_alerts, parse_timestamp
from .prioritization import calculate_priority
from .severity import assign_severity


class AlertValidationError(ValueError):
    """Raised when no alerts are processable or schema validation fails."""


@dataclass(frozen=True)
class EngineConfig:
    time_window_minutes: float = 5
    assume_naive_timestamps_as_utc: bool = True
    benign_prediction_labels: frozenset[str] = field(
        default_factory=lambda: frozenset({"benign", "normal"})
    )

    critical_confidence: float = 0.95
    high_confidence: float = 0.85
    medium_confidence: float = 0.70
    critical_alert_count: int = 40
    high_alert_count: int = 10
    medium_alert_count: int = 3
    min_frequency_observation_minutes: float = 1.0
    critical_alerts_per_minute: float = 2.0
    high_alerts_per_minute: float = 1.0
    medium_alerts_per_minute: float = 0.25

    attack_category_severity: dict[str, str] = field(
        default_factory=lambda: {
            "Brute Force": "Medium",
            "DoS/DDoS": "Critical",
            "Web Attack": "High",
            "Port Scan": "Medium",
            "Botnet": "High",
            "Infiltration": "Critical",
        }
    )
    severity_priority_weights: dict[str, int] = field(
        default_factory=lambda: {
            "Critical": 40,
            "High": 30,
            "Medium": 20,
            "Low": 10,
        }
    )
    attack_category_priority_weights: dict[str, int] = field(
        default_factory=lambda: {
            "Brute Force": 12,
            "DoS/DDoS": 20,
            "Web Attack": 17,
            "Port Scan": 7,
            "Botnet": 17,
            "Infiltration": 20,
        }
    )
    priority_alert_count_weight: int = 15
    priority_alert_count_full: int = 20
    priority_confidence_weight: int = 15
    priority_timing_weight: int = 10

    incident_id_prefix: str = "INC"


class IncidentEngine:
    def __init__(
        self,
        config: EngineConfig | None = None,
        incident_schema_path: str | Path | None = None,
        alert_schema_path: str | Path | None = None,
    ) -> None:
        self.config = config or EngineConfig()
        root = Path(__file__).resolve().parents[1]
        self._incident_schema_path = Path(incident_schema_path or root / "contracts" / "incident_schema.json")
        self._alert_schema_path = Path(alert_schema_path or root / "contracts" / "alert_schema.json")
        self._incident_schema = self._load_schema(self._incident_schema_path)
        self._alert_schema = self._load_schema(self._alert_schema_path)
        self._incident_validator = Draft202012Validator(
            self._incident_schema,
            format_checker=FormatChecker(),
        )
        self._alert_validator = Draft202012Validator(
            self._alert_schema,
            format_checker=FormatChecker(),
        )
        self._next_incident_number = 1
        self._known_alert_ids: set[str] = set()
        self._open_incidents: dict[tuple[object, object, object], dict] = {}
        self._open_incident_alerts: dict[tuple[object, object, object], list[dict]] = {}

    @staticmethod
    def _load_schema(path: Path) -> dict:
        with path.open(encoding="utf-8") as schema_file:
            return json.load(schema_file)

    def validate_alert(self, alert: Mapping[str, object]) -> list[str]:
        errors = []
        timestamp = alert.get("timestamp")
        if isinstance(timestamp, str):
            try:
                parse_timestamp(
                    timestamp,
                    assume_naive_as_utc=self.config.assume_naive_timestamps_as_utc,
                )
            except ValueError as timestamp_error:
                errors.append(f"timestamp: {timestamp_error}")

        for error in sorted(
            self._alert_validator.iter_errors(alert),
            key=lambda item: list(item.absolute_path),
        ):
            if list(error.absolute_path) == ["timestamp"] and error.validator == "format":
                continue
            errors.append(
                f"{'.'.join(str(part) for part in error.absolute_path) or 'alert'}: {error.message}"
            )
        return errors

    def process(
        self,
        alerts: Sequence[Mapping[str, object]],
    ) -> tuple[list[dict], list[dict], list[str]]:
        """Return incidents, benign alerts, and invalid-alert descriptions."""
        benign: list[dict] = []
        malicious: list[dict] = []
        errors: list[str] = []
        batch_alert_ids: set[str] = set()
        benign_labels = {
            str(label).strip().lower()
            for label in self.config.benign_prediction_labels
        }

        for alert in alerts:
            alert_id = str(alert.get("alert_id", "<missing>"))
            if alert_id in batch_alert_ids:
                errors.append(f"{alert_id}: duplicate alert_id in batch")
                continue
            batch_alert_ids.add(alert_id)

            validation_errors = self.validate_alert(alert)
            if validation_errors:
                errors.append(f"{alert_id}: {'; '.join(validation_errors)}")
                continue
            prediction = str(alert["prediction"]).strip().lower()
            if prediction in benign_labels:
                benign.append(dict(alert))
            else:
                malicious.append(dict(alert))

        clusters = correlate_alerts(malicious, self.config)
        incidents: list[dict] = []
        for cluster in clusters:
            alert_ids = [str(alert["alert_id"]) for alert in cluster]
            new_alert_ids = [alert_id for alert_id in alert_ids if alert_id not in self._known_alert_ids]
            if not new_alert_ids:
                continue

            new_alerts = [
                alert for alert in cluster
                if str(alert["alert_id"]) not in self._known_alert_ids
            ]
            key = (
                cluster[0]["source_ip"],
                cluster[0]["destination_ip"],
                cluster[0]["attack_type"],
            )
            open_alerts = self._open_incident_alerts.get(key)
            open_incident = self._open_incidents.get(key)
            extend_existing = False

            if open_alerts and open_incident:
                existing_newest = max(
                    parse_timestamp(
                        alert["timestamp"],
                        self.config.assume_naive_timestamps_as_utc,
                    )
                    for alert in open_alerts
                )
                batch_newest = max(
                    parse_timestamp(
                        alert["timestamp"],
                        self.config.assume_naive_timestamps_as_utc,
                    )
                    for alert in new_alerts
                )
                extend_existing = (
                    batch_newest - existing_newest
                    <= timedelta(minutes=self.config.time_window_minutes)
                )

            if extend_existing:
                combined_alerts = list(open_alerts)
                combined_ids = {str(alert["alert_id"]) for alert in combined_alerts}
                for alert in new_alerts:
                    if str(alert["alert_id"]) not in combined_ids:
                        combined_alerts.append(alert)
                        combined_ids.add(str(alert["alert_id"]))
                incident = open_incident
            else:
                combined_alerts = new_alerts
                incident = {
                    "incident_id": f"{self.config.incident_id_prefix}-{self._next_incident_number:04d}",
                    "status": "Open",
                }
                self._next_incident_number += 1

            severity, severity_explanation = assign_severity(combined_alerts, self.config)
            priority = calculate_priority(combined_alerts, severity, self.config)
            description = self._describe_cluster(combined_alerts)
            if "Triggered rules:" in severity_explanation:
                triggered_rules = severity_explanation.split("Triggered rules:", 1)[1].strip()
                if triggered_rules:
                    description = f"{description}. Triggered rules: {triggered_rules}"
            if not description:
                description = f"{severity} correlated incident"
            timestamps = [
                parse_timestamp(
                    alert["timestamp"],
                    self.config.assume_naive_timestamps_as_utc,
                )
                for alert in combined_alerts
            ]
            incident.update({
                "alert_ids": [str(alert["alert_id"]) for alert in combined_alerts],
                "attack_type": str(combined_alerts[0]["attack_type"]),
                "severity": severity,
                "priority_score": priority,
                "description": description,
                "created_at": self._format_utc_timestamp(min(timestamps)),
                "updated_at": self._format_utc_timestamp(max(timestamps)),
            })
            incident.setdefault("status", "Open")
            contract_errors = list(self._incident_validator.iter_errors(incident))
            if contract_errors:
                raise AlertValidationError(
                    "Generated incident failed incident_schema.json: "
                    + "; ".join(error.message for error in contract_errors)
                )
            incidents.append(deepcopy(incident))
            self._known_alert_ids.update(str(alert["alert_id"]) for alert in new_alerts)
            self._open_incidents[key] = incident
            self._open_incident_alerts[key] = combined_alerts

        return incidents, benign, errors

    @staticmethod
    def _format_utc_timestamp(timestamp) -> str:
        return timestamp.isoformat().replace("+00:00", "Z")

    @staticmethod
    def _describe_cluster(cluster: Sequence[Mapping[str, object]]) -> str:
        attack_type = str(cluster[0]["attack_type"])
        sources = sorted({str(alert["source_ip"]) for alert in cluster})
        destinations = sorted({str(alert["destination_ip"]) for alert in cluster})
        count = len(cluster)
        repeated = "Repeated " if count > 1 else ""
        source_text = ", ".join(sources)
        destination_text = ", ".join(destinations)
        return (
            f"{repeated}{attack_type} activity involving {count} alert"
            f"{'s' if count != 1 else ''} from {source_text} to {destination_text}"
        )
