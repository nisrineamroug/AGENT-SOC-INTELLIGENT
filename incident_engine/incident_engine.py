"""Convert validated malicious alerts into incident-contract payloads."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .correlation import correlate_alerts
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
            "Brute Force": 20,
            "DoS/DDoS": 30,
            "Web Attack": 25,
            "Port Scan": 10,
            "Botnet": 25,
            "Infiltration": 30,
        }
    )
    priority_alert_count_weight: int = 20
    priority_alert_count_full: int = 20
    priority_confidence_weight: int = 20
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

    @staticmethod
    def _load_schema(path: Path) -> dict:
        with path.open(encoding="utf-8") as schema_file:
            return json.load(schema_file)

    def validate_alert(self, alert: Mapping[str, object]) -> list[str]:
        timestamp = alert.get("timestamp")
        if isinstance(timestamp, str):
            normalized = timestamp.strip()
            if "T" in normalized and not normalized.endswith(("Z", "+00:00", "-00:00")):
                try:
                    from datetime import datetime
                    datetime.fromisoformat(normalized.replace("Z", "+00:00"))
                    if "+" not in normalized and "-" not in normalized[10:]:
                        if not self.config.assume_naive_timestamps_as_utc:
                            raise ValueError("timestamp must include a UTC offset")
                except ValueError:
                    raise
                except Exception:
                    pass
        errors = []
        for error in sorted(
            self._alert_validator.iter_errors(alert),
            key=lambda item: list(item.absolute_path),
        ):
            if (
                list(error.absolute_path) == ["timestamp"]
                and error.validator == "format"
                and self.config.assume_naive_timestamps_as_utc
            ):
                timestamp = alert.get("timestamp")
                if isinstance(timestamp, str):
                    try:
                        from .correlation import parse_timestamp

                        parse_timestamp(timestamp, assume_naive_as_utc=True)
                        continue
                    except ValueError:
                        pass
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

        for alert in alerts:
            validation_errors = self.validate_alert(alert)
            if validation_errors:
                alert_id = str(alert.get("alert_id", "<missing>"))
                errors.append(f"{alert_id}: {'; '.join(validation_errors)}")
                continue
            prediction = str(alert["prediction"]).strip().lower()
            benign_labels = {
                str(label).strip().lower()
                for label in self.config.benign_prediction_labels
            }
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

            severity, severity_explanation = assign_severity(cluster, self.config)
            priority = calculate_priority(cluster, severity, self.config)
            description = self._describe_cluster(cluster)
            incident = {
                "incident_id": f"{self.config.incident_id_prefix}-{self._next_incident_number:04d}",
                "alert_ids": alert_ids,
                "attack_type": str(cluster[0]["attack_type"]),
                "severity": severity,
                "priority_score": priority,
                "description": description,
                "status": "Open",
            }
            contract_errors = list(self._incident_validator.iter_errors(incident))
            if contract_errors:
                raise AlertValidationError(
                    "Generated incident failed incident_schema.json: "
                    + "; ".join(error.message for error in contract_errors)
                )
            incidents.append(incident)
            self._known_alert_ids.update(alert_ids)
            self._next_incident_number += 1

        return incidents, benign, errors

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
