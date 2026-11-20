import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).parents[1]


def load_schema(name: str) -> dict:
    with (ROOT / "contracts" / name).open(encoding="utf-8") as schema_file:
        return json.load(schema_file)


def test_contract_schemas_are_valid() -> None:
    for name in ("alert_schema.json", "incident_schema.json"):
        schema = load_schema(name)
        Draft202012Validator.check_schema(schema)


def test_valid_alert() -> None:
    schema = load_schema("alert_schema.json")
    alert = {
        "alert_id": "alert-001",
        "timestamp": "2026-01-01T12:00:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "attack_type": "unknown_attack",
        "prediction": "malicious",
        "confidence": 0.97,
    }
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(alert)


def test_valid_incident() -> None:
    schema = load_schema("incident_schema.json")
    incident = {
        "incident_id": "incident-001",
        "alert_ids": ["alert-001"],
        "attack_type": "unknown_attack",
        "severity": "High",
        "priority_score": 80,
        "description": "Correlated suspicious activity.",
        "status": "Open",
        "created_at": "2026-01-01T12:00:00Z",
    }
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(incident)


def test_invalid_priority_is_rejected() -> None:
    schema = load_schema("incident_schema.json")
    invalid_incident = {
        "incident_id": "incident-001",
        "alert_ids": ["alert-001"],
        "attack_type": "unknown_attack",
        "severity": "High",
        "priority_score": 101,
        "description": "Invalid priority.",
        "status": "Open",
    }
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    assert list(validator.iter_errors(invalid_incident))

