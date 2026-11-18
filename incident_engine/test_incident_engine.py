from .correlation import parse_timestamp
from .incident_engine import EngineConfig, IncidentEngine


def alert(alert_id: str, timestamp: str, attack_type: str = "SAMPLE-ATTACK-A",
          source_ip: str = "192.0.2.10", destination_ip: str = "198.51.100.20",
          prediction: str = "Malicious", confidence: float = 0.90) -> dict:
    return {
        "alert_id": alert_id,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "attack_type": attack_type,
        "prediction": prediction,
        "confidence": confidence,
    }


def test_related_alerts_create_one_contract_valid_incident() -> None:
    engine = IncidentEngine(EngineConfig(time_window_minutes=5))
    alerts = [
        alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z"),
        alert("ALT-SAMPLE-002", "2017-07-04T09:16:00Z"),
        alert("ALT-SAMPLE-003", "2017-07-04T09:17:00Z"),
    ]
    incidents, benign, invalid = engine.process(alerts)
    assert len(incidents) == 1
    assert incidents[0]["alert_ids"] == [
        "ALT-SAMPLE-001",
        "ALT-SAMPLE-002",
        "ALT-SAMPLE-003",
    ]
    assert benign == []
    assert invalid == []


def test_isolated_alerts_create_separate_incidents() -> None:
    engine = IncidentEngine()
    alerts = [
        alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z"),
        alert("ALT-SAMPLE-002", "2017-07-04T10:15:00Z"),
    ]
    incidents, _, _ = engine.process(alerts)
    assert len(incidents) == 2


def test_benign_alert_is_separated_from_incidents() -> None:
    engine = IncidentEngine()
    benign_alert = alert(
        "ALT-SAMPLE-BENIGN",
        "2017-07-04T09:15:00Z",
        prediction="Benign",
    )
    incidents, benign, invalid = engine.process([benign_alert])
    assert incidents == []
    assert benign == [benign_alert]
    assert invalid == []


def test_different_attack_types_are_not_correlated() -> None:
    engine = IncidentEngine()
    alerts = [
        alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z", "SAMPLE-ATTACK-A"),
        alert("ALT-SAMPLE-002", "2017-07-04T09:16:00Z", "SAMPLE-ATTACK-B"),
    ]
    incidents, _, _ = engine.process(alerts)
    assert len(incidents) == 2


def test_alert_outside_time_window_is_separate() -> None:
    engine = IncidentEngine(EngineConfig(time_window_minutes=5))
    alerts = [
        alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z"),
        alert("ALT-SAMPLE-002", "2017-07-04T09:21:00Z"),
    ]
    incidents, _, _ = engine.process(alerts)
    assert len(incidents) == 2


def test_missing_field_is_reported_and_not_incidentated() -> None:
    engine = IncidentEngine()
    bad_alert = alert("ALT-SAMPLE-BAD", "2017-07-04T09:15:00Z")
    del bad_alert["source_ip"]
    incidents, benign, invalid = engine.process([bad_alert])
    assert incidents == []
    assert benign == []
    assert invalid
    assert "source_ip" in invalid[0]


def test_duplicate_alert_does_not_create_duplicate_incident() -> None:
    engine = IncidentEngine()
    sample = alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z")
    first_incidents, _, _ = engine.process([sample])
    second_incidents, _, _ = engine.process([sample])
    assert len(first_incidents) == 1
    assert second_incidents == []


def test_category_mapping_is_configurable_without_hardcoded_labels() -> None:
    engine = IncidentEngine(
        EngineConfig(
            attack_category_severity={"SAMPLE-CUSTOM-LABEL": "Critical"},
            critical_alert_count=100,
        )
    )
    incident, _, _ = engine.process(
        [alert("ALT-SAMPLE-CUSTOM", "2017-07-04T09:15:00Z", "SAMPLE-CUSTOM-LABEL", confidence=0.50)]
    )
    assert incident[0]["severity"] == "Critical"


def test_invalid_alert_confidence_is_reported() -> None:
    engine = IncidentEngine()
    bad_alert = alert("ALT-SAMPLE-BAD-CONFIDENCE", "2017-07-04T09:15:00Z", confidence=1.2)
    _, _, invalid = engine.process([bad_alert])
    assert invalid


def test_custom_benign_prediction_labels_are_configurable() -> None:
    engine = IncidentEngine(
        EngineConfig(benign_prediction_labels=frozenset({"clean", "allowed"}))
    )
    clean_alert = alert(
        "ALT-SAMPLE-CLEAN",
        "2017-07-04T09:15:00",
        prediction="Clean",
    )
    incidents, benign, invalid = engine.process([clean_alert])
    assert incidents == []
    assert benign == [clean_alert]
    assert invalid == []


def test_default_benign_prediction_labels_still_work() -> None:
    engine = IncidentEngine()
    benign_alert = alert(
        "ALT-SAMPLE-NORMAL",
        "2017-07-04T09:15:00",
        prediction="Normal",
    )
    incidents, benign, invalid = engine.process([benign_alert])
    assert incidents == []
    assert benign == [benign_alert]
    assert invalid == []


def test_naive_timestamp_is_treated_as_utc_by_default() -> None:
    timestamp = parse_timestamp("2017-07-04T09:15:00")
    assert timestamp.isoformat() == "2017-07-04T09:15:00+00:00"


def test_naive_timestamp_can_be_rejected_by_configuration() -> None:
    engine = IncidentEngine(
        EngineConfig(assume_naive_timestamps_as_utc=False)
    )
    try:
        engine.process(
            [alert("ALT-SAMPLE-NAIVE", "2017-07-04T09:15:00")]
        )
    except ValueError as error:
        assert str(error) == "timestamp must include a UTC offset"
    else:
        raise AssertionError("Offsetless timestamp should be rejected")
