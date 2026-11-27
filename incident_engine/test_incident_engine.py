from .correlation import parse_timestamp
from .incident_engine import EngineConfig, IncidentEngine
from .prioritization import calculate_priority
from .severity import _calculate_frequency, assign_severity
from detection.predict import generate_alert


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


def test_detection_alerts_are_consumed_by_incident_engine() -> None:
    record = {
        "Source IP": "192.0.2.10",
        "Destination IP": "198.51.100.20",
        "Timestamp": "2017-07-04T09:15:00Z",
    }
    first_alert = generate_alert(record, "Port Scan", 0.90, "ALT-LINA-001")
    later_alert = generate_alert(
        {**record, "Timestamp": "2017-07-04T09:16:00Z"},
        "Port Scan",
        0.91,
        "ALT-LINA-002",
    )
    benign_alert = generate_alert(
        {**record, "Timestamp": "2017-07-04T09:17:00Z"},
        "Benign",
        0.95,
        "ALT-LINA-003",
    )
    assert first_alert is not None
    assert later_alert is not None
    assert benign_alert is not None

    incidents, benign, invalid = IncidentEngine().process(
        [first_alert, later_alert, benign_alert]
    )

    assert len(incidents) == 1
    assert incidents[0]["alert_ids"] == ["ALT-LINA-001", "ALT-LINA-002"]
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


def test_later_batch_extends_the_open_incident() -> None:
    engine = IncidentEngine(EngineConfig(time_window_minutes=5))
    first = alert(
        "ALT-SAMPLE-LATER-001",
        "2017-07-04T09:15:00Z",
        "SAMPLE-ONGOING",
    )
    later = alert(
        "ALT-SAMPLE-LATER-002",
        "2017-07-04T09:16:00Z",
        "SAMPLE-ONGOING",
    )

    first_incidents, _, _ = engine.process([first])
    later_incidents, _, _ = engine.process([later])

    assert len(first_incidents) == 1
    assert len(later_incidents) == 1
    assert later_incidents[0]["incident_id"] == first_incidents[0]["incident_id"]
    assert later_incidents[0]["alert_ids"] == [
        "ALT-SAMPLE-LATER-001",
        "ALT-SAMPLE-LATER-002",
    ]
    assert later_incidents[0]["updated_at"] == "2017-07-04T09:16:00Z"


def test_returned_incident_is_a_copy_and_status_is_preserved_when_extended() -> None:
    engine = IncidentEngine(EngineConfig(time_window_minutes=5))
    first = alert(
        "ALT-SAMPLE-COPY-001",
        "2017-07-04T09:15:00Z",
        "SAMPLE-ONGOING",
    )
    later = alert(
        "ALT-SAMPLE-COPY-002",
        "2017-07-04T09:16:00Z",
        "SAMPLE-ONGOING",
    )

    first_incidents, _, _ = engine.process([first])
    key = (
        first["source_ip"],
        first["destination_ip"],
        first["attack_type"],
    )
    engine._open_incidents[key]["status"] = "Investigating"
    returned_first = first_incidents[0]
    returned_first["status"] = "Resolved"
    returned_first["alert_ids"].clear()

    later_incidents, _, _ = engine.process([later])

    assert later_incidents[0]["status"] == "Investigating"
    assert later_incidents[0]["alert_ids"] == [
        "ALT-SAMPLE-COPY-001",
        "ALT-SAMPLE-COPY-002",
    ]
    assert engine._open_incidents[key]["status"] == "Investigating"


def test_repeated_alert_is_never_added_to_existing_incident_twice() -> None:
    engine = IncidentEngine()
    sample = alert(
        "ALT-SAMPLE-REPEAT",
        "2017-07-04T09:15:00Z",
        "SAMPLE-ONGOING",
    )

    first_incidents, _, _ = engine.process([sample])
    repeated_incidents, _, _ = engine.process([sample])

    assert len(first_incidents) == 1
    assert repeated_incidents == []
    assert first_incidents[0]["alert_ids"] == ["ALT-SAMPLE-REPEAT"]


def test_category_mapping_is_configurable_without_hardcoded_labels() -> None:
    alerts = [
        alert(
            f"ALT-SAMPLE-CUSTOM-{index}",
            f"2017-07-04T09:15:{index:02d}Z",
            "SAMPLE-CUSTOM-LABEL",
            confidence=0.99,
        )
        for index in range(3)
    ]
    mapped_engine = IncidentEngine(
        EngineConfig(
            attack_category_severity={"SAMPLE-CUSTOM-LABEL": "Critical"},
            critical_alert_count=100,
        )
    )
    unmapped_engine = IncidentEngine(
        EngineConfig(
            attack_category_severity={},
            critical_alert_count=100,
        )
    )
    mapped_incidents, _, _ = mapped_engine.process(alerts)
    unmapped_incidents, _, _ = unmapped_engine.process(alerts)

    assert mapped_incidents[0]["severity"] == "High"
    assert unmapped_incidents[0]["severity"] == "Medium"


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
    incidents, benign, invalid = engine.process(
        [alert("ALT-SAMPLE-NAIVE", "2017-07-04T09:15:00")]
    )
    assert incidents == []
    assert benign == []
    assert invalid
    assert "timestamp" in invalid[0]
    assert "UTC offset" in invalid[0]


def test_malformed_timestamp_is_skipped_without_stopping_valid_alerts() -> None:
    engine = IncidentEngine(
        EngineConfig(assume_naive_timestamps_as_utc=False)
    )
    malformed = alert("ALT-SAMPLE-MALFORMED", "not-a-timestamp")
    valid = alert("ALT-SAMPLE-VALID", "2017-07-04T09:15:00Z")

    incidents, benign, invalid = engine.process([malformed, valid])

    assert len(incidents) == 1
    assert incidents[0]["alert_ids"] == ["ALT-SAMPLE-VALID"]
    assert benign == []
    assert len(invalid) == 1
    assert "ALT-SAMPLE-MALFORMED" in invalid[0]
    assert "timestamp" in invalid[0]


def test_duplicate_alert_id_in_one_batch_is_reported_and_valid_alerts_continue() -> None:
    engine = IncidentEngine()
    repeated = alert("ALT-SAMPLE-DUPLICATE", "2017-07-04T09:15:00Z")
    valid = alert("ALT-SAMPLE-VALID-IN-BATCH", "2017-07-04T09:16:00Z")

    incidents, benign, invalid = engine.process([repeated, repeated, valid])

    assert len(incidents) == 1
    assert benign == []
    assert len(invalid) == 1
    assert invalid[0] == "ALT-SAMPLE-DUPLICATE: duplicate alert_id in batch"


def test_single_high_confidence_alert_is_not_high_without_frequency() -> None:
    config = EngineConfig()
    severity, explanation = assign_severity(
        [alert("ALT-SAMPLE-001", "2017-07-04T09:15:00Z", "SAMPLE-ATTACK", confidence=0.99)],
        config,
    )
    assert severity == "Low"
    assert "Triggered rules:" in explanation
    assert "default Low fallback" in explanation


def test_incident_description_includes_triggered_severity_rules() -> None:
    engine = IncidentEngine()
    alerts = [
        alert(
            f"ALT-SAMPLE-DESCRIPTION-{index}",
            f"2017-07-04T09:15:{index:02d}Z",
            "Port Scan",
            confidence=0.80,
        )
        for index in range(3)
    ]

    incidents, _, invalid = engine.process(alerts)

    assert invalid == []
    assert len(incidents) == 1
    assert "Triggered rules:" in incidents[0]["description"]
    assert "medium count/confidence rule" in incidents[0]["description"]


def test_severity_levels_and_explicit_trigger_rules() -> None:
    medium_config = EngineConfig()
    medium_alerts = [
        alert(
            f"ALT-SAMPLE-M-{index}",
            f"2017-07-04T09:{15 + index:02d}:00Z",
            "Port Scan",
            confidence=0.80,
        )
        for index in range(3)
    ]
    medium, medium_explanation = assign_severity(medium_alerts, medium_config)
    assert medium == "Medium"
    assert "Triggered rules:" in medium_explanation

    high_alerts = [
        alert(
            f"ALT-SAMPLE-H-{index}",
            f"2017-07-04T09:{15 + index:02d}:00Z",
            "Web Attack",
            confidence=0.90,
        )
        for index in range(10)
    ]
    high, high_explanation = assign_severity(high_alerts, medium_config)
    assert high == "High"
    assert "Triggered rules:" in high_explanation

    critical_alerts = [
        alert(
            f"ALT-SAMPLE-C-{index}",
            f"2017-07-04T09:15:{index // 2:02d}Z",
            "DoS/DDoS",
            confidence=0.99,
        )
        for index in range(40)
    ]
    critical, critical_explanation = assign_severity(critical_alerts, medium_config)
    assert critical == "Critical"
    assert "Triggered rules:" in critical_explanation


def test_frequency_is_a_configurable_severity_factor() -> None:
    alerts = [
        alert("ALT-SAMPLE-F-1", "2017-07-04T09:15:00Z", "SAMPLE-ATTACK", confidence=0.50),
        alert("ALT-SAMPLE-F-2", "2017-07-04T09:15:30Z", "SAMPLE-ATTACK", confidence=0.50),
        alert("ALT-SAMPLE-F-3", "2017-07-04T09:16:00Z", "SAMPLE-ATTACK", confidence=0.50),
    ]
    default_severity, _ = assign_severity(
        alerts,
        EngineConfig(medium_alerts_per_minute=0.25),
    )
    configured_severity, configured_explanation = assign_severity(
        alerts,
        EngineConfig(medium_alerts_per_minute=10.0),
    )
    assert default_severity == "Medium"
    assert configured_severity == "Low"
    assert "Triggered rules:" in configured_explanation


def test_identical_timestamps_use_configurable_minimum_observation_period() -> None:
    alerts = [
        alert(
            f"ALT-SAMPLE-IDENTICAL-{index}",
            "2017-07-04T09:15:00Z",
            "SAMPLE-ATTACK",
            confidence=0.90,
        )
        for index in range(10)
    ]

    default_frequency = _calculate_frequency(alerts, EngineConfig())
    shorter_frequency = _calculate_frequency(
        alerts,
        EngineConfig(min_frequency_observation_minutes=0.5),
    )
    longer_frequency = _calculate_frequency(
        alerts,
        EngineConfig(min_frequency_observation_minutes=2.0),
    )

    assert default_frequency == 10.0
    assert shorter_frequency == 20.0
    assert longer_frequency == 5.0


def test_attack_category_matching_is_case_and_whitespace_insensitive() -> None:
    alerts = [
        alert(
            f"ALT-SAMPLE-CUSTOM-NORM-{index}",
            "2017-07-04T09:15:00Z",
            " CUSTOM attack ",
            confidence=0.90,
        )
        for index in range(3)
    ]
    mapped_engine = IncidentEngine(
        EngineConfig(
            attack_category_severity={"  custom   Attack  ": "High"},
            attack_category_priority_weights={"  custom   Attack  ": 44},
        )
    )
    unmapped_engine = IncidentEngine(
        EngineConfig(
            attack_category_severity={},
            attack_category_priority_weights={},
        )
    )
    mapped_incidents, _, mapped_invalid = mapped_engine.process(alerts)
    unmapped_incidents, _, unmapped_invalid = unmapped_engine.process(alerts)

    assert mapped_invalid == []
    assert unmapped_invalid == []
    assert mapped_incidents[0]["severity"] == "High"
    assert unmapped_incidents[0]["severity"] == "Medium"
    assert mapped_incidents[0]["priority_score"] == 100
    assert unmapped_incidents[0]["priority_score"] == 46


def test_priority_stays_in_range_and_single_alert_gets_no_timing_points() -> None:
    config = EngineConfig(
        severity_priority_weights={"Low": 200, "Medium": 200, "High": 200, "Critical": 200},
        priority_alert_count_weight=200,
        priority_confidence_weight=200,
        priority_timing_weight=200,
    )
    single = [
        alert("ALT-SAMPLE-SINGLE", "2017-07-04T09:15:00Z", "DoS/DDoS", confidence=1.0)
    ]
    from .prioritization import calculate_priority

    single_score = calculate_priority(single, "Critical", config)
    assert single_score == 100

    low_config = EngineConfig(
        attack_category_priority_weights={},
        priority_alert_count_weight=0,
        priority_confidence_weight=0,
        priority_timing_weight=10,
    )
    low_score = calculate_priority(single, "Low", low_config)
    assert low_score == 10


def test_default_priority_weights_maximum_is_exactly_100_and_strong_incident_is_not_forced_to_100() -> None:
    config = EngineConfig()
    maximum_alerts = [
        alert(
            f"ALT-SAMPLE-MAX-{index}",
            "2017-07-04T09:15:00Z",
            "DoS/DDoS",
            confidence=1.0,
        )
        for index in range(40)
    ]
    strong_alerts = [
        alert(
            f"ALT-SAMPLE-STRONG-{index}",
            f"2017-07-04T09:15:{index:02d}Z",
            "Web Attack",
            confidence=0.90,
        )
        for index in range(10)
    ]

    assert calculate_priority(maximum_alerts, "Critical", config) == 100
    assert calculate_priority(strong_alerts, "High", config) == 79
