"""Deterministic severity assignment for correlated alerts."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .incident_engine import EngineConfig


SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def normalize_attack_type(value: object) -> str:
    return " ".join(str(value).strip().casefold().split())


def lookup_category_mapping(mapping: dict[str, str], attack_type: object) -> str | None:
    normalized_attack_type = normalize_attack_type(attack_type)
    for configured_type, severity in mapping.items():
        if normalize_attack_type(configured_type) == normalized_attack_type:
            return severity
    return None


def _calculate_frequency(alert_list: list[Mapping[str, object]], config: "EngineConfig") -> float:
    if len(alert_list) <= 1:
        return 0.0
    timestamps = []
    from .correlation import parse_timestamp

    for alert in alert_list:
        timestamps.append(
            parse_timestamp(
                alert["timestamp"],
                config.assume_naive_timestamps_as_utc,
            )
        )
    span_minutes = max((max(timestamps) - min(timestamps)).total_seconds() / 60, 0)
    window_minutes = max(config.time_window_minutes, 1)
    observed_minutes = max(span_minutes, 1 / window_minutes)
    return len(alert_list) / observed_minutes


def assign_severity(alerts: Iterable[Mapping[str, object]], config: "EngineConfig") -> tuple[str, str]:
    """Return the severity and evidence-based explanation for a cluster."""
    alert_list = list(alerts)
    if not alert_list:
        raise ValueError("Severity cannot be assigned without alerts")

    confidences = [float(alert["confidence"]) for alert in alert_list]
    maximum_confidence = max(confidences)
    average_confidence = sum(confidences) / len(confidences)
    alert_count = len(alert_list)
    attack_types = sorted({str(alert["attack_type"]) for alert in alert_list})
    frequency = _calculate_frequency(alert_list, config)

    highest_category_severity = "Low"
    matched_categories: list[str] = []
    for attack_type in attack_types:
        category = lookup_category_mapping(config.attack_category_severity, attack_type)
        if category in SEVERITY_ORDER and SEVERITY_ORDER[category] > SEVERITY_ORDER[highest_category_severity]:
            highest_category_severity = category
            matched_categories.append(attack_type)

    triggered_rules: list[str] = []
    severity = "Low"

    if (
        alert_count >= config.critical_alert_count
        and average_confidence >= config.critical_confidence
        and frequency >= config.critical_alerts_per_minute
    ):
        severity = "Critical"
        triggered_rules.append(
            "critical count/confidence/frequency rule "
            f"(count >= {config.critical_alert_count}, "
            f"average confidence >= {config.critical_confidence:.2f}, "
            f"frequency >= {config.critical_alerts_per_minute:.2f}/minute)"
        )
    elif (
        highest_category_severity == "Critical"
        and alert_count >= config.medium_alert_count
        and average_confidence >= config.medium_confidence
    ):
        severity = "High"
        triggered_rules.append(
            "Critical-category corroboration rule "
            f"({', '.join(sorted(matched_categories))} mapped to Critical; "
            f"count >= {config.medium_alert_count} and "
            f"average confidence >= {config.medium_confidence:.2f})"
        )
    elif (
        alert_count >= config.high_alert_count
        and average_confidence >= config.high_confidence
        and frequency >= config.high_alerts_per_minute
    ):
        severity = "High"
        triggered_rules.append(
            "high count/confidence/frequency rule "
            f"(count >= {config.high_alert_count}, "
            f"average confidence >= {config.high_confidence:.2f}, "
            f"frequency >= {config.high_alerts_per_minute:.2f}/minute)"
        )
    elif (
        highest_category_severity == "High"
        and alert_count >= config.medium_alert_count
        and average_confidence >= config.medium_confidence
    ):
        severity = "High"
        triggered_rules.append(
            "High-category corroboration rule "
            f"({', '.join(sorted(matched_categories))} mapped to High; "
            f"count >= {config.medium_alert_count} and "
            f"average confidence >= {config.medium_confidence:.2f})"
        )
    elif (
        alert_count >= config.medium_alert_count
        and average_confidence >= config.medium_confidence
    ):
        severity = "Medium"
        triggered_rules.append(
            "medium count/confidence rule "
            f"(count >= {config.medium_alert_count}, "
            f"average confidence >= {config.medium_confidence:.2f})"
        )
    elif (
        alert_count >= 2
        and frequency >= config.medium_alerts_per_minute
    ):
        severity = "Medium"
        triggered_rules.append(
            "medium frequency rule "
            f"(count >= 2, frequency >= {config.medium_alerts_per_minute:.2f}/minute)"
        )
    elif (
        highest_category_severity == "Medium"
        and average_confidence >= config.medium_confidence
    ):
        severity = "Medium"
        triggered_rules.append(
            "Medium-category confidence rule "
            f"({', '.join(sorted(matched_categories))} mapped to Medium; "
            f"average confidence >= {config.medium_confidence:.2f})"
        )

    if not triggered_rules:
        triggered_rules.append(
            "default Low fallback "
            f"(count {alert_count}, average confidence {average_confidence:.2f}, "
            f"frequency {frequency:.2f}/minute)"
        )

    explanation = (
        f"{severity}: {alert_count} correlated alert{'s' if alert_count != 1 else ''}; "
        f"maximum confidence {maximum_confidence:.2f}; "
        f"average confidence {average_confidence:.2f}; "
        f"frequency {frequency:.2f}/minute. "
        f"Triggered rules: {'; '.join(triggered_rules)}."
    )
    return severity, explanation
