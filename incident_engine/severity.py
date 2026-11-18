"""Deterministic severity assignment for correlated alerts."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .incident_engine import EngineConfig


SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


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

    highest_category_severity = "Low"
    matched_categories: list[str] = []
    for attack_type in attack_types:
        category = config.attack_category_severity.get(attack_type)
        if category in SEVERITY_ORDER and SEVERITY_ORDER[category] > SEVERITY_ORDER[highest_category_severity]:
            highest_category_severity = category
            matched_categories.append(attack_type)

    evidence = [
        f"{alert_count} correlated alert{'s' if alert_count != 1 else ''}",
        f"maximum confidence {maximum_confidence:.2f}",
        f"average confidence {average_confidence:.2f}",
    ]
    if matched_categories:
        evidence.append(
            f"configured category mapping raised severity for {', '.join(sorted(matched_categories))}"
        )

    if alert_count >= config.critical_alert_count and average_confidence >= config.critical_confidence:
        severity = "Critical"
    elif (
        highest_category_severity == "Critical"
        or (alert_count >= config.high_alert_count and average_confidence >= config.high_confidence)
        or maximum_confidence >= config.critical_confidence
    ):
        severity = "High" if highest_category_severity != "Critical" else "Critical"
    elif (
        highest_category_severity in {"High", "Medium"}
        or alert_count >= config.medium_alert_count
        or average_confidence >= config.medium_confidence
    ):
        severity = "Medium" if highest_category_severity != "High" else "High"
    else:
        severity = "Low"

    explanation = f"{severity}: " + "; ".join(evidence) + "."
    return severity, explanation
