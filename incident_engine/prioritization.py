"""Calculate configurable 0-100 incident priority scores."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from .correlation import parse_timestamp

if TYPE_CHECKING:
    from .incident_engine import EngineConfig


def calculate_priority(
    alerts: Iterable[Mapping[str, object]],
    severity: str,
    config: "EngineConfig",
) -> int:
    """Apply the documented weighted formula and clamp the result to 0-100."""
    alert_list = list(alerts)
    if not alert_list:
        raise ValueError("Priority cannot be calculated without alerts")

    severity_points = config.severity_priority_weights.get(severity, 0)

    count_ratio = min(len(alert_list) / max(config.priority_alert_count_full, 1), 1)
    alert_points = round(config.priority_alert_count_weight * count_ratio)

    attack_points = 0
    def normalize_attack_type(value: object) -> str:
        return " ".join(str(value).strip().casefold().split())

    for alert in alert_list:
        normalized_attack_type = normalize_attack_type(alert["attack_type"])
        for configured_type, points in config.attack_category_priority_weights.items():
            if normalize_attack_type(configured_type) == normalized_attack_type:
                attack_points = max(attack_points, points)
                break

    confidences = [float(alert["confidence"]) for alert in alert_list]
    confidence_points = round(config.priority_confidence_weight * (sum(confidences) / len(confidences)))

    timestamps = [
        parse_timestamp(
            alert["timestamp"],
            config.assume_naive_timestamps_as_utc,
        )
        for alert in alert_list
    ]
    oldest = min(timestamps)
    newest = max(timestamps)
    if len(alert_list) == 1:
        timing_points = 0
    else:
        span_minutes = max((newest - oldest).total_seconds() / 60, 0)
        timing_ratio = max(0, 1 - span_minutes / max(config.time_window_minutes, 1))
        timing_points = round(config.priority_timing_weight * timing_ratio)

    score = severity_points + alert_points + attack_points + confidence_points + timing_points
    return max(0, min(100, score))
