"""Correlate alerts using source, destination, attack type, and time."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .incident_engine import EngineConfig


def parse_timestamp(value: object, assume_naive_as_utc: bool = True) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    timestamp = datetime.fromisoformat(normalized)
    if timestamp.tzinfo is None:
        if not assume_naive_as_utc:
            raise ValueError("timestamp must include a UTC offset")
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def correlate_alerts(
    alerts: Iterable[Mapping[str, object]],
    config: "EngineConfig",
) -> list[list[dict]]:
    """Group alerts by an exact four-field key and an overlapping time window."""
    window = timedelta(minutes=config.time_window_minutes)
    clusters: list[list[dict]] = []

    ordered = sorted(
        (dict(alert) for alert in alerts),
        key=lambda alert: parse_timestamp(
            alert["timestamp"],
            config.assume_naive_timestamps_as_utc,
        ),
    )
    for alert in ordered:
        alert_time = parse_timestamp(
            alert["timestamp"],
            config.assume_naive_timestamps_as_utc,
        )
        key = (
            alert["source_ip"],
            alert["destination_ip"],
            alert["attack_type"],
        )
        matching_cluster: list[dict] | None = None
        for cluster in clusters:
            if not cluster:
                continue
            first = cluster[0]
            cluster_key = (
                first["source_ip"],
                first["destination_ip"],
                first["attack_type"],
            )
            newest_time = max(
                parse_timestamp(
                    item["timestamp"],
                    config.assume_naive_timestamps_as_utc,
                )
                for item in cluster
            )
            if cluster_key == key and alert_time - newest_time <= window:
                matching_cluster = cluster
                break
        if matching_cluster is None:
            clusters.append([alert])
        else:
            matching_cluster.append(alert)

    return clusters
