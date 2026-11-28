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
    cluster_index: dict[tuple[object, object, object], list[dict]] = {}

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
        matching_cluster = cluster_index.get(key)
        if matching_cluster:
            newest_alert = matching_cluster[-1]
            newest_time = parse_timestamp(
                newest_alert["timestamp"],
                config.assume_naive_timestamps_as_utc,
            )
        else:
            newest_time = None

        if matching_cluster is None:
            matching_cluster = [alert]
            clusters.append(matching_cluster)
            cluster_index[key] = matching_cluster
        elif newest_time is not None and alert_time - newest_time <= window:
            matching_cluster.append(alert)
        else:
            matching_cluster = [alert]
            clusters.append(matching_cluster)
            cluster_index[key] = matching_cluster

    return clusters
