"""SQLite persistence for alerts, incidents, analyses, reviews and the audit log."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

INCIDENT_ORDER = {
    "priority": "json_extract(payload, '$.priority_score') DESC, updated_at DESC",
    "recent": "updated_at DESC",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class IncidentStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path

    @contextmanager
    def _connection(self) -> Generator[sqlite3.Connection, None, None]:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=30)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS analyses_incident ON analyses(incident_id);
                CREATE TABLE IF NOT EXISTS action_reviews (
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    analyst TEXT NOT NULL,
                    note TEXT,
                    at TEXT NOT NULL,
                    PRIMARY KEY (incident_id, action_id)
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT,
                    details TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def reset(self) -> None:
        """Remove all detections and analyses; the audit log is kept."""
        with self._connection() as connection:
            connection.executescript(
                """
                DELETE FROM alerts;
                DELETE FROM incidents;
                DELETE FROM analyses;
                DELETE FROM action_reviews;
                DELETE FROM meta;
                """
            )

    # ----------------------------------------------------------------- alerts
    def commit_batch(
        self,
        alerts: Sequence[Mapping[str, object]],
        incidents: Sequence[Mapping[str, object]],
    ) -> list[dict[str, object]]:
        received_at = utc_now()
        persisted_incidents: list[dict[str, object]] = []
        with self._connection() as connection:
            connection.executemany(
                """
                INSERT OR IGNORE INTO alerts (alert_id, payload, received_at)
                VALUES (?, ?, ?)
                """,
                [
                    (
                        str(alert["alert_id"]),
                        json.dumps(alert, ensure_ascii=False, allow_nan=False),
                        received_at,
                    )
                    for alert in alerts
                ],
            )
            for incident in incidents:
                incident_id = str(incident["incident_id"])
                existing = connection.execute(
                    "SELECT payload FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                payload = dict(incident)
                if existing:
                    previous_status = json.loads(existing["payload"])["status"]
                    payload["status"] = (
                        "Open"
                        if alerts and previous_status in {"Resolved", "Closed"}
                        else previous_status
                    )
                persisted_incidents.append(payload)
            connection.executemany(
                """
                INSERT INTO incidents (incident_id, payload, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                [
                    (
                        str(payload["incident_id"]),
                        json.dumps(payload, ensure_ascii=False, allow_nan=False),
                        str(payload.get("updated_at", received_at)),
                    )
                    for payload in persisted_incidents
                ],
            )
        return persisted_incidents

    def existing_alert_ids(self, alert_ids: Sequence[str]) -> set[str]:
        if not alert_ids:
            return set()
        found: set[str] = set()
        with self._connection() as connection:
            for start in range(0, len(alert_ids), 900):
                chunk = alert_ids[start:start + 900]
                placeholders = ",".join("?" for _ in chunk)
                rows = connection.execute(
                    f"SELECT alert_id FROM alerts WHERE alert_id IN ({placeholders})",
                    tuple(chunk),
                ).fetchall()
                found.update(str(row["alert_id"]) for row in rows)
        return found

    def all_alerts(self) -> list[dict[str, object]]:
        with self._connection() as connection:
            rows = connection.execute("SELECT payload FROM alerts ORDER BY rowid").fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def max_alert_number(self, prefix: str = "ALT") -> int:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT MAX(CAST(SUBSTR(alert_id, ?) AS INTEGER)) FROM alerts WHERE alert_id LIKE ?",
                (len(prefix) + 2, f"{prefix}-%"),
            ).fetchone()
        return int(row[0] or 0)

    def search_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        prediction: str | None = None,
        attack_type: str | None = None,
        search: str | None = None,
        min_confidence: float | None = None,
    ) -> tuple[list[dict[str, object]], int]:
        clauses: list[str] = []
        parameters: list[object] = []
        if prediction:
            clauses.append("json_extract(payload, '$.prediction') = ?")
            parameters.append(prediction)
        if attack_type:
            clauses.append("json_extract(payload, '$.attack_type') = ?")
            parameters.append(attack_type)
        if min_confidence is not None:
            clauses.append("json_extract(payload, '$.confidence') >= ?")
            parameters.append(min_confidence)
        if search:
            clauses.append(
                "(alert_id LIKE ? OR json_extract(payload, '$.source_ip') LIKE ? "
                "OR json_extract(payload, '$.destination_ip') LIKE ?)"
            )
            parameters.extend([f"%{search}%"] * 3)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connection() as connection:
            total = connection.execute(f"SELECT COUNT(*) FROM alerts {where}", tuple(parameters)).fetchone()[0]
            rows = connection.execute(
                f"SELECT payload FROM alerts {where} ORDER BY rowid DESC LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows], int(total)

    def list_alerts(self, limit: int = 100) -> list[dict[str, object]]:
        return self.search_alerts(limit=limit)[0]

    # -------------------------------------------------------------- incidents
    def list_incidents(
        self,
        limit: int = 100,
        severity: str | None = None,
        status: str | None = None,
        attack_type: str | None = None,
        order: str = "priority",
    ) -> list[dict[str, object]]:
        clauses: list[str] = []
        parameters: list[object] = []
        for field, value in (("severity", severity), ("status", status), ("attack_type", attack_type)):
            if value is not None:
                clauses.append(f"json_extract(payload, '$.{field}') = ?")
                parameters.append(value)
        where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_by = INCIDENT_ORDER.get(order, INCIDENT_ORDER["priority"])
        with self._connection() as connection:
            rows = connection.execute(
                f"SELECT payload FROM incidents {where_clause} ORDER BY {order_by} LIMIT ?",
                (*parameters, limit),
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def get_incident(self, incident_id: str) -> dict[str, object] | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT payload FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def update_incident_status(self, incident_id: str, status: str) -> dict[str, object] | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT payload FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None
            payload = json.loads(row["payload"])
            payload["status"] = status
            connection.execute(
                "UPDATE incidents SET payload = ? WHERE incident_id = ?",
                (json.dumps(payload, ensure_ascii=False, allow_nan=False), incident_id),
            )
        return payload

    def alerts_for_incident(self, incident_id: str) -> list[dict[str, object]]:
        incident = self.get_incident(incident_id)
        if incident is None:
            return []
        alert_ids = [str(alert_id) for alert_id in incident["alert_ids"]]
        alerts_by_id: dict[str, dict[str, object]] = {}
        with self._connection() as connection:
            for start in range(0, len(alert_ids), 900):
                chunk = alert_ids[start:start + 900]
                placeholders = ",".join("?" for _ in chunk)
                rows = connection.execute(
                    f"SELECT alert_id, payload FROM alerts WHERE alert_id IN ({placeholders})",
                    tuple(chunk),
                ).fetchall()
                alerts_by_id.update({str(row["alert_id"]): json.loads(row["payload"]) for row in rows})
        return [alerts_by_id[alert_id] for alert_id in alert_ids if alert_id in alerts_by_id]

    # ------------------------------------------------------- analyses/reviews
    def save_analysis(self, incident_id: str, analysis: Mapping[str, Any]) -> None:
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO analyses (incident_id, payload, created_at) VALUES (?, ?, ?)",
                (incident_id, json.dumps(analysis, ensure_ascii=False), utc_now()),
            )
            connection.execute("DELETE FROM action_reviews WHERE incident_id = ?", (incident_id,))

    def latest_analysis(self, incident_id: str) -> dict[str, Any] | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT payload, created_at FROM analyses WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def analysed_incident_ids(self) -> set[str]:
        with self._connection() as connection:
            rows = connection.execute("SELECT DISTINCT incident_id FROM analyses").fetchall()
        return {str(row["incident_id"]) for row in rows}

    def save_review(self, incident_id: str, action_id: str, decision: str, analyst: str, note: str | None) -> dict[str, Any]:
        review = {"decision": decision, "analyst": analyst, "note": note, "at": utc_now()}
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO action_reviews (incident_id, action_id, decision, analyst, note, at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id, action_id) DO UPDATE SET
                    decision = excluded.decision, analyst = excluded.analyst,
                    note = excluded.note, at = excluded.at
                """,
                (incident_id, action_id, decision, analyst, note, review["at"]),
            )
        return review

    def reviews_for_incident(self, incident_id: str) -> dict[str, dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT action_id, decision, analyst, note, at FROM action_reviews WHERE incident_id = ?",
                (incident_id,),
            ).fetchall()
        return {
            str(row["action_id"]): {
                "decision": row["decision"], "analyst": row["analyst"], "note": row["note"], "at": row["at"],
            }
            for row in rows
        }

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, action: str, target: str | None, details: Mapping[str, Any]) -> None:
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO audit_log (at, actor, action, target, details) VALUES (?, ?, ?, ?, ?)",
                (utc_now(), actor, action, target, json.dumps(details, ensure_ascii=False, default=str)),
            )

    def audit_entries(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT id, at, actor, action, target, details FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"], "at": row["at"], "actor": row["actor"], "action": row["action"],
                "target": row["target"], "details": json.loads(row["details"]),
            }
            for row in rows
        ]

    # ------------------------------------------------------------------- meta
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._connection() as connection:
            row = connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # ------------------------------------------------------------------ stats
    def counts(self) -> dict[str, int]:
        with self._connection() as connection:
            alert_count = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            incident_count = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        return {"alert_count": int(alert_count), "incident_count": int(incident_count)}

    def statistics(self) -> dict[str, Any]:
        with self._connection() as connection:
            def grouped(sql: str) -> dict[str, int]:
                return {str(row[0]): int(row[1]) for row in connection.execute(sql).fetchall()}

            predictions = grouped(
                "SELECT json_extract(payload, '$.prediction'), COUNT(*) FROM alerts GROUP BY 1"
            )
            attacks = grouped(
                "SELECT json_extract(payload, '$.attack_type'), COUNT(*) FROM alerts "
                "WHERE json_extract(payload, '$.prediction') != 'Benign' GROUP BY 1 ORDER BY 2 DESC"
            )
            severities = grouped("SELECT json_extract(payload, '$.severity'), COUNT(*) FROM incidents GROUP BY 1")
            statuses = grouped("SELECT json_extract(payload, '$.status'), COUNT(*) FROM incidents GROUP BY 1")
            incident_types = grouped(
                "SELECT json_extract(payload, '$.attack_type'), COUNT(*) FROM incidents GROUP BY 1 ORDER BY 2 DESC"
            )
            top_sources = [
                {"ip": row[0], "alerts": int(row[1]), "attack_types": row[2]}
                for row in connection.execute(
                    "SELECT json_extract(payload, '$.source_ip') AS ip, COUNT(*), "
                    "GROUP_CONCAT(DISTINCT json_extract(payload, '$.attack_type')) FROM alerts "
                    "WHERE json_extract(payload, '$.prediction') != 'Benign' GROUP BY ip ORDER BY 2 DESC LIMIT 8"
                ).fetchall()
            ]
            top_targets = [
                {"ip": row[0], "alerts": int(row[1])}
                for row in connection.execute(
                    "SELECT json_extract(payload, '$.destination_ip') AS ip, COUNT(*) FROM alerts "
                    "WHERE json_extract(payload, '$.prediction') != 'Benign' GROUP BY ip ORDER BY 2 DESC LIMIT 8"
                ).fetchall()
            ]
            timeline = [
                {"hour": row[0], "attack_type": row[1], "count": int(row[2])}
                for row in connection.execute(
                    "SELECT SUBSTR(json_extract(payload, '$.timestamp'), 1, 13) AS hour, "
                    "json_extract(payload, '$.attack_type') AS kind, COUNT(*) FROM alerts "
                    "GROUP BY hour, kind ORDER BY hour"
                ).fetchall()
            ]
        return {
            "predictions": predictions,
            "attack_distribution": attacks,
            "severity_counts": {level: severities.get(level, 0) for level in ("Critical", "High", "Medium", "Low")},
            "status_counts": {status: statuses.get(status, 0) for status in ("Open", "Investigating", "Resolved", "Closed")},
            "incident_types": incident_types,
            "top_sources": top_sources,
            "top_targets": top_targets,
            "timeline": timeline,
        }
