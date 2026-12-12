"""API and persistence integration tests."""

import json
from io import StringIO
from pathlib import Path

import joblib
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.service import Settings


class FixedModel:
    def predict(self, records: pd.DataFrame) -> list[str]:
        return ["Port Scan"] * len(records)

    def predict_proba(self, records: pd.DataFrame) -> list[list[float]]:
        return [[0.1, 0.9] for _ in range(len(records))]


def make_settings(tmp_path: Path, max_csv_rows: int = 5_000) -> Settings:
    return Settings(
        database_path=tmp_path / "soc.sqlite3",
        model_path=tmp_path / "missing-model.pkl",
        preprocessing_path=tmp_path / "missing-preprocessing.pkl",
        max_csv_rows=max_csv_rows,
        max_upload_bytes=1024 * 1024,
    )


@pytest.fixture
def client(tmp_path: Path):
    with TestClient(create_app(make_settings(tmp_path))) as test_client:
        yield test_client


def alert(alert_id: str, timestamp: str = "2026-11-28T10:00:00Z") -> dict[str, object]:
    return {
        "alert_id": alert_id,
        "timestamp": timestamp,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "attack_type": "Port Scan",
        "prediction": "Malicious",
        "confidence": 0.9,
        "source_fields": {"Source Port": 22},
    }


def test_health_and_alert_ingestion_persist_contract_valid_incident(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"

    response = client.post(
        "/alerts",
        json={"alerts": [alert("ALT-1001"), alert("ALT-1002", "2026-11-28T10:01:00Z")]},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["accepted_alert_count"] == 2
    assert result["errors"] == []
    assert len(result["incidents"]) == 1
    assert result["incidents"][0]["alert_ids"] == ["ALT-1001", "ALT-1002"]
    listed = client.get("/incidents").json()["incidents"]
    assert [incident["incident_id"] for incident in listed] == [result["incidents"][0]["incident_id"]]
    assert listed[0]["alert_count"] == 2 and listed[0]["analysed"] is False
    assert client.get("/alerts").json()["alerts"][0]["alert_id"] == "ALT-1002"
    detail = client.get(f"/incidents/{result['incidents'][0]['incident_id']}").json()
    assert [item["alert_id"] for item in detail["alerts"]] == ["ALT-1001", "ALT-1002"]
    assert detail["analysis"] is None


def test_invalid_alert_is_reported_and_not_persisted(client: TestClient) -> None:
    response = client.post(
        "/alerts",
        json={"alerts": [{"alert_id": "bad", "prediction": "Malicious"}]},
    )

    assert response.status_code == 200
    assert response.json()["accepted_alert_count"] == 0
    assert response.json()["errors"]
    assert client.get("/alerts").json()["alerts"] == []


def test_duplicate_alert_is_idempotent(client: TestClient) -> None:
    payload = {"alerts": [alert("ALT-duplicate")]}
    first = client.post("/alerts", json=payload)
    second = client.post("/alerts", json=payload)

    assert first.status_code == second.status_code == 200
    assert first.json()["accepted_alert_count"] == 1
    assert second.json()["accepted_alert_count"] == 0
    assert "already processed" in second.json()["errors"][0]
    assert client.get("/summary").json()["alert_count"] == 1


def test_incident_status_update_is_validated_and_filterable(client: TestClient) -> None:
    incident = client.post(
        "/alerts",
        json={"alerts": [alert("ALT-status")]},
    ).json()["incidents"][0]
    incident_id = incident["incident_id"]

    updated = client.patch(
        f"/incidents/{incident_id}/status",
        json={"status": "Resolved"},
    )
    invalid = client.patch(
        f"/incidents/{incident_id}/status",
        json={"status": "Blocked"},
    )

    assert updated.status_code == 200
    assert updated.json()["incident"]["status"] == "Resolved"
    assert invalid.status_code == 422
    assert client.get(
        "/incidents",
        params={"status": "Resolved"},
    ).json()["incidents"][0]["incident_id"] == incident_id
    reopened = client.post(
        "/alerts",
        json={"alerts": [alert("ALT-reopen", "2026-11-28T10:01:00Z")]},
    ).json()["incidents"][0]
    assert reopened["incident_id"] == incident_id
    assert reopened["status"] == "Open"


def test_alert_and_incident_exports_support_json_and_csv(client: TestClient) -> None:
    client.post(
        "/alerts",
        json={
            "alerts": [
                alert("ALT-export-1"),
                alert("ALT-export-2", "2026-11-28T10:01:00Z"),
            ]
        },
    )

    for record_type, expected_count in (("alerts", 2), ("incidents", 1)):
        json_response = client.get(
            f"/{record_type}/export",
            params={"format": "json"},
        )
        csv_response = client.get(
            f"/{record_type}/export",
            params={"format": "csv"},
        )

        assert json_response.status_code == 200
        assert json_response.headers["content-type"].startswith("application/json")
        assert f'soc-{record_type}.json' in json_response.headers["content-disposition"]
        assert len(json.loads(json_response.text)) == expected_count
        assert csv_response.status_code == 200
        assert csv_response.headers["content-type"].startswith("text/csv")
        assert f'soc-{record_type}.csv' in csv_response.headers["content-disposition"]
        csv_frame = pd.read_csv(StringIO(csv_response.text))
        assert len(csv_frame) == expected_count

    alert_csv = client.get("/alerts/export").text
    alert_row = pd.read_csv(StringIO(alert_csv)).iloc[0]
    assert json.loads(alert_row["source_fields"]) == {"Source Port": 22}


def test_engine_state_is_restored_after_restart(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with TestClient(create_app(settings)) as first_client:
        original = first_client.post(
            "/alerts",
            json={"alerts": [alert("ALT-before-restart")]},
        ).json()["incidents"][0]
        updated_status = first_client.patch(
            f"/incidents/{original['incident_id']}/status",
            json={"status": "Investigating"},
        )
        assert updated_status.json()["incident"]["status"] == "Investigating"

    with TestClient(create_app(settings)) as second_client:
        updated = second_client.post(
            "/alerts",
            json={
                "alerts": [
                    alert("ALT-after-restart", "2026-11-28T10:02:00Z")
                ]
            },
        ).json()["incidents"][0]
        stored = second_client.get("/incidents").json()["incidents"]

    assert updated["incident_id"] == original["incident_id"]
    assert updated["alert_ids"] == ["ALT-before-restart", "ALT-after-restart"]
    assert updated["status"] == "Investigating"
    assert len(stored) == 1


def test_prediction_requires_a_trained_model(client: TestClient) -> None:
    response = client.post(
        "/flows/predict",
        files={"file": ("flows.csv", b"Flow Duration,Source IP,Destination IP,Timestamp\n1,192.0.2.1,198.51.100.1,4/7/2017 1:15\n")},
    )

    assert response.status_code == 503
    assert "trained model" in response.json()["detail"]


def test_csv_prediction_creates_contract_valid_alert_and_incident(
    tmp_path: Path,
) -> None:
    settings = make_settings(tmp_path)
    model_path = tmp_path / "model.pkl"
    preprocessing_path = tmp_path / "preprocessing.pkl"
    joblib.dump(FixedModel(), model_path)
    joblib.dump({"feature_columns": ["Flow Duration"]}, preprocessing_path)
    settings = Settings(
        database_path=settings.database_path,
        model_path=model_path,
        preprocessing_path=preprocessing_path,
        max_csv_rows=settings.max_csv_rows,
        max_upload_bytes=settings.max_upload_bytes,
    )
    csv_bytes = (
        b"Flow Duration,Source IP,Destination IP,Timestamp\n"
        b"5,192.0.2.10,198.51.100.20,4/7/2017 1:15\n"
    )

    with TestClient(create_app(settings)) as test_client:
        response = test_client.post(
            "/flows/predict",
            files={"file": ("flows.csv", csv_bytes)},
        )
        stored_alerts = test_client.get("/alerts").json()["alerts"]

    assert response.status_code == 200
    result = response.json()
    assert result["accepted_alert_count"] == 1
    assert result["rejected_records"] == []
    assert len(result["incidents"]) == 1
    assert stored_alerts[0]["source_ip"] == "192.0.2.10"
    assert stored_alerts[0]["prediction"] == "Malicious"


def test_prediction_rejects_csv_over_row_limit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, max_csv_rows=1)
    with TestClient(create_app(settings)) as test_client:
        response = test_client.post(
            "/flows/predict",
            files={
                "file": (
                    "flows.csv",
                    b"Flow Duration,Source IP\n1,192.0.2.1\n2,192.0.2.2\n",
                )
            },
        )

    assert response.status_code == 413
    assert "1-row prediction limit" in response.json()["detail"]
