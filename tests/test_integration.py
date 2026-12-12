"""End-to-end: traffic -> model -> alerts -> incidents -> AI analysis -> review -> PDF.

Uses the real trained model and real held-out CIC-IDS2017 flows shipped with the app.
The LLM is replaced by a fake transport so the test is deterministic and offline.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from ai_analyst import llm_analyst
from ai_analyst.llm_analyst import AnalystConfig
from backend.app import create_app
from backend.service import Settings
from detection.preprocessing import normalize_label

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "models" / "best_model.pkl"
PIPELINE = ROOT / "models" / "preprocessing_pipeline.pkl"
DEMO = ROOT / "data" / "demo" / "heldout_flows.csv.gz"

pytestmark = pytest.mark.skipif(
    not (MODEL.is_file() and PIPELINE.is_file() and DEMO.is_file()),
    reason="trained model or demo traffic missing",
)


def settings(tmp_path: Path, api_key: str | None = None) -> Settings:
    return Settings(
        database_path=tmp_path / "soc.sqlite3",
        model_path=MODEL,
        preprocessing_path=PIPELINE,
        demo_flows_path=DEMO,
        analysis_cooldown_seconds=0,
        analyst=AnalystConfig(api_key=api_key, model="fake-llm"),
    )


def sample_csv(benign: int = 40, per_attack: int = 25) -> tuple[bytes, pd.DataFrame]:
    frame = pd.read_csv(DEMO, low_memory=False)
    labels = frame["Label"].map(normalize_label)
    parts = [frame[labels.eq("Benign")].head(benign)]
    for attack in ("DoS/DDoS", "Port Scan", "Brute Force"):
        parts.append(frame[labels.eq(attack)].head(per_attack))
    sample = pd.concat(parts)
    return sample.to_csv(index=False).encode(), sample


def test_full_pipeline_with_benign_and_malicious_traffic(tmp_path: Path) -> None:
    csv_bytes, sample = sample_csv()
    with TestClient(create_app(settings(tmp_path))) as client:
        result = client.post("/flows/predict", files={"file": ("flows.csv", csv_bytes)}).json()

        assert result["input_row_count"] == len(sample)
        assert result["rejected_records"] == []
        assert result["benign_count"] >= 35 and result["malicious_count"] >= 65
        evaluation = result["evaluation"]
        assert evaluation["labelled_rows"] == len(sample)
        assert evaluation["accuracy"] >= 0.9
        assert evaluation["false_alarm_rate"] <= 0.05

        incidents = client.get("/incidents").json()["incidents"]
        types = {incident["attack_type"] for incident in incidents}
        assert {"DoS/DDoS", "Port Scan", "Brute Force"} <= types
        assert "Benign" not in types
        assert all(0 <= incident["priority_score"] <= 100 for incident in incidents)

        top = incidents[0]["incident_id"]
        detail = client.get(f"/incidents/{top}").json()
        alert_ips = {a["source_ip"] for a in detail["alerts"]} | {a["destination_ip"] for a in detail["alerts"]}

        analysis = client.post(f"/analyze/{top}").json()
        assert analysis["engine"] == "rule-based"  # no key configured: degraded scenario
        assert analysis["severity"]["level"] == detail["incident"]["severity"]
        mentioned = set(llm_analyst.IPV4_PATTERN.findall(json.dumps(analysis)))
        assert mentioned <= alert_ips

        review = client.post(
            f"/incidents/{top}/actions/ACT-1",
            json={"decision": "Approved", "analyst": "khadija", "note": "rate limit at proxy"},
        )
        assert review.status_code == 200
        assert client.post(
            f"/incidents/{top}/actions/ACT-99", json={"decision": "Approved", "analyst": "khadija"}
        ).status_code == 404

        pdf = client.get(f"/reports/{top}")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        report = client.get(f"/reports/{top}?format=json").json()
        assert report["recommended_actions"][0]["status"] == "Approved"
        assert report["recommended_actions"][0]["reviewed_by"] == "khadija"

        audit = [entry["action"] for entry in client.get("/audit").json()["entries"]]
        assert {"detection.run", "ai.analyze", "action.approved", "report.generate"} <= set(audit)
        approved = next(e for e in client.get("/audit").json()["entries"] if e["action"] == "action.approved")
        assert approved["details"]["executed"] is False


def test_llm_path_end_to_end_with_guardrails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_transport(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        answer = {
            "summary": "Flood towards the web server; also seen from 66.66.66.66.",
            "what_happened": "Many flows to port 80.",
            "why_suspicious": "High rate.",
            "evidence": ["many alerts"],
            "potential_impact": "Service outage.",
            "investigation_steps": ["Check web server load."],
            "recommended_actions": ["Rate limit after approval."],
            "data_gaps": ["No payloads."],
            "severity": "Low",
        }
        return {"choices": [{"message": {"content": json.dumps(answer)}}]}

    monkeypatch.setattr(llm_analyst, "_default_transport", fake_transport)
    csv_bytes, _ = sample_csv(benign=5, per_attack=20)
    with TestClient(create_app(settings(tmp_path, api_key="fake"))) as client:
        client.post("/flows/predict", files={"file": ("flows.csv", csv_bytes)})
        top = client.get("/incidents").json()["incidents"][0]
        analysis = client.post(f"/analyze/{top['incident_id']}").json()
        assert analysis["engine"] == "llm"
        assert "66.66.66.66" not in analysis["summary"]
        assert analysis["guardrails"]["removed_unverified_ips"] == ["66.66.66.66"]
        assert analysis["severity"]["level"] == top["severity"]
        cached = client.post(f"/analyze/{top['incident_id']}").json()
        assert cached["cached"] is True


def test_replay_random_cases_reset_and_input_validation(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        replay = client.post("/demo/replay?batch_size=300").json()
        assert replay["processed"] == 300 and replay["cursor"] == 300 and not replay["done"]
        assert client.get("/summary").json()["alert_count"] == 300

        cases = client.post("/model/test-cases?count=3").json()["cases"]
        assert len(cases) == 3
        assert all(case["true_label"] and case["predicted"] for case in cases)
        assert client.get("/summary").json()["alert_count"] == 300  # test cases are not stored

        info = client.get("/model").json()
        assert info["holdout_demo_evaluation"]["accuracy"] >= 0.95
        assert info["evaluation"]["test"]["macro_f1"] >= 0.9

        assert client.get("/incidents/../../etc").status_code in (404, 422)
        assert client.get("/incidents/INC%3B--drop").status_code == 422
        assert client.post("/analyze/INC-9999").status_code == 404
        assert client.patch("/incidents/INC-0001/status", json={"status": "Hacked"}).status_code == 422
        assert client.post("/flows/predict", files={"file": ("x.txt", b"a,b\n1,2\n")}).status_code == 415
        assert client.post("/flows/predict", files={"file": ("x.csv", b"")}).status_code == 400
        missing = client.post("/flows/predict", files={"file": ("x.csv", b"Source IP,Timestamp\n1.2.3.4,x\n")})
        assert missing.status_code == 422 and "missing model features" in missing.json()["detail"]

        assert client.post("/demo/reset").json()["status"] == "reset"
        assert client.get("/summary").json()["alert_count"] == 0
        assert client.post("/demo/replay?batch_size=10").json()["cursor"] == 10


def test_sample_csv_download_round_trips_through_prediction(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        sample = client.get("/demo/sample.csv?rows=50")
        assert sample.status_code == 200
        assert len(pd.read_csv(io.BytesIO(sample.content))) == 50
        result = client.post("/flows/predict", files={"file": ("sample.csv", sample.content)}).json()
        assert result["input_row_count"] == 50
        assert result["evaluation"]["labelled_rows"] == 50
