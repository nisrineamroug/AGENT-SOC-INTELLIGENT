"""FastAPI application: REST API + the SOC web console."""

from __future__ import annotations

import json
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import pandas as pd
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from backend.service import NotFoundError, Settings, SOCService
from detection.preprocessing import normalize_column_names

STATIC_DIR = Path(__file__).resolve().parents[1] / "dashboard" / "static"
INCIDENT_ID = r"^[A-Za-z0-9_-]{1,40}$"
Severity = Literal["Critical", "High", "Medium", "Low"]
Status = Literal["Open", "Investigating", "Resolved", "Closed"]


class AlertBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alerts: list[dict[str, Any]] = Field(min_length=1, max_length=5_000)


class IncidentStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Status
    analyst: str = Field(default="analyst", min_length=1, max_length=60, pattern=r"^[\w .@-]+$")


class ActionReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["Approved", "Rejected"]
    analyst: str = Field(min_length=1, max_length=60, pattern=r"^[\w .@-]+$")
    note: str | None = Field(default=None, max_length=500)


def _read_csv_upload(upload: UploadFile, max_rows: int) -> pd.DataFrame:
    if not upload.filename or not upload.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=415, detail="Upload a .csv file.")
    upload.file.seek(0, 2)
    if upload.file.tell() == 0:
        raise HTTPException(status_code=400, detail="The uploaded CSV is empty.")
    last_error: Exception | None = None
    for encoding in ("utf-8", "cp1252", "latin-1"):
        upload.file.seek(0)
        try:
            frame = pd.read_csv(upload.file, encoding=encoding, low_memory=False, nrows=max_rows + 1)
            break
        except (UnicodeDecodeError, pd.errors.EmptyDataError, pd.errors.ParserError) as error:
            last_error = error
    else:
        raise HTTPException(status_code=400, detail=f"Could not parse uploaded CSV: {last_error}")
    if len(frame) > max_rows:
        raise HTTPException(
            status_code=413,
            detail=f"CSV exceeds the {max_rows}-row prediction limit; split it into smaller files.",
        )
    frame = frame.dropna(how="all")
    if frame.empty:
        raise HTTPException(status_code=400, detail="The uploaded CSV contains no records.")
    return normalize_column_names(frame)


def _export_response(records: list[dict[str, object]], name: str, export_format: Literal["csv", "json"]) -> Response:
    if export_format == "json":
        content = json.dumps(records, ensure_ascii=False, indent=2)
        media_type = "application/json"
    else:
        flat = [
            {k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in record.items()}
            for record in records
        ]
        content = pd.DataFrame(flat).to_csv(index=False)
        media_type = "text/csv"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="soc-{name}.{export_format}"'},
    )


def _check_id(incident_id: str) -> None:
    if not re.match(INCIDENT_ID, incident_id):
        raise HTTPException(status_code=422, detail="Invalid incident id.")


def create_app(settings: Settings | None = None, service: SOCService | None = None) -> FastAPI:
    application_settings = settings or Settings.from_environment()
    soc = service or SOCService(application_settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        soc.initialize()
        yield

    app = FastAPI(
        title="Agent SOC Intelligent API",
        description=(
            "Network-flow detection (CIC-IDS2017 model) -> alerts -> correlated incidents -> "
            "evidence-grounded AI analysis -> PDF reports. Recommended actions are never executed; "
            "an analyst approves or rejects each one and every step is written to the audit log."
        ),
        version="2.0.0",
        lifespan=lifespan,
    )

    @app.exception_handler(NotFoundError)
    async def not_found(_, error: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(error)})

    @app.exception_handler(FileNotFoundError)
    async def missing_file(_, error: FileNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": str(error)})

    # ---------------------------------------------------------- system
    @app.get("/health", tags=["system"])
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "model_ready": soc.model_ready,
            "llm_enabled": application_settings.analyst.enabled,
            **soc.store.counts(),
        }

    @app.get("/summary", tags=["system"])
    def summary() -> dict[str, object]:
        return soc.summary()

    @app.get("/audit", tags=["system"])
    def audit(limit: int = Query(default=200, ge=1, le=1_000)) -> dict[str, object]:
        return {"entries": soc.store.audit_entries(limit)}

    # ---------------------------------------------------------- alerts
    @app.get("/alerts", tags=["alerts"])
    def list_alerts(
        limit: int = Query(default=100, ge=1, le=1_000),
        offset: int = Query(default=0, ge=0),
        prediction: Literal["Benign", "Malicious"] | None = None,
        attack_type: str | None = Query(default=None, max_length=40),
        search: str | None = Query(default=None, max_length=60),
        min_confidence: float | None = Query(default=None, ge=0, le=1),
    ) -> dict[str, object]:
        alerts, total = soc.store.search_alerts(limit, offset, prediction, attack_type, search, min_confidence)
        return {"alerts": alerts, "total": total, "limit": limit, "offset": offset}

    @app.post("/alerts", tags=["alerts"])
    def ingest_alerts(payload: AlertBatchRequest) -> dict[str, object]:
        result = soc.ingest_alerts(payload.alerts)
        soc.store.audit("api", "alerts.ingest", None, {"submitted": len(payload.alerts), "accepted": result["accepted_alert_count"]})
        return result

    @app.get("/alerts/export", tags=["alerts"])
    def export_alerts(format: Literal["csv", "json"] = "csv", limit: int = Query(default=10_000, ge=1, le=10_000)) -> Response:
        return _export_response(soc.store.search_alerts(limit=limit)[0], "alerts", format)

    # ------------------------------------------------------- detection
    @app.post("/flows/predict", tags=["detection"])
    def predict_flows(file: UploadFile = File(...)) -> dict[str, object]:
        size = file.file.seek(0, 2)
        file.file.seek(0)
        if size > application_settings.max_upload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"CSV exceeds the configured upload limit of {application_settings.max_upload_bytes} bytes.",
            )
        records = _read_csv_upload(file, application_settings.max_csv_rows)
        try:
            return soc.predict_flows(records, source=f"upload:{Path(file.filename or 'file').name[:60]}")
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    @app.post("/demo/replay", tags=["detection"])
    def replay(batch_size: int = Query(default=200, ge=1, le=2_000)) -> dict[str, object]:
        return soc.replay_next(batch_size)

    @app.get("/demo/sample.csv", tags=["detection"])
    def sample_csv(rows: int = Query(default=300, ge=10, le=2_000)) -> Response:
        frame = soc.demo_frame()
        sample = frame.sample(n=min(rows, len(frame))).sort_index()
        return Response(
            content=sample.to_csv(index=False),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="heldout-sample-flows.csv"'},
        )

    @app.post("/demo/reset", tags=["detection"])
    def reset() -> dict[str, object]:
        return soc.reset()

    # ----------------------------------------------------------- model
    @app.get("/model", tags=["model"])
    def model_info() -> dict[str, object]:
        return soc.model_info()

    @app.post("/model/test-cases", tags=["model"])
    def test_cases(
        count: int = Query(default=3, ge=1, le=20),
        attacks_only: bool = False,
    ) -> dict[str, object]:
        return soc.random_test_cases(count, attacks_only)

    # ------------------------------------------------------- incidents
    @app.get("/incidents", tags=["incidents"])
    def list_incidents(
        severity: Severity | None = None,
        status: Status | None = None,
        attack_type: str | None = Query(default=None, max_length=40),
        order: Literal["priority", "recent"] = "priority",
        limit: int = Query(default=200, ge=1, le=1_000),
    ) -> dict[str, object]:
        incidents = soc.store.list_incidents(limit, severity, status, attack_type, order)
        analysed = soc.store.analysed_incident_ids()
        for incident in incidents:
            incident["analysed"] = incident["incident_id"] in analysed
            incident["alert_count"] = len(incident["alert_ids"])
        return {"incidents": incidents}

    @app.get("/incidents/export", tags=["incidents"])
    def export_incidents(format: Literal["csv", "json"] = "csv", limit: int = Query(default=10_000, ge=1, le=10_000)) -> Response:
        return _export_response(soc.store.list_incidents(limit=limit), "incidents", format)

    @app.get("/incidents/{incident_id}", tags=["incidents"])
    def get_incident(incident_id: str) -> dict[str, object]:
        _check_id(incident_id)
        return soc.incident_detail(incident_id)

    @app.patch("/incidents/{incident_id}/status", tags=["incidents"])
    def update_status(incident_id: str, payload: IncidentStatusRequest) -> dict[str, object]:
        _check_id(incident_id)
        incident = soc.update_incident_status(incident_id, payload.status, actor=payload.analyst.strip())
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        return {"incident": incident}

    # ------------------------------------------------------ AI analyst
    @app.post("/analyze/{incident_id}", tags=["ai-analyst"])
    def analyze(incident_id: str, refresh: bool = False) -> dict[str, object]:
        _check_id(incident_id)
        return soc.analyze(incident_id, refresh=refresh)

    @app.post("/incidents/{incident_id}/actions/{action_id}", tags=["ai-analyst"])
    def review_action(incident_id: str, action_id: str, payload: ActionReviewRequest) -> dict[str, object]:
        _check_id(incident_id)
        if not re.match(r"^ACT-\d{1,2}$", action_id):
            raise HTTPException(status_code=422, detail="Invalid action id.")
        return soc.review_action(incident_id, action_id, payload.decision, payload.analyst.strip(), payload.note)

    # --------------------------------------------------------- reports
    @app.get("/reports/{incident_id}", tags=["reports"])
    def report(incident_id: str, format: Literal["pdf", "json"] = "pdf") -> Response:
        _check_id(incident_id)
        if format == "json":
            return JSONResponse(soc.report(incident_id))
        return Response(
            content=soc.report_pdf(incident_id),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{incident_id}-report.pdf"'},
        )

    # ------------------------------------------------------------- UI
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
