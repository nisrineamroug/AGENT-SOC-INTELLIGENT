# Backend API

The backend exposes a FastAPI interface for validating alert batches, running
model predictions on uploaded flow CSVs, persisting alerts/incidents in local
SQLite, and returning incident evidence.

Run from the repository root with the Python 3.11 environment activated:

```powershell
uvicorn backend.app:app --reload
```

The API documentation is served at `http://127.0.0.1:8000/docs`.

Key routes:

- `GET /api/v1/health` and `GET /api/v1/summary`
- `POST /api/v1/alerts` to process contract-validated alert payloads
- `POST /api/v1/flows/predict` to upload a CSV for ML prediction
- `GET /api/v1/incidents` and `GET /api/v1/alerts`
- `GET /api/v1/incidents/export` and `GET /api/v1/alerts/export` to download
  up to 10,000 stored records as CSV or JSON
- `PATCH /api/v1/incidents/{incident_id}/status` to update analyst workflow status
- `GET /api/v1/incidents/{incident_id}/analysis` for engine assessment and
  associated alert evidence

CSV prediction returns `503` until both `models/best_model.pkl` and
`models/preprocessing_pipeline.pkl` exist. Uploads are limited to 5,000 rows
and 64 MiB by default. Configuration is read from environment variables or
the optional root `.env` file. See `.env.example`.

Data remains on the local machine. The analyst response is deterministic and
evidence-backed; it does not transmit traffic records to a third-party model.
The development API has no authentication and must not be exposed to untrusted
networks.

If new alerts extend an incident marked `Resolved` or `Closed`, its status is
reopened to `Open`. An incident marked `Investigating` keeps that status while
new alerts extend it.

Run integration tests with:

```powershell
python -m pytest backend/test_app.py
```
