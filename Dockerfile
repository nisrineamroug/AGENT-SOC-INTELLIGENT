# Agent SOC Intelligent - single container: FastAPI API + web console.
FROM python:3.11-slim
# No apt packages: on Linux, xgboost-cpu bundles its own OpenMP runtime.

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    SOC_DATABASE_PATH=/app/outputs/soc.sqlite3

WORKDIR /app
COPY requirements.txt .
RUN pip install --retries 10 --timeout 60 -r requirements.txt

COPY contracts/ contracts/
COPY detection/ detection/
COPY incident_engine/ incident_engine/
COPY ai_analyst/ ai_analyst/
COPY backend/ backend/
COPY dashboard/ dashboard/
COPY models/ models/
COPY data/demo/ data/demo/

RUN useradd --create-home --uid 1000 soc \
    && mkdir -p /app/outputs \
    && chown -R soc:soc /app/outputs
USER soc

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/health', timeout=4)"

CMD ["sh", "-c", "uvicorn backend.app:app --host 0.0.0.0 --port ${PORT}"]
