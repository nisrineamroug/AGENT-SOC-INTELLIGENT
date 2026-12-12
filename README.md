# Agent SOC Intelligent

An AI-assisted Security Operations Center console built on the CIC-IDS2017 dataset.
Network flows are scored by a trained classifier, turned into alerts, correlated
into prioritised incidents, explained by an evidence-grounded AI analyst, and
exported as PDF reports. A human analyst stays in control: the AI never changes
severity and never executes an action, and every step is written to an audit log.

![CI](https://github.com/nisrineamroug/AGENT-SOC-INTELLIGENT/actions/workflows/ci.yml/badge.svg)

## Quick start (one command)

Requires Docker only.

```bash
git clone https://github.com/nisrineamroug/AGENT-SOC-INTELLIGENT.git
cd AGENT-SOC-INTELLIGENT
docker compose up --build
```

Open **http://localhost:8000**. On first start the app processes a held-out week of
real CIC-IDS2017 traffic (4,508 flows the model never saw in training), so every
page has data straight away. API documentation is at **http://localhost:8000/docs**.

To enable the LLM analyst, copy `.env.example` to `.env` and set `GROQ_API_KEY`
(free key from console.groq.com), then restart. Without a key the app runs in its
degraded mode with the rule-based analyst; everything else works the same.

### Without Docker (development)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
uvicorn backend.app:app --reload
```

## What the app does

| Page | Purpose |
|---|---|
| **Overview** | Flows analysed, benign vs malicious, incidents by severity, attack distribution, alerts per hour, top attacking sources, highest-priority incidents |
| **Live detection** | Replays held-out traffic batch by batch through the whole pipeline (incidents appear live), or scores an uploaded CICFlowMeter CSV; measures accuracy when the file has labels |
| **Alerts** | Searchable, filterable, paginated table; per-alert class probabilities and original source fields; CSV/JSON export |
| **Incidents** | Incidents sorted by priority; investigation view with evidence, status workflow and the **AI analyst** |
| **AI analyst** (in each incident) | What happened, why it is suspicious, evidence, engine severity, impact, investigation steps, MITRE ATT&CK mapping, recommended actions to **approve or reject**, data gaps, guardrail report |
| **Model & evaluation** | Success criteria vs targets, confusion matrix, error analysis, per-class metrics, feature importance, unseen-day stress test, **"draw 3 random test cases"** live |
| **Reports** | PDF / JSON report per incident |
| **Audit log** | Every detection run, AI analysis, action decision, status change and report |

## Architecture

```mermaid
flowchart LR
    subgraph Input
        A[CIC-IDS2017 flows<br/>CSV upload or replay]
    end
    subgraph Detection["detection/"]
        B[predict.py<br/>XGBoost pipeline]
    end
    subgraph Engine["incident_engine/"]
        C[validation → correlation<br/>→ severity → priority]
    end
    subgraph AI["ai_analyst/"]
        D[evidence builder]
        E[Groq LLM<br/>gpt-oss-120b]
        F[rule-based fallback<br/>+ playbooks]
        G[guardrails<br/>IP check · severity lock<br/>injection flags]
        H[report_generator<br/>PDF / JSON]
    end
    subgraph Backend["backend/ (FastAPI)"]
        I[(SQLite<br/>alerts · incidents · analyses<br/>reviews · audit log)]
    end
    J[Web console<br/>dashboard/static]
    A --> B -->|alerts contract| C -->|incidents contract| I
    I --> D --> E --> G
    D --> F --> G
    G --> I
    I --> H
    I <--> J
    J -->|approve / reject| I
```

Module contracts live in `contracts/alert_schema.json` and
`contracts/incident_schema.json`; every alert and incident is validated against them.

### Path of one request

1. The analyst drops a CSV on **Live detection**. `POST /flows/predict` checks the extension, size and row count, then parses it.
2. `detection.predict.predict_alerts` takes the 77 model features. The saved pipeline imputes and scales them, and XGBoost predicts a class and its probabilities. Each row becomes a contract alert that keeps the original IPs, ports, timestamp and dataset label.
3. `IncidentEngine.process` validates each alert against the schema, separates benign from malicious, groups malicious alerts by (source, destination, type) within a 5-minute window, then assigns rule-based severity and a 0–100 priority.
4. Alerts and incidents are stored in SQLite, and the run is written to the audit log.
5. On an incident, **Analyse** (`POST /analyze/{id}`) builds an evidence summary from the stored alerts only and sends it to Groq. The answer is checked by the guardrails and stored. Each recommended action stays *Pending review* until an analyst approves or rejects it. Nothing is executed.
6. `GET /reports/{id}` renders the PDF from the stored incident, alerts, analysis and decisions.

## Measured results

Data: CIC-IDS2017 *GeneratedLabelledFlows* (8 CSV files, 2.83 M flows; 288,602 fully
empty padding rows at the end of the Thursday WebAttacks file are dropped). Classes
are capped at 40,000 flows each, and exact duplicates are removed.

**Split.** Inside each capture day and each class, the earliest 80% of flows train
the model and the latest 20% test it, with validation carved out of the training
part the same way. Every test flow happens after the training flows of its class.
The model is chosen on **validation** macro F1, never on the test set.

| Model (validation macro F1) | Baseline (most frequent) | Random Forest | **XGBoost** |
|---|---|---|---|
| | 0.064 | 0.911 | **0.975** |

**Test split (27,607 flows), XGBoost:** accuracy **97.4%**, macro F1 **0.966**, weighted F1 0.973.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| Benign | 0.931 | 0.999 | 0.963 | 8,001 |
| Brute Force | 1.000 | 0.997 | 0.999 | 2,767 |
| DoS/DDoS | 0.999 | 0.919 | 0.957 | 8,001 |
| Port Scan | 0.988 | 0.998 | 0.993 | 8,000 |
| Botnet | 0.987 | 0.952 | 0.969 | 394 |
| Web Attack | 0.947 | 0.943 | 0.945 | 436 |
| Infiltration | 1.000 | 0.875 | 0.933 | 8 |

**Held-out raw traffic (4,508 flows shipped in `data/demo/`):** these are raw flows
from after the training cut-off, with any flow identical to a training flow
removed. Accuracy **98.2%**, attack detection rate **96.7%**, false-alarm rate **0.04%**.

| Success criterion | Target | Measured | |
|---|---|---|---|
| Macro F1, chronological test split | ≥ 0.90 | 0.966 | met |
| Attack detection rate, held-out traffic | ≥ 95% | 96.7% | met |
| False alarm rate, held-out benign flows | ≤ 2% | 0.04% | met |

**Progression.** The first model held out *whole capture days* and the 10k-per-class
sample: 23.2% accuracy and 0.142 macro F1. Switching to the per-class chronological
split and the 40k cap raised this to 97.4% and 0.966.

**Typical errors** (held-out traffic): DoS flows predicted Benign (30 of 500, mostly
slow-rate DoS whose flows look like idle connections); Web Attack predicted Benign
(18 of 300, since short HTTP requests resemble normal browsing); Botnet predicted
Benign (13 of 300, as periodic check-ins look like normal polling).

**Stress test, unseen attack families** (`python -m detection.train_model --split-strategy capture_day`):
each CIC-IDS2017 attack family appears on one day only, so holding out whole days
tests attacks the model never saw. Result: 15.8% accuracy, 0.182 macro F1.
A supervised classifier does not detect unknown attack families (see Limits).

Evaluation files: `models/evaluation.json`, `models/evaluation_unseen_days.json`.

## Guardrails (all tested in `ai_analyst/test_llm_analyst.py` and `tests/test_integration.py`)

| Risk | Mitigation in code |
|---|---|
| LLM invents IPs or events | The prompt holds only stored evidence. Every IPv4 in the answer must appear in the incident's alerts; others are replaced with `[unverified IP removed]` and reported |
| LLM overrides severity or priority | Severity and priority are always copied from the incident engine; any LLM attempt is ignored and flagged |
| Prompt injection via uploaded traffic | Text fields are scanned for instruction patterns and flagged; non-IP values in IP fields are masked before reaching the LLM |
| Malformed answer, API outage, missing key | The answer must match a strict format; any failure falls back to the rule-based analyst, and the reason is stored |
| Autonomous action | Actions are suggestions with status *Pending review*. An analyst approves or rejects each one and the decision is logged with `executed: false`. Nothing is ever run |
| Cost / abuse | Analyses are cached; re-analysis has a per-incident cooldown; upload size and row limits; strict ID validation |
| XSS from data | The UI escapes every API value before rendering |
| Secrets | The key is read from the environment / `.env` (git-ignored); never stored in code |

## API

| Method | Path | Description |
|---|---|---|
| GET | `/alerts` | Alerts with filters `prediction`, `attack_type`, `search`, `min_confidence`, pagination |
| GET | `/incidents` | Incidents with filters `severity`, `status`, `attack_type`; sorted by priority |
| GET | `/incidents/{id}` | Incident, its alerts, latest analysis and action reviews |
| POST | `/analyze/{id}` | Run (or return cached) AI analysis; `?refresh=true` to regenerate |
| GET | `/reports/{id}` | Report, `?format=pdf` (default) or `json` |
| PATCH | `/incidents/{id}/status` | Open / Investigating / Resolved / Closed |
| POST | `/incidents/{id}/actions/{action_id}` | Approve or reject a recommended action |
| POST | `/flows/predict` | Upload a CSV of flows → alerts → incidents |
| POST | `/alerts` | Ingest contract alerts directly |
| POST | `/demo/replay` | Process the next batch of held-out traffic |
| POST | `/demo/reset` | Clear alerts, incidents and analyses (the audit log is kept) |
| GET | `/demo/sample.csv` | Random held-out flows to try the upload |
| GET | `/model` | Evaluation reports, confusion matrix, feature importance |
| POST | `/model/test-cases` | Score N random held-out flows (not stored) |
| GET | `/summary`, `/health`, `/audit` | Dashboard statistics, health check, audit log |

Interactive documentation: `/docs`.

## Reproduce the model

The trained model ships in `models/`. To rebuild it from the raw dataset:

1. Request **GeneratedLabelledFlows.zip** from the [CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html) and extract it under `data/raw/cicids2017/` (git-ignored).
2. Run:

```powershell
python -m detection.preprocessing data/raw/cicids2017/TrafficLabelling/*.csv --max-rows-per-class 40000
python -m detection.train_model                       # per-class chronological split -> models/best_model.pkl
python -m detection.train_model --split-strategy capture_day --model outputs/unseen.pkl `
       --report models/evaluation_unseen_days.json    # stress test
python -m scripts.build_demo_dataset data/raw/cicids2017/TrafficLabelling/*.csv
```

## Tests

```powershell
python -m pytest --cov=ai_analyst --cov=backend --cov=detection --cov=incident_engine
```

73 tests, 87% line coverage: unit tests per module, guardrail tests with a fake LLM,
API tests, and end-to-end tests (`tests/test_integration.py`) running the real model
on real held-out benign and malicious flows through to the PDF. CI runs the tests and
builds and health-checks the Docker image on every push.

## Deployment

The image is self-contained (model, held-out traffic, UI) and listens on `$PORT`, so it
runs unchanged on any container host:

- **Render:** New Web Service → this repo → runtime Docker. Add `GROQ_API_KEY` as a secret environment variable.
- **Hugging Face Spaces:** Docker Space, set `PORT=7860` and the `GROQ_API_KEY` secret.
- **Any VM:** `docker compose up -d --build`.

The SQLite database lives in the container (a volume in docker-compose). On a fresh
host the app seeds itself with the held-out week.

## Limits

1. **Unknown attacks are not detected.** This is a supervised classifier: on attack families absent from training, accuracy falls to 15.8%. Priority fix: add an anomaly detector (e.g. an Isolation Forest on benign traffic) beside the classifier.
2. **Benchmark data, not production traffic.** CIC-IDS2017 is a 2017 lab capture; class proportions are capped and flows of one attack campaign are similar, so test scores are optimistic for real networks. Retraining on local traffic is required.
3. **Infiltration** has only 36 examples in the whole dataset, so its metrics rest on 8 test flows and are not reliable.
4. **Flow statistics only.** There are no payloads or host logs, so the analyst cannot confirm whether an attack succeeded, and it says so in every analysis.
5. **Correlation key** is (source, destination, type) within 5 minutes; a distributed attack from many sources makes several incidents.
6. **Single-node SQLite** and no authentication: fine for a demo, not for a multi-user SOC. Next steps: user accounts for analysts, PostgreSQL.

## Project structure

```text
ai_analyst/        LLM analyst, playbooks, guardrails, PDF reports
backend/           FastAPI app, service layer, SQLite store
dashboard/static/  Web console (HTML/CSS/JS, no build step)
detection/         Preprocessing, training, evaluation, prediction
incident_engine/   Validation, correlation, severity, prioritisation
contracts/         Alert and incident JSON schemas
models/            Trained pipeline + evaluation reports
data/demo/         Held-out CIC-IDS2017 flows used by the demo
scripts/           Demo dataset builder
tests/             Contract and end-to-end integration tests
```

## Team

Nisrine Amroug, Khadija Jouichat, Lina Moussaoui (5IAD G1).
Dataset: Sharafaldin, Lashkari, Ghorbani, *Toward Generating a New Intrusion Detection
Dataset and Intrusion Traffic Characterization*, ICISSP 2018.
