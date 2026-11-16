# Agent SOC Intelligent

Agent SOC Intelligent is a collaborative security-operations platform that turns network-traffic detections into correlated, prioritized incidents and evidence-based analyst explanations. It is intended for SOC analysts and security teams who need a consistent view of alerts, incidents, priorities, and supporting evidence.

The project is currently at the shared-foundation stage. The module directories exist, but their implementations have not yet been added.

## Architecture

```text
CIC-IDS2017
    -> data preparation and preprocessing
    -> ML intrusion detection (`detection/`, `models/`)
    -> standardized alerts (`contracts/alert_schema.json`)
    -> incident correlation (`incident_engine/`)
    -> severity and prioritization
    -> AI analyst (evidence-based explanation)
    -> backend API and dashboard/reports
```

| Module | Receives | Produces |
| --- | --- | --- |
| `data/`, `notebooks/` | CIC-IDS2017 data and agreed local data paths | Cleaned, documented input data and reproducible analysis |
| `detection/`, `models/` | Preprocessed traffic features | ML predictions and alerts validated against the alert contract |
| `incident_engine/` | Standardized alerts | Correlated incidents validated against the incident contract |
| `backend/` | Alerts, incidents, configuration, and analyst requests | API responses, evidence-based analysis, and reports |
| `dashboard/` | Backend responses | SOC views for alerts, incidents, priorities, and analysis |

The exact callable interfaces between modules are pending until their owners implement them. JSON payloads must follow the shared contracts; agents must not invent alternate schemas.

## Ownership

| Owner | Owns | Must not independently edit |
| --- | --- | --- |
| Lina | `data/`, `detection/`, `notebooks/`, `models/` | Khadija's or Nisrine's modules |
| Khadija | `incident_engine/` | Lina's or Nisrine's modules |
| Nisrine | `backend/`, `dashboard/` | Lina's or Khadija's modules |
| Shared coordination | `contracts/`, `tests/`, configuration, and documentation | Changes require communication and agreement |

Agents may read and import another owner's code. If a change is needed outside the assigned area, report the file, problem, impact, and proposed change to its owner and wait for approval.

## Technology and dependencies

Python 3.11 is the shared target. Dependencies are grouped in `requirements.txt`:

- Data and ML: `pandas`, `numpy`, `scikit-learn`, `xgboost`, `joblib`
- API and validation: `fastapi`, `uvicorn`, `pydantic`, `httpx`
- Dashboard and visualization: `streamlit`, `plotly`
- AI analyst and configuration: `openai`, `python-dotenv`
- Testing and contract checks: `pytest`, `jsonschema`

XGBoost is used only when the detection implementation selects it; the other ML libraries do not require it. OpenAI is used only by the analyst integration and requires explicit configuration. `httpx` supports API testing and FastAPI's test client.

## Setup

### Install Python 3.11

Use Python **3.11.x** for this project. Check an existing installation first:

```bash
python --version
```

On Windows, install Python 3.11 from [python.org](https://www.python.org/downloads/release/python-3119/). During installation, enable **Add python.exe to PATH**. The Python Launcher can verify the exact version:

```powershell
py -3.11 --version
```

On macOS with Homebrew:

```bash
brew install python@3.11
python3.11 --version
```

On Debian/Ubuntu Linux:

```bash
sudo apt update
sudo apt install python3.11 python3.11-venv
python3.11 --version
```

If the version command does not report `3.11.x`, do not create the project environment yet. Install Python 3.11 or use the version-specific command shown below.

### Clone and create an environment

```bash
git clone <repository-url>
cd AGENT-SOC-INTELLIGENT
```

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
```

Windows Command Prompt:

```bat
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
python --version
```

macOS/Linux:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python --version
```

The final version check must print `Python 3.11.x`. If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Then activate the environment again.

Install the shared dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Get the dataset

The CIC-IDS2017 files are not stored in the repository. [DATASET_GUIDE.md](DATASET_GUIDE.md) lists exactly which archive to download and where to unzip it.

Copy `.env.example` to `.env` and fill in only the values required for local work. `.env` is ignored by Git. Never commit credentials.

### Run checks

```bash
python -m pytest
```

The repository currently contains contract checks only. Module-specific commands are pending their implementations:

- Backend: pending `backend/` implementation and its documented entry point.
- Dashboard: pending `dashboard/` implementation and its documented entry point.
- Detection, incident engine, and notebooks: pending each owner's implementation instructions.

## Communication interfaces

### Lina -> Khadija

The detection module emits one alert payload per detected event, validated by [`contracts/alert_schema.json`](contracts/alert_schema.json). `source_fields` and `preprocessing` preserve provenance; `model_output` contains model-produced values; `alert_id` and `timestamp` are application-generated. The incident engine must consume the contract rather than model-specific fields.

### Khadija -> Nisrine

The incident engine emits incident payloads validated by [`contracts/incident_schema.json`](contracts/incident_schema.json). Severity and priority are assigned by the incident engine. The backend may explain those assignments but must not silently replace them.

### Nisrine -> users

The backend exposes alerts and incidents, and the dashboard displays them. The AI analyst must cite the available alert/incident evidence, distinguish observed facts from hypotheses, and distinguish recommendations from actions taken. No autonomous blocking or other destructive action is permitted without explicit authorization.

## Development workflow

1. Keep `main` stable; never develop directly on it.
2. Pull the latest `main` before creating or updating a feature branch.
3. Use focused branches such as `feature/lina-ml-detection`, `feature/khadija-incident-engine`, `feature/nisrine-backend`, or `feature/nisrine-dashboard`.
4. Make small commits using prefixes such as `feat:`, `fix:`, `docs:`, and `test:`.
5. Open a pull request, describe contracts and tests, and request review before merging.
6. Resolve conflicts with the owner of the affected file. Do not force-push shared branches.

## Troubleshooting

- **Import or version errors:** activate `.venv`, confirm `python --version` is 3.11, and reinstall with `python -m pip install -r requirements.txt`.
- **Contract validation failures:** run `python -m pytest` and compare the payload with the relevant contract README and schema.
- **Missing environment values:** compare `.env` with `.env.example`; do not add secrets to source files.
- **Dataset or model path failures:** use repository-relative paths or configuration values; do not hardcode a developer's machine path.
- **Integration conflicts:** check the contract first, then contact the owning developer before changing a shared field.
- **AI explanation concerns:** verify every claim against the supplied evidence and label hypotheses and recommendations explicitly.

## Development status

### Completed

- Shared repository documentation and ownership rules.
- Initial alert and incident JSON Schema contracts.
- Environment and Git ignore templates.
- Contract validation test.

### In progress

- None recorded; module owners should update this section in their handoff.

### Pending integrations

- Detection implementation and alert producer.
- Incident correlation, severity, and prioritization.
- Backend API and AI analyst.
- Dashboard and report views.
- End-to-end integration tests.

### Known issues and next milestones

No implementation defects are known because application modules are not yet present. Next milestones are to implement each owned module, document its independent run command, add tests, and then add an end-to-end contract integration test.

## Agent onboarding

Before starting, each agent must read `README.md`, `DEVELOPMENT_GUIDELINES.md`, `TEAM_WORKFLOW.md`, and the relevant contract files. It must inspect the current tree, confirm ownership, and record dependencies and blockers. On completion, it must provide the handoff report described in `TEAM_WORKFLOW.md`.
