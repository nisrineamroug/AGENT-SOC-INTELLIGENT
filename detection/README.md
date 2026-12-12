# Lina detection preprocessing

This directory implements Lina's data-preparation stage. It combines CIC-IDS2017
flows, normalizes labels and timestamps, removes duplicate and answer-leaking
columns, cleans infinite and missing values, and saves a reusable preprocessing
pipeline.

## Run

```powershell
python -m detection.preprocessing `
  data/raw/cicids2017/*.csv `
  --output-dir data/processed `
  --pipeline models/preprocessing_pipeline.pkl
```

## Canonical classes

The raw labels are mapped to:

- Benign
- Brute Force
- DoS/DDoS
- Web Attack
- Port Scan
- Botnet
- Infiltration
- Unknown (kept in the report for review and never silently relabeled)

The full raw label-to-canonical mapping is implemented in
`detection/preprocessing.py`.

## Cleaning behavior

- column names are stripped
- `Infinity` and `-Infinity` become missing values
- duplicate full rows are removed
- missing or non-numeric feature columns are handled explicitly
- median imputation and standard scaling are fitted and saved
- Label, IP addresses, and timestamps are not model features
- no synthetic or hardcoded predictions are created

The timestamp is interpreted in the CIC capture timezone as a fixed UTC-3
offset and converted to UTC ISO 8601. This fixed offset documents the dataset
timezone consistently for Step 1 and should be rechecked against the source
files before future production use.

## Exploratory analysis

After preprocessing:

```powershell
python -m detection.explore
```

This writes `eda_report.json` and HTML charts to `outputs/eda/`. The outputs
cover benign versus malicious traffic, canonical attack distributions and class
imbalance, relative feature separation, and the numeric feature correlation
matrix.

Open `notebooks/eda.ipynb` in VS Code or Jupyter with Python 3.11. It executes
the same reusable EDA function as the command-line entry point.

## Model training

After preprocessing:

```powershell
python -m detection.train_model
```

The command compares a most-frequent baseline, balanced Random Forest, and
XGBoost when that optional package is available. It prefers a chronological
capture-date split and uses a documented stratified fallback only when valid
timestamps are unavailable or a timestamp split would exclude a class.

It writes:

- `models/best_model.pkl`
- `outputs/training/evaluation.json`
- `outputs/training/confusion_matrix.csv`
- `outputs/training/sample_predictions.csv`

The evaluation report includes accuracy, macro and weighted F1, per-class
precision/recall/F1/support, false-positive counts and rates, and confusion
matrices. Candidate models are selected using validation weighted F1, with
macro recall as the tie-breaker. The selected model is then refit on the
development data and scored once on a separate chronological test split. Small
or unreliable classes are explicitly reported; they are not silently removed.

Open `notebooks/model_training.ipynb` for the same workflow as a notebook.

## Model evaluation

After training:

```powershell
python -m detection.evaluate_model
```

This reconstructs the chronological held-out test split, loads the saved model,
and writes a detailed report including:

- overall accuracy, macro precision, macro recall, macro F1, and weighted F1 ;
- per-class precision, recall, F1, support, and false-positive rate ;
- the labeled confusion matrix ;
- results by capture day ;
- explicit identification of rare or poorly distinguished classes.

Thresholds for class reliability are configurable on the command line:

```powershell
python -m detection.evaluate_model --f1-threshold 0.50 --support-threshold 100
```

The reports are written to `outputs/evaluation/`. Accuracy is not the sole
selection criterion: weighted F1 determines the model choice and macro recall
breaks ties.

## Tests

```powershell
python -m pytest detection/test_preprocessing.py detection/test_explore.py detection/test_train_model.py detection/test_predict.py tests/test_contract_schemas.py
```

## Prediction and alert generation

After training and preprocessing:

```powershell
python -m detection.predict data/raw/cicids2017/TrafficLabelling/*.csv --limit 100
```

This command generates contract-compatible alerts in
`outputs/alerts/sample_alerts.json` and reports records with missing provenance
in `outputs/alerts/rejected_records.json`. It never invents IP addresses or
timestamps and explicitly rejects a record when required provenance is absent.
