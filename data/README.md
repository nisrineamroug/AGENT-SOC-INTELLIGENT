# CIC-IDS2017 data area

Lina owns this data area.

## Layout

```text
data/
  raw/cicids2017/       # Original GeneratedLabelledFlows CSV files
  processed/            # Generated, ignored outputs
  README.md
```

Do not commit `data/raw/` or `data/processed/`. Download the
`GeneratedLabelledFlows.zip` archive described in `DATASET_GUIDE.md` and
unzip it into `data/raw/cicids2017/`.

## Run Step 1

From the repository root, with Python 3.11 and the environment activated:

```powershell
python -m detection.preprocessing `
  data/raw/cicids2017/*.csv `
  --output-dir data/processed `
  --pipeline models/preprocessing_pipeline.pkl `
  --max-rows-per-class 10000
```

The command intentionally limits each canonical class to 10,000 rows. Rare
classes are retained without a limit other than their actual number of rows.
Use `--max-rows-per-class 0` to retain every row. The resulting
`preprocessing_report.json` explicitly records the class counts and every
feature/prerequisite that was removed.

## Outputs

- `cicids2017_clean.csv.gz`: cleaned and sampled combined dataset
- `model_features.csv.gz`: numeric model feature table
- `model_labels.csv`: canonical attack labels
- `preprocessing_report.json`: row counts, dropped features, and class counts
- `models/preprocessing_pipeline.pkl`: fitted median imputer and scaler with
  the exact model feature column list
