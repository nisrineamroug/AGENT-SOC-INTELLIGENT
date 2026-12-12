# CIC-IDS2017 data

The project uses the labeled flow CSVs from the official CIC-IDS2017 dataset.
Request the files from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html)
and cite the dataset paper described in `DATASET_GUIDE.md`.

Use **GeneratedLabelledFlows.zip** because the alert pipeline needs original
source/destination IP addresses and timestamps. Do not use the stripped
machine-learning-only archive or the much larger raw packet captures for this
flow-based project.

Extract the archive locally:

```text
data/
  raw/
    cicids2017/
      TrafficLabelling/
        *.csv
  processed/              # Generated, ignored outputs
```

Prepare data from the repository root:

```powershell
python -m detection.preprocessing `
  data/raw/cicids2017/TrafficLabelling/*.csv `
  --output-dir data/processed `
  --pipeline models/preprocessing_pipeline.pkl `
  --max-rows-per-class 10000
```

The default class limit preserves small/rare classes while reducing large
classes. Processing is chunked to keep memory bounded, and exact duplicate
detection uses a temporary SQLite index. The preprocessing report records the
resulting counts and removed columns. Review that report and the input files
before training.

Do not commit `data/raw/`, `data/processed/`, or any real traffic records.
Use only authorized data for demonstrations. Treat the original network
addresses and traffic metadata as sensitive, even when they come from a
research dataset.
