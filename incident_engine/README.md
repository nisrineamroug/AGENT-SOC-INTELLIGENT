# Incident Engine

The incident engine is Khadija's plain-Python alert processing module. It validates alerts against `contracts/alert_schema.json`, separates benign and malicious predictions, correlates malicious alerts, assigns severity and priority, and validates incidents against `contracts/incident_schema.json`.

## Dependencies

Use the repository environment and Python 3.11:

```powershell
py -3.11 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
```

The implementation uses `jsonschema` and the standard library. It does not use ML or an LLM.

## Run and test

```powershell
python -m pytest incident_engine/test_incident_engine.py
python -m pytest
```

## Input and output

Input: a list of payloads conforming to `contracts/alert_schema.json`.

Output: `process(alerts)` returns:

1. incidents conforming to `contracts/incident_schema.json`
2. benign alert payloads
3. human-readable validation errors

## Correlation rules

Alerts are grouped only when all of these match:

- source IP
- destination IP
- attack type
- configured time window

The time window is sliding: an alert joins a cluster if it is within `time_window_minutes` of that cluster's newest alert. Different IPs, attack types, or timestamps remain separate.

## Severity rules

Severity starts at `Low` and is raised deterministically from:

- configured category-to-severity mappings
- average confidence
- maximum confidence
- correlated alert count

Default confidence/count thresholds are:

| Rule | Threshold |
|---|---:|
| Critical | at least 40 alerts and average confidence >= 0.95 |
| High | at least 10 alerts and average confidence >= 0.85, maximum confidence >= 0.95, or Critical category mapping |
| Medium | at least 3 alerts, average confidence >= 0.70, or Medium/High category mapping |
| Low | none of the above |

A configured Critical category mapping produces Critical. A configured High category mapping produces High.

## Priority formula

The priority is a configurable weighted sum clamped to 0-100:

```text
severity points
+ alert-count points
+ attack-category points
+ average-confidence points
+ timing points
```

Defaults:

- severity: Critical 40, High 30, Medium 20, Low 10
- alert count: up to 20 points, reaching full weight at 20 correlated alerts
- attack category: configured mapping per attack type, default 0
- confidence: up to 20 points, based on average confidence
- timing: up to 10 points, decreasing with cluster span across the configured time window

The formula is implemented in `prioritization.py` and all thresholds and weights are parameters of `EngineConfig`.

No attack label list is assumed or hardcoded. Category severity and category priority mappings are optional configuration.

## Sample data

`sample_alerts.json` contains clearly labeled mock alerts. `sample_incidents.json` contains corresponding mock incident output. These examples use reserved documentation IP addresses and are not Lina's real detection output.

## Assumptions and limitations

- Benign prediction labels are configurable through `EngineConfig.benign_prediction_labels`. The defaults are `Benign` and `Normal`, matched case-insensitively.
- Offsetless timestamps are accepted and treated as UTC by default through `EngineConfig.assume_naive_timestamps_as_utc`. Set it to `False` to reject timestamps without a UTC offset.
- Every other valid prediction is treated as malicious because the detection module owns prediction semantics and canonical attack labels are not yet agreed.
- Invalid alerts are reported and skipped.
- The in-memory known-alert set prevents duplicate incidents for alerts already processed by the same engine instance. Multi-process persistence must be added later.
