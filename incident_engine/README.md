# Incident Engine

The incident engine is Khadija's plain-Python alert processing module. It validates alerts against `contracts/alert_schema.json`, separates benign and malicious predictions, correlates malicious alerts, assigns severity and priority, and validates incidents against `contracts/incident_schema.json`.

## Dependencies

Use the repository environment and Python 3.11:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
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
- correlated alert count
- alerts per minute

One isolated alert does not receive a High or Critical severity solely because its confidence is 0.95 or higher.

Default confidence/count/frequency thresholds:

| Rule | Threshold |
|---|---:|
| Critical | at least 40 alerts, average confidence >= 0.95, and frequency >= 2.0/minute |
| High | at least 10 alerts, average confidence >= 0.85, and frequency >= 1.0/minute |
| Medium | at least 3 alerts and average confidence >= 0.70, or at least 2 alerts at >= 0.25/minute |
| Low | none of the above |

Frequency uses the alert span, but identical timestamps are never observed over zero minutes. `min_frequency_observation_minutes` is the configurable minimum observation period and defaults to `1.0`. Ten alerts at an identical timestamp therefore calculate as 10 alerts/minute; setting the minimum period to `0.5` calculates as 20 alerts/minute, while `2.0` calculates as 5 alerts/minute.

Attack category mappings are configurable and matched case-insensitively after trimming/collapsing whitespace. Default severity mappings are Brute Force = Medium, DoS/DDoS = Critical, Web Attack = High, Port Scan = Medium, Botnet = High, and Infiltration = Critical. These category mappings act as corroborated category rules, not an automatic one-alert Critical or High shortcut.

Each severity explanation includes the observed count, maximum/average confidence, frequency, and a `Triggered rules` section naming the rule or fallback that produced the result.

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
- alert count: up to 15 points, reaching full weight at 20 correlated alerts
- attack category: configurable per attack type
- confidence: up to 15 points, based on average confidence
- timing: up to 10 points, decreasing with cluster span across the configured time window

Default category priority weights are Brute Force = 12, DoS/DDoS = 20, Web Attack = 17, Port Scan = 7, Botnet = 17, and Infiltration = 20. Category matching uses trimmed, case-folded, whitespace-normalized labels.

A single alert receives zero timing points. Only clusters containing at least two alerts can earn timing points.

The default maximum priority is exactly 100: severity 40 + alert count 15 + category 20 + confidence 15 + timing 10. Default category priority weights are rescaled to Brute Force 12, DoS/DDoS 20, Web Attack 17, Port Scan 7, Botnet 17, and Infiltration 20.

Ongoing incidents remain open and are keyed by `(source_ip, destination_ip, attack_type)`. Alerts within the configured time window extend the existing incident using the same incident ID, appended unique alert IDs, recalculated severity/priority, and updated `created_at`/`updated_at` timestamps. Repeated alert IDs are ignored and can never appear in two incidents.

Incident descriptions include the severity engine's `Triggered rules` text, in addition to the activity summary. Both `created_at` and `updated_at` are derived from the earliest and latest timestamps of assigned alerts, respectively.

The formula is implemented in `prioritization.py` and all thresholds and weights are parameters of `EngineConfig`.

No attack label list is assumed or hardcoded. Category severity and category priority mappings are optional configuration.

## Sample data

`sample_alerts.json` contains clearly labeled mock alerts. `sample_incidents.json` contains corresponding mock incident output. These examples use reserved documentation IP addresses and are not Lina's real detection output.

## Assumptions and limitations

- Benign prediction labels are configurable through `EngineConfig.benign_prediction_labels`. The defaults are `Benign` and `Normal`, matched case-insensitively.
- Offsetless timestamps are accepted and treated as UTC by default through `EngineConfig.assume_naive_timestamps_as_utc`. Set it to `False` to reject timestamps without a UTC offset.
- Every other valid prediction is treated as malicious because the detection module owns prediction semantics and canonical attack labels are not yet agreed.
- Invalid alerts are reported and skipped.
- Malformed timestamps and offsetless timestamps with UTC assumption disabled are returned as validation errors and never raise from `validate_alert`.
- The in-memory known-alert set prevents duplicate incidents for alerts already processed by the same engine instance. Multi-process persistence must be added later.
