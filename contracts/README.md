# Shared contracts

These JSON Schemas are the source of truth for module-to-module payloads. JSON field names use `snake_case`, and timestamps use ISO 8601 date-time strings in UTC. Producers must validate before handing data to the next module; consumers must reject invalid payloads with a meaningful error.

## Alert

[`alert_schema.json`](alert_schema.json) is produced by Lina's detection module and consumed by Khadija's incident engine. The required fields are the agreed minimum: `alert_id`, `timestamp`, `source_ip`, `destination_ip`, `attack_type`, `prediction`, and `confidence`.

The optional provenance objects have distinct meanings:

- `source_fields`: original dataset or event values.
- `preprocessing`: values or transformations produced before inference.
- `model_output`: additional model-produced values.
- The core identifier and timestamp are application-generated. Do not present them as original dataset values.

`confidence` is a number from 0 to 1. The schema deliberately leaves the exact attack-label vocabulary open until the detection owner documents the canonical labels.

## Incident

[`incident_schema.json`](incident_schema.json) is produced by Khadija's incident engine and consumed by Nisrine's backend and dashboard. `alert_ids` must be a non-empty, unique list. `severity` is one of `Critical`, `High`, `Medium`, or `Low`; `status` is one of `Open`, `Investigating`, `Resolved`, or `Closed`; and `priority_score` is an integer from 0 to 100.

The incident engine owns severity and priority assignment. The backend and AI analyst may explain those values using evidence but must not silently recalculate them. `created_at` and `updated_at` are optional until persistence requirements are agreed.

## Change protocol

Do not add, remove, rename, or reinterpret a shared field in isolation. Propose the current format, proposed format, reason, affected modules, and required updates to the other owners. Update both the schema and this document only after agreement, then add or update validation tests.

