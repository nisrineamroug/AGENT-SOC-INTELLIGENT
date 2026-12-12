"""Application services that connect detection, incidents, the AI analyst and storage."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
from dotenv import load_dotenv

from ai_analyst.llm_analyst import AnalystConfig, analyze_incident
from ai_analyst.report_generator import build_report, render_pdf
from backend.database import IncidentStore
from detection.preprocessing import normalize_column_names, normalize_label
from detection.predict import load_artifacts, predict_alerts, utc_timestamp
from incident_engine.incident_engine import IncidentEngine

ROOT = Path(__file__).resolve().parents[1]
CLASS_ORDER = ["Benign", "Botnet", "Brute Force", "DoS/DDoS", "Infiltration", "Port Scan", "Web Attack"]
KEY_FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Flow Bytes/s", "Flow Packets/s",
    "Fwd Packet Length Mean", "Init_Win_bytes_forward",
]


def _configured_path(value: str | None, default: Path, root: Path) -> Path:
    path = Path(value) if value else default
    return path if path.is_absolute() else root / path


@dataclass(frozen=True)
class Settings:
    database_path: Path
    model_path: Path
    preprocessing_path: Path
    max_csv_rows: int = 5_000
    max_upload_bytes: int = 64 * 1024 * 1024
    demo_flows_path: Path = ROOT / "data" / "demo" / "heldout_flows.csv.gz"
    evaluation_path: Path = ROOT / "models" / "evaluation.json"
    unseen_days_evaluation_path: Path = ROOT / "models" / "evaluation_unseen_days.json"
    seed_demo_on_start: bool = False
    analysis_cooldown_seconds: float = 15.0
    analyst: AnalystConfig = field(default_factory=AnalystConfig)

    @classmethod
    def from_environment(cls) -> Settings:
        load_dotenv(ROOT / ".env")
        max_csv_rows = int(os.getenv("SOC_MAX_CSV_ROWS", "5000"))
        max_upload_bytes = int(os.getenv("SOC_MAX_UPLOAD_BYTES", str(64 * 1024 * 1024)))
        if max_csv_rows < 1:
            raise ValueError("SOC_MAX_CSV_ROWS must be at least 1.")
        if max_upload_bytes < 1:
            raise ValueError("SOC_MAX_UPLOAD_BYTES must be at least 1.")
        return cls(
            database_path=_configured_path(os.getenv("SOC_DATABASE_PATH"), Path("outputs") / "soc.sqlite3", ROOT),
            model_path=_configured_path(os.getenv("SOC_MODEL_PATH"), Path("models") / "best_model.pkl", ROOT),
            preprocessing_path=_configured_path(
                os.getenv("SOC_PREPROCESSING_PATH"), Path("models") / "preprocessing_pipeline.pkl", ROOT
            ),
            max_csv_rows=max_csv_rows,
            max_upload_bytes=max_upload_bytes,
            demo_flows_path=_configured_path(
                os.getenv("SOC_DEMO_FLOWS_PATH"), Path("data") / "demo" / "heldout_flows.csv.gz", ROOT
            ),
            seed_demo_on_start=os.getenv("SOC_SEED_DEMO", "true").strip().lower() in {"1", "true", "yes"},
            analysis_cooldown_seconds=float(os.getenv("SOC_ANALYSIS_COOLDOWN", "15")),
            analyst=AnalystConfig.from_environment(),
        )


class NotFoundError(LookupError):
    """Raised when an incident or action does not exist."""


def _clean_number(value: object) -> object:
    if isinstance(value, (np.floating, float)):
        number = float(value)
        if not np.isfinite(number):
            return None
        return int(number) if number.is_integer() else round(number, 4)
    if isinstance(value, np.integer):
        return int(value)
    return value


class SOCService:
    def __init__(
        self,
        settings: Settings,
        store: IncidentStore | None = None,
        engine: IncidentEngine | None = None,
    ) -> None:
        self.settings = settings
        self.store = store or IncidentStore(settings.database_path)
        self.engine = engine or IncidentEngine()
        self._initialized = False
        self._lock = threading.RLock()
        self._demo_frame: pd.DataFrame | None = None

    # ------------------------------------------------------------ lifecycle
    @property
    def model_ready(self) -> bool:
        return self.settings.model_path.is_file() and self.settings.preprocessing_path.is_file()

    @property
    def demo_ready(self) -> bool:
        return self.settings.demo_flows_path.is_file()

    def initialize(self) -> None:
        with self._lock:
            if self._initialized:
                return
            self.store.initialize()
            historical_alerts = self.store.all_alerts()
            if historical_alerts:
                incidents, _, errors = self.engine.process(historical_alerts)
                if errors:
                    raise RuntimeError("Stored alerts could not restore incident state: " + "; ".join(errors[:5]))
                self.store.commit_batch([], incidents)
            self._initialized = True
            if (
                self.settings.seed_demo_on_start
                and not historical_alerts
                and self.model_ready
                and self.demo_ready
                and self.store.get_meta("seeded") is None
            ):
                self.store.set_meta("seeded", "1")
                result = self.replay_next(len(self.demo_frame()), actor="system")
                self.store.audit(
                    "system", "demo.seed", None,
                    {"flows": result["processed"], "incidents": result["incident_count"]},
                )

    def reset(self, actor: str = "analyst") -> dict[str, object]:
        with self._lock:
            self.initialize()
            self.store.reset()
            self.store.set_meta("seeded", "1")
            self.engine = IncidentEngine()
            self.store.audit(actor, "workspace.reset", None, {"note": "Alerts, incidents and analyses cleared"})
        return {"status": "reset"}

    # ------------------------------------------------------------ ingestion
    def ingest_alerts(self, alerts: Sequence[Mapping[str, object]]) -> dict[str, object]:
        with self._lock:
            self.initialize()
            submitted_ids = [
                str(alert["alert_id"])
                for alert in alerts
                if isinstance(alert.get("alert_id"), str) and alert["alert_id"]
            ]
            existing_ids = self.store.existing_alert_ids(submitted_ids)
            new_alerts: list[Mapping[str, object]] = []
            errors: list[str] = []
            for alert in alerts:
                alert_id = alert.get("alert_id")
                if isinstance(alert_id, str) and alert_id in existing_ids:
                    errors.append(f"{alert_id}: alert was already processed")
                else:
                    new_alerts.append(alert)

            incidents, benign, engine_errors = self.engine.process(new_alerts)
            errors.extend(engine_errors)
            accepted_ids = {str(alert["alert_id"]) for alert in benign}
            for incident in incidents:
                accepted_ids.update(str(alert_id) for alert_id in incident["alert_ids"])
            accepted_alerts: list[Mapping[str, object]] = []
            stored_ids: set[str] = set()
            for alert in new_alerts:
                alert_id = alert.get("alert_id")
                if isinstance(alert_id, str) and alert_id in accepted_ids and alert_id not in stored_ids:
                    accepted_alerts.append(alert)
                    stored_ids.add(alert_id)
            incidents = self.store.commit_batch(accepted_alerts, incidents)
        return {
            "incidents": incidents,
            "benign_alerts": benign,
            "errors": errors,
            "accepted_alert_count": len(accepted_alerts),
        }

    def _require_model(self) -> None:
        if not self.model_ready:
            raise FileNotFoundError(
                "A trained model and preprocessing pipeline are required "
                "(models/best_model.pkl, models/preprocessing_pipeline.pkl). Run python -m detection.train_model."
            )

    def predict_flows(
        self,
        records: pd.DataFrame,
        source: str = "upload",
        actor: str = "analyst",
    ) -> dict[str, object]:
        self._require_model()
        if records.empty:
            raise ValueError("The uploaded CSV contains no traffic records.")
        if source == "upload" and len(records) > self.settings.max_csv_rows:
            raise ValueError(
                f"Upload contains {len(records)} rows; the limit is "
                f"{self.settings.max_csv_rows}. Split the CSV into smaller files."
            )
        with self._lock:
            self.initialize()
            start = self.store.max_alert_number() + 1
            alerts, rejected = predict_alerts(
                records,
                self.settings.model_path,
                self.settings.preprocessing_path,
                start_index=start,
            )
            result = self.ingest_alerts(alerts)
        result["rejected_records"] = rejected
        result["input_row_count"] = len(records)
        result["malicious_count"] = sum(alert["prediction"] != "Benign" for alert in alerts)
        result["benign_count"] = sum(alert["prediction"] == "Benign" for alert in alerts)
        result["incident_count"] = len(result["incidents"])
        result["evaluation"] = self.batch_evaluation(alerts)
        if source != "replay" or actor != "system":
            self.store.audit(
                actor, "detection.run", None,
                {
                    "source": source,
                    "rows": len(records),
                    "alerts": len(alerts),
                    "malicious": result["malicious_count"],
                    "incidents_touched": result["incident_count"],
                    "rejected": len(rejected),
                },
            )
        result.pop("benign_alerts", None)
        return result

    @staticmethod
    def batch_evaluation(alerts: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
        """Compare predictions with ground-truth labels when the input carried them."""
        pairs = []
        for alert in alerts:
            fields = alert.get("source_fields") or {}
            truth = next((value for key, value in fields.items() if str(key).strip().lower() == "label"), None)
            if truth is None or (isinstance(truth, float) and np.isnan(truth)):
                continue
            pairs.append((normalize_label(truth), str(alert["attack_type"])))
        if not pairs:
            return None
        truth = [pair[0] for pair in pairs]
        predicted = [pair[1] for pair in pairs]
        attacks = [t != "Benign" for t in truth]
        flagged = [p != "Benign" for p in predicted]
        detected = sum(a and f for a, f in zip(attacks, flagged))
        false_alarms = sum((not a) and f for a, f in zip(attacks, flagged))
        return {
            "labelled_rows": len(pairs),
            "accuracy": round(sum(t == p for t, p in pairs) / len(pairs), 4),
            "attack_detection_rate": round(detected / max(1, sum(attacks)), 4) if any(attacks) else None,
            "false_alarm_rate": round(false_alarms / max(1, len(attacks) - sum(attacks)), 4) if not all(attacks) else None,
            "confusion": pd.crosstab(pd.Series(truth, name="truth"), pd.Series(predicted, name="predicted"))
            .to_dict(orient="index"),
        }

    # ---------------------------------------------------------------- demo
    def demo_frame(self) -> pd.DataFrame:
        if self._demo_frame is None:
            if not self.demo_ready:
                raise FileNotFoundError(f"Demo traffic not found: {self.settings.demo_flows_path}")
            frame = pd.read_csv(self.settings.demo_flows_path, low_memory=False)
            self._demo_frame = normalize_column_names(frame)
        return self._demo_frame

    def replay_status(self) -> dict[str, object]:
        total = len(self.demo_frame()) if self.demo_ready else 0
        cursor = int(self.store.get_meta("replay_cursor", "0") or 0)
        return {"cursor": cursor, "total": total, "done": total > 0 and cursor >= total}

    def replay_next(self, batch_size: int = 200, actor: str = "analyst") -> dict[str, object]:
        self._require_model()
        frame = self.demo_frame()
        with self._lock:
            self.initialize()
            cursor = int(self.store.get_meta("replay_cursor", "0") or 0)
            if cursor >= len(frame):
                return {**self.replay_status(), "processed": 0, "incident_count": 0, "malicious_count": 0}
            batch = frame.iloc[cursor:cursor + batch_size]
            result = self.predict_flows(batch, source="replay", actor=actor)
            self.store.set_meta("replay_cursor", str(cursor + len(batch)))
        status = self.replay_status()
        first = utc_timestamp(batch.iloc[0].get("Timestamp")) if len(batch) else None
        last = utc_timestamp(batch.iloc[-1].get("Timestamp")) if len(batch) else None
        return {
            **status,
            "processed": len(batch),
            "window": {"from": first, "to": last},
            "malicious_count": result["malicious_count"],
            "incident_count": result["incident_count"],
            "evaluation": result["evaluation"],
            "errors": result["errors"][:20],
        }

    def random_test_cases(self, count: int = 3, attacks_only: bool = False, seed: int | None = None) -> dict[str, object]:
        """Draw held-out flows at random and show the model's decision for each (nothing is stored)."""
        self._require_model()
        frame = self.demo_frame()
        labels = frame["Label"].map(normalize_label) if "Label" in frame else None
        pool = frame
        if attacks_only and labels is not None:
            pool = frame.loc[labels.ne("Benign")]
        rng = np.random.default_rng(seed)
        picked = pool.iloc[np.sort(rng.choice(len(pool), size=min(count, len(pool)), replace=False))]
        alerts, rejected = predict_alerts(
            picked, self.settings.model_path, self.settings.preprocessing_path, alert_prefix="TEST"
        )
        cases = []
        for (_, row), alert in zip(picked.iterrows(), alerts):
            truth = normalize_label(row["Label"]) if "Label" in row else None
            cases.append(
                {
                    "flow": {
                        "timestamp": alert["timestamp"],
                        "source": f"{row.get('Source IP')}:{_clean_number(row.get('Source Port'))}",
                        "destination": f"{row.get('Destination IP')}:{_clean_number(row.get('Destination Port'))}",
                        "protocol": _clean_number(row.get("Protocol")),
                        "features": {name: _clean_number(row.get(name)) for name in KEY_FEATURES if name in row},
                    },
                    "true_label": truth,
                    "predicted": alert["attack_type"],
                    "confidence": round(float(alert["confidence"]), 4),
                    "top_classes": (alert.get("model_output") or {}).get("top_classes", {}),
                    "correct": truth == alert["attack_type"] if truth else None,
                }
            )
        self.store.audit(
            "analyst", "model.test_cases", None,
            {"count": len(cases), "correct": sum(bool(case["correct"]) for case in cases), "attacks_only": attacks_only},
        )
        return {"cases": cases, "rejected": len(rejected), "pool": "held-out test period (never used in training)"}

    # --------------------------------------------------------------- model
    @cached_property
    def _holdout_evaluation(self) -> dict[str, Any] | None:
        if not (self.model_ready and self.demo_ready):
            return None
        frame = self.demo_frame()
        model, preprocessing = load_artifacts(self.settings.model_path, self.settings.preprocessing_path)
        features = frame[preprocessing["feature_columns"]].replace([np.inf, -np.inf], np.nan)
        predicted = pd.Series(model.predict(features)).astype(str)
        truth = frame["Label"].map(normalize_label).reset_index(drop=True)
        labels = [label for label in CLASS_ORDER if label in set(truth) | set(predicted)]
        matrix = pd.crosstab(truth, predicted).reindex(index=labels, columns=labels, fill_value=0)
        errors = []
        for actual in labels:
            for guess in labels:
                if actual != guess and matrix.loc[actual, guess] > 0:
                    errors.append({"true": actual, "predicted": guess, "count": int(matrix.loc[actual, guess])})
        errors.sort(key=lambda item: -item["count"])
        attacks = truth.ne("Benign")
        flagged = predicted.ne("Benign")
        return {
            "rows": len(frame),
            "accuracy": round(float((truth == predicted).mean()), 4),
            "attack_detection_rate": round(float((attacks & flagged).sum() / max(1, attacks.sum())), 4),
            "false_alarm_rate": round(float((~attacks & flagged).sum() / max(1, (~attacks).sum())), 4),
            "labels": labels,
            "confusion_matrix": matrix.to_numpy().tolist(),
            "top_errors": errors[:8],
        }

    def model_info(self) -> dict[str, Any]:
        def read(path: Path) -> dict[str, Any] | None:
            return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

        evaluation = read(self.settings.evaluation_path)
        unseen = read(self.settings.unseen_days_evaluation_path)
        importances: list[dict[str, Any]] = []
        if self.model_ready:
            model, preprocessing = load_artifacts(self.settings.model_path, self.settings.preprocessing_path)
            classifier = getattr(model, "named_steps", {}).get("classifier")
            estimator = getattr(classifier, "estimator", classifier)
            values = getattr(estimator, "feature_importances_", None)
            if values is not None:
                ranked = sorted(zip(preprocessing["feature_columns"], values), key=lambda item: -item[1])[:12]
                importances = [{"feature": name, "importance": round(float(value), 4)} for name, value in ranked]

        def compact(report: dict[str, Any] | None) -> dict[str, Any] | None:
            if not report:
                return None
            best = report["best_model"]
            return {
                "split_method": report.get("split_method"),
                "train_rows": report.get("train_rows"),
                "test_rows": report.get("test_rows"),
                "best_model": best,
                "test": report["model_results"][best],
                "validation_macro_f1": {
                    name: round(result.get("macro_f1", 0.0), 4)
                    for name, result in report.get("validation_results", {}).items()
                },
            }

        return {
            "model_ready": self.model_ready,
            "evaluation": compact(evaluation),
            "unseen_days_stress_test": compact(unseen),
            "holdout_demo_evaluation": self._holdout_evaluation,
            "feature_importance": importances,
            "success_criteria": [
                {"criterion": "Macro F1 on chronological test split", "target": 0.90},
                {"criterion": "Attack detection rate on held-out demo traffic", "target": 0.95},
                {"criterion": "False alarm rate on held-out benign traffic", "target": 0.02},
            ],
        }

    # ------------------------------------------------------------ incidents
    def incident_detail(self, incident_id: str) -> dict[str, Any]:
        self.initialize()
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise NotFoundError("Incident not found.")
        alerts = self.store.alerts_for_incident(incident_id)
        return {
            "incident": incident,
            "alerts": alerts[:500],
            "alert_total": len(alerts),
            "analysis": self._analysis_with_reviews(incident_id),
        }

    def _analysis_with_reviews(self, incident_id: str) -> dict[str, Any] | None:
        analysis = self.store.latest_analysis(incident_id)
        if analysis is None:
            return None
        reviews = self.store.reviews_for_incident(incident_id)
        for action in analysis.get("recommended_actions", []):
            review = reviews.get(action["id"])
            if review:
                action.update({"status": review["decision"], "review": review})
        return analysis

    def update_incident_status(self, incident_id: str, status: str, actor: str = "analyst") -> dict[str, object] | None:
        self.initialize()
        previous = self.store.get_incident(incident_id)
        incident = self.store.update_incident_status(incident_id, status)
        if incident is not None:
            self.store.audit(
                actor, "incident.status", incident_id,
                {"from": previous.get("status") if previous else None, "to": status},
            )
        return incident

    def analyze(self, incident_id: str, refresh: bool = False, actor: str = "analyst") -> dict[str, Any]:
        self.initialize()
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise NotFoundError("Incident not found.")
        existing = self._analysis_with_reviews(incident_id)
        if existing and not refresh:
            return {**existing, "cached": True}
        if existing and refresh:
            generated = existing.get("generated_at", "")
            try:
                age = time.time() - pd.Timestamp(generated).timestamp()
            except (ValueError, TypeError):
                age = float("inf")
            if age < self.settings.analysis_cooldown_seconds:
                return {**existing, "cached": True, "cooldown_seconds": round(self.settings.analysis_cooldown_seconds - age, 1)}

        alerts = self.store.alerts_for_incident(incident_id)
        analysis = analyze_incident(incident, alerts, self.settings.analyst)
        self.store.save_analysis(incident_id, analysis)
        self.store.audit(
            "ai-analyst", "ai.analyze", incident_id,
            {
                "requested_by": actor,
                "engine": analysis["engine"],
                "model": analysis.get("model"),
                "fallback_reason": analysis.get("fallback_reason"),
                "alerts_used": len(alerts),
                "actions_proposed": len(analysis.get("recommended_actions", [])),
                "guardrails": analysis.get("guardrails"),
            },
        )
        return {**analysis, "cached": False}

    def review_action(
        self, incident_id: str, action_id: str, decision: str, analyst: str, note: str | None
    ) -> dict[str, Any]:
        self.initialize()
        analysis = self.store.latest_analysis(incident_id)
        if analysis is None:
            raise NotFoundError("Run the AI analysis for this incident first.")
        action = next((item for item in analysis.get("recommended_actions", []) if item["id"] == action_id), None)
        if action is None:
            raise NotFoundError("Action not found in the latest analysis.")
        review = self.store.save_review(incident_id, action_id, decision, analyst, note)
        self.store.audit(
            analyst, f"action.{decision.lower()}", incident_id,
            {"action_id": action_id, "action": action["action"], "note": note,
             "executed": False, "reason": "The application never executes response actions."},
        )
        return {"incident_id": incident_id, "action_id": action_id, **review}

    def report(self, incident_id: str, actor: str = "analyst") -> dict[str, Any]:
        self.initialize()
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise NotFoundError("Incident not found.")
        if self.store.latest_analysis(incident_id) is None:
            self.analyze(incident_id, actor=actor)
        analysis = self.store.latest_analysis(incident_id) or {}
        alerts = self.store.alerts_for_incident(incident_id)
        report = build_report(incident, alerts, analysis, self.store.reviews_for_incident(incident_id))
        self.store.audit(actor, "report.generate", incident_id, {"engine": analysis.get("engine")})
        return report

    def report_pdf(self, incident_id: str, actor: str = "analyst") -> bytes:
        return render_pdf(self.report(incident_id, actor=actor))

    # --------------------------------------------------------------- summary
    def summary(self) -> dict[str, object]:
        self.initialize()
        stats = self.store.statistics()
        return {
            **self.store.counts(),
            **stats,
            "malicious_alert_count": sum(v for k, v in stats["predictions"].items() if k != "Benign"),
            "benign_alert_count": stats["predictions"].get("Benign", 0),
            "analysed_incidents": len(self.store.analysed_incident_ids()),
            "model_ready": self.model_ready,
            "llm_enabled": self.settings.analyst.enabled,
            "llm_model": self.settings.analyst.model if self.settings.analyst.enabled else None,
            "replay": self.replay_status() if self.demo_ready else None,
        }
