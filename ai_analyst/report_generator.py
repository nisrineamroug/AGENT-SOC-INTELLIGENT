"""Incident reports as JSON and PDF."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF
from fpdf.enums import XPos, YPos

SEVERITY_COLORS = {
    "Critical": (190, 30, 45),
    "High": (222, 102, 26),
    "Medium": (204, 153, 0),
    "Low": (46, 125, 90),
}
REPLACEMENTS = {
    "–": "-", "—": "-", "‘": "'", "’": "'", "“": '"',
    "”": '"', "…": "...", "→": "->", "•": "-", " ": " ",
    "≤": "<=", "≥": ">=", "‐": "-", "‑": "-", "‒": "-",
    " ": " ", " ": " ", "×": "x", "≈": "~",
}


def build_report(
    incident: Mapping[str, Any],
    alerts: Sequence[Mapping[str, Any]],
    analysis: Mapping[str, Any],
    action_reviews: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Collect every report field from stored data (no new facts are created)."""
    reviews = action_reviews or {}
    actions = []
    for action in analysis.get("recommended_actions", []):
        review = reviews.get(action["id"], {})
        actions.append(
            {
                **action,
                "status": review.get("decision", action.get("status", "Pending review")),
                "reviewed_by": review.get("analyst"),
                "reviewed_at": review.get("at"),
            }
        )
    timestamps = sorted(str(alert.get("timestamp")) for alert in alerts)
    return {
        "report_generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "incident_id": incident.get("incident_id"),
        "status": incident.get("status"),
        "first_seen": timestamps[0] if timestamps else incident.get("created_at"),
        "last_seen": timestamps[-1] if timestamps else incident.get("updated_at"),
        "attack_type": incident.get("attack_type"),
        "severity": incident.get("severity"),
        "priority_score": incident.get("priority_score"),
        "engine_description": incident.get("description"),
        "related_alerts": [
            {
                "alert_id": alert.get("alert_id"),
                "timestamp": alert.get("timestamp"),
                "source_ip": alert.get("source_ip"),
                "destination_ip": alert.get("destination_ip"),
                "attack_type": alert.get("attack_type"),
                "confidence": alert.get("confidence"),
            }
            for alert in alerts
        ],
        "ai_explanation": {
            key: analysis.get(key)
            for key in ("summary", "what_happened", "why_suspicious", "evidence", "investigation_steps", "data_gaps")
        },
        "potential_impact": analysis.get("potential_impact"),
        "recommended_actions": actions,
        "mitre_attack": analysis.get("mitre_attack", []),
        "analysis_engine": analysis.get("engine"),
        "analysis_model": analysis.get("model"),
        "analysis_generated_at": analysis.get("generated_at"),
        "fallback_reason": analysis.get("fallback_reason"),
        "guardrails": analysis.get("guardrails", {}),
    }


def _text(value: object) -> str:
    text = "" if value is None else str(value)
    for source, target in REPLACEMENTS.items():
        text = text.replace(source, target)
    return text.encode("latin-1", "replace").decode("latin-1")


class _ReportPDF(FPDF):
    def header(self) -> None:
        self.set_fill_color(18, 52, 59)
        self.rect(0, 0, self.w, 16, "F")
        self.set_xy(10, 4)
        self.set_text_color(255, 255, 255)
        self.set_font("helvetica", "B", 12)
        self.cell(0, 8, "Agent SOC Intelligent - Incident Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_text_color(30, 30, 30)
        self.ln(6)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(
            0, 6,
            f"Page {self.page_no()} - Recommended actions are suggestions; nothing was executed automatically.",
            align="C",
        )


def _section(pdf: FPDF, title: str) -> None:
    pdf.ln(2)
    pdf.set_font("helvetica", "B", 11)
    pdf.set_text_color(18, 52, 59)
    pdf.cell(0, 7, _text(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(200, 210, 210)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(1.5)
    pdf.set_text_color(30, 30, 30)
    pdf.set_font("helvetica", "", 9.5)


def _paragraph(pdf: FPDF, text: object) -> None:
    pdf.set_font("helvetica", "", 9.5)
    pdf.multi_cell(0, 5, _text(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _bullets(pdf: FPDF, items: Sequence[object]) -> None:
    pdf.set_font("helvetica", "", 9.5)
    for item in items or ["Not available."]:
        pdf.multi_cell(0, 5, _text(f"-  {item}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def render_pdf(report: Mapping[str, Any]) -> bytes:
    pdf = _ReportPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    severity = str(report.get("severity"))
    pdf.set_font("helvetica", "B", 18)
    pdf.cell(0, 9, _text(f"{report.get('incident_id')}  -  {report.get('attack_type')}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    red, green, blue = SEVERITY_COLORS.get(severity, (90, 90, 90))
    pdf.set_fill_color(red, green, blue)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("helvetica", "B", 10)
    pdf.cell(32, 7, _text(severity.upper()), fill=True, align="C")
    pdf.set_fill_color(230, 236, 236)
    pdf.set_text_color(30, 30, 30)
    pdf.cell(42, 7, _text(f"Priority {report.get('priority_score')}/100"), fill=True, align="C")
    pdf.cell(2, 7, "")
    pdf.cell(38, 7, _text(f"Status: {report.get('status')}"), fill=True, align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    pdf.set_font("helvetica", "", 9)
    meta = [
        ("First seen (UTC)", report.get("first_seen")),
        ("Last seen (UTC)", report.get("last_seen")),
        ("Related alerts", len(report.get("related_alerts", []))),
        ("Incident engine rationale", report.get("engine_description")),
        ("Analysis engine", f"{report.get('analysis_engine')}" + (f" ({report.get('analysis_model')})" if report.get("analysis_model") else "")),
        ("Report generated (UTC)", report.get("report_generated_at")),
    ]
    if report.get("fallback_reason"):
        meta.append(("Fallback reason", report.get("fallback_reason")))
    for label, value in meta:
        pdf.set_font("helvetica", "B", 9)
        pdf.cell(48, 5, _text(label))
        pdf.set_font("helvetica", "", 9)
        pdf.multi_cell(0, 5, _text(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    explanation = report.get("ai_explanation", {})
    _section(pdf, "Summary")
    _paragraph(pdf, explanation.get("summary"))
    _section(pdf, "What happened")
    _paragraph(pdf, explanation.get("what_happened"))
    _section(pdf, "Why it is suspicious")
    _paragraph(pdf, explanation.get("why_suspicious"))
    _section(pdf, "Evidence (from stored alerts)")
    _bullets(pdf, explanation.get("evidence", []))
    _section(pdf, "Potential impact")
    _paragraph(pdf, report.get("potential_impact"))
    _section(pdf, "Investigation steps")
    _bullets(pdf, explanation.get("investigation_steps", []))
    _section(pdf, "Recommended actions (analyst decision)")
    _bullets(
        pdf,
        [
            f"[{action.get('status')}] {action.get('action')}"
            + (f" - by {action['reviewed_by']} at {action['reviewed_at']}" if action.get("reviewed_by") else "")
            for action in report.get("recommended_actions", [])
        ],
    )
    if report.get("mitre_attack"):
        _section(pdf, "MITRE ATT&CK mapping")
        _bullets(pdf, [f"{item['id']} - {item['name']}" for item in report["mitre_attack"]])
    _section(pdf, "Limits of this analysis")
    _bullets(pdf, explanation.get("data_gaps", []))

    guardrails = report.get("guardrails") or {}
    _section(pdf, "Guardrails")
    _bullets(
        pdf,
        [
            "Severity and priority come from the rule-based incident engine; the AI cannot change them.",
            f"Unverified IPs removed from the AI answer: {', '.join(guardrails.get('removed_unverified_ips', [])) or 'none'}",
            f"Input fields with instruction-like text: {', '.join(guardrails.get('prompt_injection_suspected_in', [])) or 'none'}",
        ],
    )

    alerts = report.get("related_alerts", [])
    _section(pdf, f"Related alerts ({len(alerts)})")
    widths = (24, 44, 34, 34, 28, 18)
    pdf.set_font("helvetica", "B", 8)
    pdf.set_fill_color(230, 236, 236)
    for width, title in zip(widths, ("Alert", "Timestamp (UTC)", "Source IP", "Destination IP", "Type", "Conf.")):
        pdf.cell(width, 6, title, border=1, fill=True)
    pdf.ln()
    pdf.set_font("helvetica", "", 7.5)
    for alert in alerts[:25]:
        values = (
            alert.get("alert_id"), alert.get("timestamp"), alert.get("source_ip"),
            alert.get("destination_ip"), alert.get("attack_type"),
            f"{float(alert.get('confidence') or 0):.2f}",
        )
        for width, value in zip(widths, values):
            pdf.cell(width, 5, _text(value)[:30], border=1)
        pdf.ln()
    if len(alerts) > 25:
        pdf.set_font("helvetica", "I", 8)
        pdf.cell(0, 6, _text(f"... and {len(alerts) - 25} more alerts (see the JSON report)."), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return bytes(pdf.output())
