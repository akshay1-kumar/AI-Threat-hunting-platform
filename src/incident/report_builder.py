"""Incident reports as HTML (Jinja2, auto-escaped) and PDF (matplotlib).

Both formats render the same sections: executive summary, incident details,
risk assessment, technical evidence, IOCs, ATT&CK techniques, D3FEND
recommendations, recommended actions with approval state, timeline, notes,
and limitations. Missing analyst input is shown as such, never filled in.
"""

from __future__ import annotations

import io
import textwrap
from datetime import datetime, timezone

from jinja2 import Environment, select_autoescape

from src.incident.incident_manager import RISK_MATRIX, Incident

MAX_EVIDENCE_ROWS = 50
LIMITATIONS = (
    "This report describes an offline analysis of an uploaded dataset, not live telemetry. "
    "Model alerts, anomaly scores, and severity tiers are leads ranked within this dataset; they "
    "are not proof of compromise or probabilities of attack. ATT&CK mappings require evidence "
    "(dataset labels or documented traffic patterns) and carry a stated confidence. Threat "
    "intelligence 'unknown' or 'not checked' means no reputation data, not a clean result. "
    "The platform does not block traffic, isolate hosts, or execute any action; actions marked "
    "approved or completed were decided and performed by analysts outside the platform."
)


def automatic_summary(incident: Incident) -> str:
    techniques = ", ".join(f"{item['id']} {item['name']} ({item['confidence']})" for item in incident.techniques)
    flagged_iocs = [item["value"] for item in incident.iocs if item["verdict"] in ("malicious", "suspicious")]
    return (
        f"{incident.title}: {len(incident.record_ids)} flagged record(s) from "
        f"{incident.dataset.get('name', 'the uploaded dataset')}, current severity {incident.severity}, "
        f"status {incident.status}. "
        + (f"Potentially observed ATT&CK techniques: {techniques}. " if techniques else
           "No ATT&CK technique has supporting evidence. ")
        + (f"Indicators flagged by threat intelligence: {', '.join(flagged_iocs)}. " if flagged_iocs else
           "No associated indicator was flagged by threat intelligence. ")
        + "Automatic factual summary; the analyst has not written an executive summary."
    )


def report_sections(incident: Incident) -> list[dict]:
    """Report content as data: each section has paragraphs and optional tables."""
    risk = incident.risk or {}
    approved = [item for item in incident.actions if item["state"] in ("Approved", "Completed")]
    sections = [
        {"title": "Executive summary", "paragraphs": [incident.executive_summary or automatic_summary(incident)]},
        {"title": "Incident details", "table": {
            "columns": ["Field", "Value"],
            "rows": [
                ["Incident", incident.id], ["Title", incident.title],
                ["Severity", incident.severity], ["Status", incident.status],
                ["Created", f"{incident.created_at} by {incident.created_by}"],
                ["Last updated", incident.updated_at],
                ["Dataset", f"{incident.dataset.get('name', '—')} (SHA-256 {incident.dataset.get('sha256') or 'not recorded'})"],
                ["Detection model", incident.dataset.get("model", "—")],
                ["Records", str(len(incident.record_ids))],
            ],
        }},
        {"title": "Risk assessment", "paragraphs": (
            [f"Risk rating {risk['rating']} (likelihood {risk['likelihood']}, impact {risk['impact']}), "
             f"assessed by {risk.get('assessed_by', 'analyst')} at {risk.get('assessed_at', '')}.",
             f"Rationale: {risk['rationale']}",
             "Rating matrix: likelihood x impact, " + "; ".join(
                 f"{likelihood}/{impact} = {rating}" for (likelihood, impact), rating in RISK_MATRIX.items())]
            if risk else
            ["Not assessed by an analyst. Severity reflects relative model ranking, not business impact."]
        )},
        {"title": "Technical evidence", "paragraphs": (
            [f"Showing {MAX_EVIDENCE_ROWS} of {len(incident.evidence)} records."]
            if len(incident.evidence) > MAX_EVIDENCE_ROWS else []
        ), "table": {
            "columns": ["Record", "Severity", "Score", "Ref. pct.", "Label", "Source", "Destination", "Port", "Time", "ATT&CK"],
            "rows": [[
                str(item["record"]), item["severity"], f"{item['anomaly_score']:.5g}",
                f"{item['reference_percentile']:.2f}" if item.get("reference_percentile") is not None else "n/a",
                item["dataset_label"], item["source_ip"], item["destination_ip"],
                item["destination_port"], item["time"], item["attack_mapping"],
            ] for item in incident.evidence[:MAX_EVIDENCE_ROWS]],
        }},
        {"title": "Indicators of compromise", "paragraphs": [] if incident.iocs else
            ["No IP addresses, domains, URLs, or hashes are associated with this incident."],
         "table": {"columns": ["Indicator", "Type", "Public", "Role", "Verdict", "Sources"],
                   "rows": [[item["value"], item["type"], "yes" if item["public"] else "no",
                             item.get("role", ""), item["verdict"], item.get("sources", "")]
                            for item in incident.iocs]} if incident.iocs else None},
        {"title": "MITRE ATT&CK techniques", "paragraphs": [] if incident.techniques else
            ["No ATT&CK technique has supporting evidence for these records."],
         "table": {"columns": ["Technique", "Name", "Tactics", "Confidence", "Records", "Evidence"],
                   "rows": [[item["id"], item["name"], item["tactics"], item["confidence"],
                             str(item["records"]), item["evidence"]] for item in incident.techniques]}
         if incident.techniques else None},
        {"title": "MITRE D3FEND recommendations", "paragraphs": [] if incident.defenses else
            ["No D3FEND countermeasures are mapped to the observed techniques."],
         "table": {"columns": ["Technique", "D3FEND", "Countermeasure", "Tactic"],
                   "rows": [[item["technique"], item["d3fend_id"], item["name"], item["tactic"]]
                            for item in incident.defenses]} if incident.defenses else None},
        {"title": "Recommended actions", "paragraphs": [
            f"{len(approved)} of {len(incident.actions)} actions approved by an analyst. "
            "Approval records a decision; the platform executes nothing."
        ] if incident.actions else ["No actions recorded."],
         "table": {"columns": ["Action", "Description", "Source", "State", "Decided by", "Note"],
                   "rows": [[item["id"], item["description"], item["source"], item["state"],
                             f"{item['decided_by'] or '—'} {item['decided_at'] or ''}".strip(), item["note"]]
                            for item in incident.actions]} if incident.actions else None},
        {"title": "Investigation timeline", "table": {
            "columns": ["Time (UTC)", "Actor", "Event", "Description"],
            "rows": [[item["time"], item["actor"], item["type"], item["description"]] for item in incident.timeline],
        }},
        {"title": "Analyst notes", "paragraphs": [f"{note['time']} · {note['actor']}: {note['text']}" for note in incident.notes]
         or ["No analyst notes."]},
        {"title": "Limitations", "paragraphs": [LIMITATIONS]},
    ]
    return sections


_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ incident.id }} · {{ incident.title }}</title>
<style>
:root { color-scheme: light; }
body { font-family: "Segoe UI", Inter, Arial, sans-serif; color: #10202f; margin: 32px auto; max-width: 1040px; padding: 0 16px; line-height: 1.5; }
header { border-bottom: 3px solid #087EBB; padding-bottom: 12px; margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 1.7rem; } h2 { margin-top: 28px; font-size: 1.2rem; color: #0b4f7a; }
.meta { color: #4a5d70; font-size: .9rem; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: .85rem; }
.sev-Critical { background: #ffe0e6; color: #b0002a; } .sev-High { background: #ffe9d6; color: #a34400; }
.sev-Medium { background: #fff6cc; color: #7a5d00; } .sev-Low { background: #dff3ff; color: #075985; }
table { border-collapse: collapse; width: 100%; font-size: .82rem; margin-top: 8px; }
th, td { border: 1px solid #d5dde5; padding: 5px 7px; text-align: left; vertical-align: top; word-break: break-word; }
th { background: #eef3f7; }
footer { margin-top: 32px; font-size: .8rem; color: #4a5d70; border-top: 1px solid #d5dde5; padding-top: 10px; }
@media print { body { margin: 0; } h2 { break-after: avoid; } tr { break-inside: avoid; } }
</style></head><body>
<header>
<h1>{{ incident.title }}</h1>
<div class="meta">{{ incident.id }} · <span class="badge sev-{{ incident.severity }}">{{ incident.severity }}</span>
 · Status {{ incident.status }} · Generated {{ generated }}</div>
</header>
{% for section in sections %}
<section><h2>{{ section.title }}</h2>
{% for paragraph in section.paragraphs or [] %}<p>{{ paragraph }}</p>{% endfor %}
{% if section.table %}<table><thead><tr>{% for column in section.table.columns %}<th>{{ column }}</th>{% endfor %}</tr></thead>
<tbody>{% for row in section.table.rows %}<tr>{% for cell in row %}<td>{{ cell }}</td>{% endfor %}</tr>{% endfor %}</tbody></table>{% endif %}
</section>
{% endfor %}
<footer>AI Threat Hunting Platform · {{ attribution }}</footer>
</body></html>"""

_ENVIRONMENT = Environment(autoescape=select_autoescape(default=True, default_for_string=True))


def _generated() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_html(incident: Incident) -> str:
    from src.mitre.technique_database import ATTRIBUTION

    return _ENVIRONMENT.from_string(_TEMPLATE).render(
        incident=incident, sections=report_sections(incident),
        generated=_generated(), attribution=ATTRIBUTION,
    )


def render_pdf(incident: Incident) -> bytes:
    """Paginated text PDF using matplotlib's PDF backend (no extra dependency)."""
    from matplotlib.backends.backend_pdf import PdfPages
    from matplotlib.figure import Figure

    width_in, height_in = 8.27, 11.69  # A4
    margin, line_height = 0.06, 0.0135
    lines: list[tuple[str, float, str]] = []  # (text, size, weight)

    def add(text, size=8.5, weight="normal", wrap=100):
        for paragraph in str(text).splitlines() or [""]:
            for line in textwrap.wrap(paragraph, wrap) or [""]:
                lines.append((line, size, weight))

    add(incident.title, 15, "bold", 70)
    add(f"{incident.id} · Severity {incident.severity} · Status {incident.status} · Generated {_generated()}", 8.5)
    add("")
    for section in report_sections(incident):
        add(section["title"], 11.5, "bold", 80)
        for paragraph in section.get("paragraphs") or []:
            add(paragraph)
        table = section.get("table")
        if table:
            key_value = table["columns"] == ["Field", "Value"]
            for row in table["rows"]:
                if key_value:
                    add(f"{row[0]}: {row[1]}", 8.5)
                    continue
                add(" | ".join(f"{column}: {cell}" for column, cell in zip(table["columns"], row) if str(cell).strip()),
                    7.5, wrap=118)
                add("", 4)
        add("")

    # Paginate by accumulated height so taller heading lines never overflow.
    pages: list[list[tuple[str, float, str, float]]] = [[]]
    y = 1 - margin
    for text, size, weight in lines:
        step = line_height * (1.5 if size > 10 else 1.0 if size >= 7 else 0.5)
        if y - step < margin and pages[-1]:
            pages.append([])
            y = 1 - margin
        pages[-1].append((text, size, weight, y))
        y -= step

    buffer = io.BytesIO()
    with PdfPages(buffer, metadata={"Title": f"{incident.id} {incident.title}", "Creator": "AI Threat Hunting Platform"}) as pdf:
        for number, page in enumerate(pages, start=1):
            figure = Figure(figsize=(width_in, height_in))
            for text, size, weight, position in page:
                figure.text(margin, position, text, fontsize=size, fontweight=weight, va="top", family="DejaVu Sans")
            figure.text(1 - margin, margin / 2, f"{incident.id} · page {number} of {len(pages)}",
                        fontsize=7, ha="right", color="#4a5d70")
            pdf.savefig(figure)
    return buffer.getvalue()
