"""Reports & Analytics page: incident statistics and exports."""

from __future__ import annotations

import json
from dataclasses import asdict

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.ui import chart_view, page_header

from dashboard.views.incident_management import incident_store
from src.incident.incident_manager import SEVERITIES, STATUSES
from src.safe_output import csv_export_bytes
from src.soc_visualizations import SEVERITY_COLORS

OPEN_STATUSES = {"Open", "Investigating", "Contained"}


def _layout(figure, height=280):
    figure.update_layout(height=height, showlegend=False, margin={"l": 8, "r": 8, "t": 8, "b": 8})
    return figure


def resolution_hours(incident) -> float | None:
    """Hours from creation to the first move into Resolved (None if never resolved)."""
    resolved = next((event["time"] for event in incident.timeline
                     if event["type"] == "status" and "-> Resolved" in event["description"]), None)
    if not resolved:
        return None
    delta = pd.Timestamp(resolved) - pd.Timestamp(incident.created_at)
    return delta.total_seconds() / 3600


def render_reports_page(_context=None) -> None:
    st.markdown('<div id="soc-reports-analytics"></div>', unsafe_allow_html=True)
    page_header(
        "Reports",
        "Summaries and exports of the current detection run, built only from the uploaded data.",
        eyebrow="Analyse",
    )
    st.caption("Incident statistics across this platform's incident records. Per-incident HTML and PDF "
               "reports are on the Incident Management page; the detection CSV report is on the Threat Dashboard.")
    incidents = incident_store().list()
    if not incidents:
        st.info("No incidents yet. Open one from flagged records on the Incident Management page.")
        if st.button("Go to Incident Management", key="reports_goto_incidents"):
            st.session_state["_soc_next_app_page"] = "Incident Management"
            st.rerun()
        return

    frame = pd.DataFrame([{
        "incident": item.id, "title": item.title, "severity": item.severity, "status": item.status,
        "records": len(item.record_ids), "iocs": len(item.iocs),
        "flagged_iocs": sum(ioc["verdict"] in ("malicious", "suspicious") for ioc in item.iocs),
        "techniques": ", ".join(t["id"] for t in item.techniques),
        "risk": (item.risk or {}).get("rating", "Not assessed"),
        "actions_approved": sum(a["state"] in ("Approved", "Completed") for a in item.actions),
        "actions_total": len(item.actions),
        "hours_to_resolve": resolution_hours(item),
        "created": item.created_at, "updated": item.updated_at,
    } for item in incidents])

    resolved_hours = frame["hours_to_resolve"].dropna()
    metrics = st.columns(4)
    metrics[0].metric("Incidents", f"{len(frame):,}")
    metrics[1].metric("Open", f"{int(frame['status'].isin(OPEN_STATUSES).sum()):,}",
                      help="Open, Investigating, or Contained.")
    metrics[2].metric("False positives", f"{int((frame['status'] == 'False positive').sum()):,}")
    metrics[3].metric("Median hours to resolve",
                      f"{resolved_hours.median():.1f}" if not resolved_hours.empty else "No resolved incidents")

    left, right = st.columns(2)
    with left:
        st.markdown("#### Incidents by severity")
        counts = frame["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
        chart_view(_layout(px.bar(x=counts.index, y=counts.values, color=counts.index,
                                       color_discrete_map=SEVERITY_COLORS,
                                       labels={"x": "Severity", "y": "Incidents"})),
                        width="stretch", key="reports_severity")
    with right:
        st.markdown("#### Incidents by status")
        counts = frame["status"].value_counts().reindex(STATUSES, fill_value=0)
        chart_view(_layout(px.bar(x=counts.index, y=counts.values, labels={"x": "Status", "y": "Incidents"},
                                       color_discrete_sequence=["#00D9FF"])),
                        width="stretch", key="reports_status")

    techniques = frame["techniques"].str.split(", ").explode().replace("", pd.NA).dropna()
    st.markdown("#### ATT&CK techniques across incidents")
    if techniques.empty:
        st.caption("No incident has an evidence-backed ATT&CK technique.")
    else:
        counts = techniques.value_counts().sort_values()
        chart_view(_layout(px.bar(x=counts.values, y=counts.index, orientation="h",
                                       labels={"x": "Incidents", "y": "Technique"},
                                       color_discrete_sequence=["#9B6DFF"]), max(220, 40 * len(counts))),
                        width="stretch", key="reports_techniques")

    st.markdown("#### Incident register")
    st.dataframe(frame, hide_index=True, width="stretch")
    exports = st.columns(2)
    exports[0].download_button("Download register (CSV)", csv_export_bytes(frame),
                               file_name="incident_register.csv", mime="text/csv", key="reports_csv")
    exports[1].download_button(
        "Download all incidents (JSON)",
        json.dumps([asdict(item) for item in incidents], indent=2, default=str).encode("utf-8"),
        file_name="incidents.json", mime="application/json", key="reports_json",
    )
