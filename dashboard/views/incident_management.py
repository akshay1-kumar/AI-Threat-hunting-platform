"""Incident Management page: create, investigate, decide, and export incidents."""

from __future__ import annotations

import json
from dataclasses import asdict

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.alerts import alert_card_html
from dashboard.ui import chart_view, page_header

from dashboard.views.mitre_attack import knowledge_base, mapping_report
from src.incident.evidence_collector import collect_evidence, suggested_severity
from src.incident.incident_manager import LEVELS, SEVERITIES, STATUSES, TRANSITIONS, IncidentStore
from src.incident.report_builder import render_html, render_pdf
from src.safe_output import escape_markdown
from src.threat_intelligence.ioc_matcher import parse_indicator

MAX_SELECTABLE = 300


@st.cache_resource(show_spinner=False)
def incident_store() -> IncidentStore:
    return IncidentStore()


def _attempt(operation, success: str) -> None:
    try:
        operation()
    except (ValueError, KeyError) as error:
        st.session_state["incident_message"] = ("error", str(error).strip("'\""))
    else:
        st.session_state["incident_message"] = ("success", success)
    st.rerun()


def _create_form(context: dict, store: IncidentStore) -> None:
    results = context["results"]
    flagged = results.loc[results["prediction"] == -1].sort_values("anomaly_score", ascending=False)
    if flagged.empty:
        st.info("The current detection run has no flagged records to open an incident from.")
        return
    report = mapping_report(context["mitre"]) if context.get("mitre") else None
    dataset = context["dataset"]
    label_column = (context.get("columns") or {}).get("attack_type")

    mode = st.radio(
        "Choose records", ["Pick records", "All flagged records of a severity", "Records mapped to a technique"],
        horizontal=True, key="incident_select_mode",
    )
    prefill = [index for index in st.session_state.pop("incident_prefill", []) if index in flagged.index]
    if prefill:
        st.session_state["incident_records"] = prefill
    if mode == "Pick records":
        options = flagged.index[:MAX_SELECTABLE].tolist()
        for index in st.session_state.get("incident_records", []):
            if index not in options and index in flagged.index:
                options.append(index)
        record_ids = st.multiselect(
            "Flagged records", options, key="incident_records",
            format_func=lambda index: (
                f"Record {index} · {flagged.loc[index, 'severity']} · score {flagged.loc[index, 'anomaly_score']:.4f}"
                + (f" · {dataset.loc[index, label_column]}" if label_column else "")
            ),
        )
    elif mode == "All flagged records of a severity":
        severity = st.selectbox("Severity", SEVERITIES, key="incident_select_severity")
        record_ids = flagged.index[flagged["severity"] == severity].tolist()
        st.caption(f"{len(record_ids):,} flagged {severity} records (up to 500 are attached as evidence).")
    else:
        summary = report.technique_summary() if report is not None else pd.DataFrame()
        if summary.empty:
            st.info("No flagged records are mapped to ATT&CK techniques in this run.")
            return
        technique = st.selectbox(
            "Technique", summary["technique_id"].tolist(), key="incident_select_technique",
            format_func=lambda value: f"{value} · {summary.set_index('technique_id').loc[value, 'technique']}",
        )
        observations = report.observations
        record_ids = observations.loc[observations["technique_id"] == technique, "record_index"].unique().tolist()
        st.caption(f"{len(record_ids):,} mapped records (up to 500 are attached as evidence).")

    title = st.text_input("Incident title", key="incident_title", max_chars=200,
                          placeholder="For example: SSH brute force against the bastion host")
    default_severity = suggested_severity(results, record_ids) if record_ids else "Low"
    severity = st.selectbox(
        "Severity", SEVERITIES, index=SEVERITIES.index(default_severity), key=f"incident_severity_{default_severity}",
        help="Defaults to the highest relative severity among the selected records; adjust if your assessment differs.",
    )
    if st.button("Create incident", key="incident_create", type="primary", icon=":material/add_alert:"):
        collected = collect_evidence(
            dataset, results, record_ids, columns=context.get("columns"),
            mitre_report=report, kb=knowledge_base(),
            enrichments=st.session_state.get("cti_last_enrichments", []),
        )
        info = context.get("info") or {}
        _attempt(lambda: st.session_state.__setitem__("incident_selected", store.create(
            title=title, severity=severity, collected=collected,
            dataset={"name": info.get("dataset_name"), "sha256": st.session_state.get("dataset_sha256"),
                     "model": info.get("model_name"), "run_id": info.get("run_id")},
        ).id), "Incident created.")


def _detail(store: IncidentStore, incident_id: str) -> None:
    incident = store.get(incident_id)
    st.html(alert_card_html(
        incident.severity, incident.title, kicker=f"Incident {incident.id}",
        metadata=[
            ("Status", incident.status),
            ("Risk", (incident.risk or {}).get("rating", "Not assessed")),
            ("Records", f"{len(incident.record_ids):,}", "mono"),
            ("IOCs", f"{len(incident.iocs):,}", "mono"),
            ("Created", str(incident.created_at)[:19].replace("T", " "), "mono"),
            ("Updated", str(incident.updated_at)[:19].replace("T", " "), "mono"),
            ("Dataset", (incident.dataset or {}).get("name"), "mono"),
            ("Techniques", ", ".join(t["id"] for t in incident.techniques) or None, "mono"),
        ],
    ))

    summary_tab, evidence_tab, actions_tab, timeline_tab, manage_tab, export_tab = st.tabs(
        ["Summary & risk", "Evidence", "Actions", "Timeline & notes", "Status & severity", "Export"]
    )
    with summary_tab:
        summary = st.text_area("Executive summary", value=incident.executive_summary, height=140,
                               key=f"summary_{incident.id}", max_chars=4000,
                               placeholder="Leave empty to use the automatic factual summary in reports.")
        if st.button("Save summary", key=f"save_summary_{incident.id}"):
            _attempt(lambda: store.set_summary(incident.id, summary), "Summary saved.")
        st.markdown("#### Risk assessment")
        st.caption("Analyst judgement: likelihood x impact gives the rating. Severity alone is a model ranking.")
        risk = incident.risk or {}
        columns = st.columns(2)
        likelihood = columns[0].selectbox("Likelihood", LEVELS, index=LEVELS.index(risk.get("likelihood", "Medium")),
                                          key=f"likelihood_{incident.id}")
        impact = columns[1].selectbox("Impact", LEVELS, index=LEVELS.index(risk.get("impact", "Medium")),
                                      key=f"impact_{incident.id}")
        rationale = st.text_input("Rationale", value=risk.get("rationale", ""), key=f"rationale_{incident.id}")
        if st.button("Save risk assessment", key=f"save_risk_{incident.id}"):
            _attempt(lambda: store.set_risk(incident.id, likelihood=likelihood, impact=impact, rationale=rationale),
                     "Risk assessment saved.")

    with evidence_tab:
        st.markdown("#### Records")
        st.dataframe(pd.DataFrame(incident.evidence), hide_index=True, width="stretch", height=260)
        st.markdown("#### ATT&CK techniques")
        if incident.techniques:
            st.dataframe(pd.DataFrame(incident.techniques), hide_index=True, width="stretch")
        else:
            st.caption("No technique has supporting evidence for these records.")
        st.markdown("#### D3FEND recommendations")
        if incident.defenses:
            st.dataframe(pd.DataFrame(incident.defenses), hide_index=True, width="stretch")
        else:
            st.caption("No D3FEND countermeasures are mapped to the observed techniques.")
        st.markdown("#### Indicators of compromise")
        if incident.iocs:
            st.dataframe(pd.DataFrame(incident.iocs), hide_index=True, width="stretch")
        else:
            st.caption("No indicators are associated.")
        ioc_text = st.text_input("Associate an indicator (IP, domain, URL, or hash)", key=f"ioc_{incident.id}")
        if st.button("Add indicator", key=f"add_ioc_{incident.id}"):
            def add():
                indicator = parse_indicator(ioc_text, source="analyst")
                store.add_ioc(incident.id, {
                    "value": indicator.value, "type": indicator.type.value, "public": indicator.is_public,
                    "role": "analyst supplied", "verdict": "not checked", "sources": "",
                })
            _attempt(add, "Indicator associated. Check it on the Threat Intelligence page.")

    with actions_tab:
        st.warning("Approving an action records an analyst decision. This platform never blocks, isolates, "
                   "or changes anything itself.", icon=":material/gpp_maybe:")
        for action in incident.actions:
            with st.container(border=True):
                st.markdown(f"**{action['id']} · {action['state']}** — {escape_markdown(action['description'])}")
                st.caption(f"Source: {action['source']}"
                           + (f" · decided by {action['decided_by']} at {action['decided_at']}" if action["decided_by"] else "")
                           + (f" · {action['note']}" if action["note"] else ""))
                note = st.text_input("Decision note", key=f"note_{incident.id}_{action['id']}")
                buttons = st.columns(3)
                if action["state"] == "Proposed":
                    if buttons[0].button("Approve", key=f"approve_{incident.id}_{action['id']}"):
                        _attempt(lambda: store.decide_action(incident.id, action["id"], "Approved", note=note), "Action approved.")
                    if buttons[1].button("Reject", key=f"reject_{incident.id}_{action['id']}"):
                        _attempt(lambda: store.decide_action(incident.id, action["id"], "Rejected", note=note), "Action rejected.")
                elif action["state"] == "Approved":
                    if buttons[0].button("Mark completed", key=f"complete_{incident.id}_{action['id']}",
                                         help="Record that an analyst carried this out outside the platform."):
                        _attempt(lambda: store.decide_action(incident.id, action["id"], "Completed", note=note),
                                 "Action recorded as completed.")
        new_action = st.text_input("Propose an action", key=f"new_action_{incident.id}")
        if st.button("Add action", key=f"add_action_{incident.id}"):
            _attempt(lambda: store.add_action(incident.id, new_action), "Action proposed.")

    with timeline_tab:
        timeline = pd.DataFrame(incident.timeline)
        if not timeline.empty:
            timeline["time"] = pd.to_datetime(timeline["time"], utc=True, errors="coerce", format="ISO8601")
            figure = px.scatter(
                timeline.dropna(subset=["time"]), x="time", y="type", color="type",
                hover_data={"description": True, "actor": True},
                labels={"time": "Time (UTC)", "type": "Event"},
            )
            figure.update_layout(height=280, showlegend=False, margin={"l": 8, "r": 8, "t": 8, "b": 8})
            chart_view(figure, width="stretch", key=f"timeline_{incident.id}")
            st.caption("Dataset events use the CSV's timestamps; analyst events use the time they were recorded.")
            st.dataframe(timeline.sort_values("time"), hide_index=True, width="stretch", height=260)
        for note in incident.notes:
            st.markdown(f"**{note['time']} · {note['actor']}**")
            st.text(note["text"])
        text = st.text_area("Add a note", key=f"incident_note_{incident.id}", max_chars=4000)
        if st.button("Save note", key=f"save_note_{incident.id}"):
            _attempt(lambda: store.add_note(incident.id, text), "Note saved.")

    with manage_tab:
        allowed = sorted(TRANSITIONS.get(incident.status, set()), key=STATUSES.index)
        target = st.selectbox("Move to status", allowed, key=f"status_{incident.id}")
        status_note = st.text_input("Status note (required for false positives)", key=f"status_note_{incident.id}")
        if st.button("Update status", key=f"update_status_{incident.id}"):
            _attempt(lambda: store.set_status(incident.id, target, note=status_note), f"Status set to {target}.")
        severity = st.selectbox("Change severity", SEVERITIES, index=SEVERITIES.index(incident.severity),
                                key=f"severity_{incident.id}")
        justification = st.text_input("Justification", key=f"justification_{incident.id}")
        if st.button("Update severity", key=f"update_severity_{incident.id}"):
            _attempt(lambda: store.set_severity(incident.id, severity, justification=justification),
                     f"Severity set to {severity}.")

    with export_tab:
        st.caption("Reports include the executive summary, technical evidence, risk assessment, IOCs, ATT&CK, "
                   "D3FEND, actions with approval state, timeline, notes, and limitations.")
        columns = st.columns(3)
        columns[0].download_button("Download HTML report", render_html(incident).encode("utf-8"),
                                   file_name=f"{incident.id}.html", mime="text/html", key=f"html_{incident.id}")
        if columns[1].button("Prepare PDF report", key=f"prepare_pdf_{incident.id}"):
            st.session_state["incident_pdf"] = (incident.id, incident.updated_at, render_pdf(incident))
        pdf = st.session_state.get("incident_pdf")
        if pdf and pdf[0] == incident.id and pdf[1] == incident.updated_at:
            columns[1].download_button("Download PDF report", pdf[2], file_name=f"{incident.id}.pdf",
                                       mime="application/pdf", key=f"pdf_{incident.id}")
        columns[2].download_button("Download JSON", json.dumps(asdict(incident), indent=2, default=str).encode("utf-8"),
                                   file_name=f"{incident.id}.json", mime="application/json", key=f"json_{incident.id}")


def render_incident_management_page(context: dict | None) -> None:
    st.markdown('<div id="soc-incidents"></div>', unsafe_allow_html=True)
    page_header(
        "Incidents",
        "Open, assign and track incidents created from flagged records, with a status history for each.",
        eyebrow="Respond",
    )
    st.caption("Open incidents from flagged records, collect evidence, record analyst decisions, and export reports. "
               "Every change is time-stamped in the incident timeline and the audit log.")
    store = incident_store()
    message = st.session_state.pop("incident_message", None)
    if message:
        (st.success if message[0] == "success" else st.error)(message[1])

    with st.expander("Create an incident", expanded=bool(st.session_state.get("incident_prefill"))
                     or not store.list()):
        if context is None or context.get("results") is None:
            st.info("Run threat detection on the Threat Dashboard to open incidents from flagged records.")
        else:
            _create_form(context, store)

    incidents = store.list()
    if not incidents:
        st.info("No incidents yet.")
        return
    filters = st.columns(2)
    statuses = filters[0].multiselect("Status", STATUSES, key="incident_filter_status", placeholder="All statuses")
    severities = filters[1].multiselect("Severity", SEVERITIES, key="incident_filter_severity", placeholder="All severities")
    shown = [item for item in incidents
             if (not statuses or item.status in statuses) and (not severities or item.severity in severities)]
    st.dataframe(pd.DataFrame([{
        "incident": item.id, "title": item.title, "severity": item.severity, "status": item.status,
        "records": len(item.record_ids), "techniques": ", ".join(t["id"] for t in item.techniques) or "—",
        "risk": (item.risk or {}).get("rating", "Not assessed"), "created": item.created_at, "updated": item.updated_at,
    } for item in shown]), hide_index=True, width="stretch")
    if not shown:
        return
    ids = [item.id for item in shown]
    if st.session_state.get("incident_selected") not in ids:
        st.session_state["incident_selected"] = ids[0]
    selected = st.selectbox("Open incident", ids, key="incident_selected")
    _detail(store, selected)
