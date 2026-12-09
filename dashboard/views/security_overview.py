"""Security Overview: the situation for the uploaded dataset in one asymmetric view.

Layout: a headline statement and ticker band, then a wide analytical column
(trend, confidence, techniques) beside a narrow column of what to act on
(critical findings, severity composition, dataset and model state). Every
number comes from the session's dataset, detection run, ATT&CK mapping,
incident store or intelligence history; panels without data say why.
"""

from __future__ import annotations

from html import escape

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.alerts import notification_item_html, notification_list_html
from dashboard.ui import (
    chart_view, empty_state, kv, page_header, section, severity_strip, situation,
)
from dashboard.views.incident_management import incident_store
from dashboard.views.mitre_attack import mapping_report
from dashboard.views.threat_intelligence import _shared_backend, render_intel_statistics
from src.soc_visualizations import SEVERITY_COLORS
from src.timestamps import infer_dayfirst, parse_timestamps

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SIGNAL_ORDER = ["Very strong", "Strong", "Moderate", "Weak"]


def _goto(page: str, label: str, key: str, column=st, **options) -> None:
    if column.button(label, key=key, **options):
        st.session_state["_soc_next_app_page"] = page
        st.rerun()


def _coverage(coverage: dict) -> None:
    section(
        "Data coverage",
        "What this CSV can support. Sections that need missing fields stay empty instead of showing invented values.",
    )
    rows = [
        ("Ground-truth labels", coverage.get("label_column"),
         "Held-out accuracy, supervised evaluation"),
        ("Attack category / label names", coverage.get("attack_type_column"),
         "Attack types in alerts, ATT&CK label mapping"),
        ("Source and destination IP", coverage.get("source_ip_column") and coverage.get("destination_ip_column"),
         "Host graph, IP context in alerts, threat-intelligence lookups"),
        ("Destination port", coverage.get("destination_port_column"),
         "ATT&CK traffic-pattern rules (with source IP)"),
        ("Timestamp", coverage.get("timestamp_column"),
         "Anomaly trends, time filters, attack timeline"),
        ("Latitude / longitude", coverage.get("geo_columns"),
         "Global threat map markers and routes"),
    ]
    st.dataframe(
        pd.DataFrame([
            {
                "field": name,
                "status": "Available" if value else "Not in this CSV",
                "column": value if isinstance(value, str) else ("Yes" if value else "—"),
                "enables": enables,
            }
            for name, value, enables in rows
        ]),
        hide_index=True, width="stretch",
    )


def _trend(dataset, flagged, timestamp_column) -> None:
    section("Suspicious activity trend", "Flagged records over dataset time, by triage severity.")
    if not timestamp_column:
        empty_state("No timestamps", "This CSV has no timestamp column, so trends over time cannot be shown.")
        return
    if flagged.empty:
        empty_state("Nothing flagged", "The detection run flagged no records, so there is no trend to plot.")
        return
    times = parse_timestamps(
        dataset.loc[flagged.index, timestamp_column], dayfirst=infer_dayfirst(dataset[timestamp_column]),
    )
    trend = pd.DataFrame({"time": times, "severity": flagged["severity"]}).dropna()
    if trend.empty:
        empty_state("Unreadable timestamps", "Timestamps could not be parsed for the flagged records.")
        return
    span = trend["time"].max() - trend["time"].min()
    freq = "1min" if span <= pd.Timedelta(hours=2) else "1h" if span <= pd.Timedelta(days=3) else "1D"
    series = (
        trend.assign(time=trend["time"].dt.floor(freq))
        .groupby(["time", "severity"]).size().rename("records").reset_index()
    )
    figure = px.area(
        series, x="time", y="records", color="severity",
        color_discrete_map=SEVERITY_COLORS, category_orders={"severity": SEVERITIES},
        labels={"time": "Dataset time", "records": "Flagged records", "severity": "Severity"},
    )
    figure.update_traces(line={"width": 1.2})
    figure.update_layout(height=300, hovermode="x unified")
    chart_view(figure, width="stretch", key="overview_trend")


def _distribution(results) -> None:
    st.markdown("#### Anomaly distribution")
    scores = pd.to_numeric(results["anomaly_score"], errors="coerce")
    frame = pd.DataFrame({
        "score": scores, "Class": ["Suspicious" if value == -1 else "Normal" for value in results["prediction"]],
    }).dropna()
    if frame.empty:
        st.caption("No finite anomaly scores to plot.")
        return
    figure = px.histogram(
        frame, x="score", color="Class", nbins=60, barmode="overlay", opacity=.85,
        color_discrete_map={"Suspicious": "#00D9FF", "Normal": "#2E4763"},
        category_orders={"Class": ["Normal", "Suspicious"]},
        labels={"score": "Anomaly score", "count": "Records"},
    )
    figure.update_yaxes(title="Records")
    figure.update_layout(height=220)
    chart_view(figure, width="stretch", key="overview_distribution")


def _confidence(flagged) -> None:
    st.markdown("#### Detection confidence")
    if "signal_strength" not in flagged or flagged.empty:
        st.caption("Run detection again to compute reference-based signal strength.")
        return
    signal = flagged["signal_strength"].value_counts().reindex(SIGNAL_ORDER, fill_value=0)
    figure = go.Figure(go.Bar(
        x=signal.values, y=signal.index, orientation="h", marker={"color": "#9B6DFF"},
        text=[f"{value:,}" for value in signal.values], textposition="outside", cliponaxis=False,
        hovertemplate="%{y}: %{x:,} flagged records<extra></extra>",
    ))
    figure.update_yaxes(autorange="reversed", title=None)
    figure.update_xaxes(title="Flagged records", showgrid=False)
    figure.update_layout(height=220)
    chart_view(figure, width="stretch", key="overview_confidence")
    st.caption("Signal strength ranks unusualness against the reference rows; it is not a probability of attack.")


def _techniques(report) -> None:
    st.markdown("#### ATT&CK techniques with evidence")
    summary = report.technique_summary() if report is not None else pd.DataFrame()
    if summary.empty:
        st.caption("No flagged records have ATT&CK evidence (labels or traffic patterns).")
        return
    top = summary.head(8).sort_values("records")
    figure = px.bar(
        top, x="records", y="technique_id", orientation="h", hover_data={"technique": True},
        labels={"records": "Mapped flagged records", "technique_id": "Technique"},
        color_discrete_sequence=["#397BFF"],
    )
    figure.update_layout(height=220)
    chart_view(figure, width="stretch", key="overview_techniques")


def _critical_findings(dataset, flagged, columns) -> None:
    section("Critical findings", "Highest-scoring Critical and High records.")
    priority = flagged.loc[flagged["severity"].isin(["Critical", "High"])].sort_values(
        "anomaly_score", ascending=False
    ).head(6)
    if priority.empty:
        empty_state("None", "No Critical or High records in this run.")
        return
    attack, source, destination = columns.get("attack_type"), columns.get("source_ip"), columns.get("destination_ip")
    items = []
    for index, row in priority.iterrows():
        label = dataset.loc[index, attack] if attack else None
        meta = [("#", index)]
        if source:
            meta.append(("src", dataset.loc[index, source]))
        if destination:
            meta.append(("dst", dataset.loc[index, destination]))
        items.append(notification_item_html(
            row["severity"], str(label) if attack and pd.notna(label) else f"Record #{index}",
            meta=meta, score=f"{float(row['anomaly_score']):.4f}",
        ))
    st.html(notification_list_html(items))
    _goto("Security Events", "Triage in Security Events", "overview_goto_triage")


def _recent_investigations() -> None:
    section("Recent investigations", "Incidents opened from detections, most recently updated first.")
    try:
        incidents = sorted(incident_store().list(), key=lambda item: item.updated_at, reverse=True)[:5]
    except Exception:  # the store is optional context here; the Incidents page reports errors
        incidents = []
    if not incidents:
        empty_state("No incidents yet", "Open an incident from flagged records on the Incidents page.")
        return
    st.html(notification_list_html([
        notification_item_html(
            incident.severity, incident.title,
            meta=[("id", incident.id), ("records", f"{len(incident.record_ids):,}"),
                  ("updated", str(incident.updated_at)[:16].replace("T", " "))],
            status=incident.status,
        )
        for incident in incidents
    ]))


def render_security_overview_page(dataset, context: dict | None, coverage: dict | None) -> None:
    st.markdown('<div id="soc-security-overview"></div>', unsafe_allow_html=True)
    page_header(
        "Overview",
        "The situation in the uploaded dataset: what was flagged, how severe and how certain, and where to look next. "
        "A dataset analysis summary, not live telemetry.",
        eyebrow="Monitor",
    )

    if dataset is None:
        empty_state(
            "No dataset loaded",
            "Upload a network traffic CSV on Threat Hunting. This view then summarises detections, ATT&CK "
            "evidence, incidents and intelligence for that file.",
        )
        _goto("Threat Dashboard", "Go to Threat Hunting", "overview_goto_dashboard")
        return

    context = context or {}
    results = context.get("results")
    report = mapping_report(context.get("mitre")) if context else None
    flagged = results.loc[results["prediction"] == -1] if results is not None else None
    info = context.get("info") or {}
    dataset_name = info.get("dataset_name") or st.session_state.get("uploaded_dataset_name", "uploaded CSV")

    if flagged is None:
        situation(
            f"{len(dataset):,} <span>records loaded · detection not run</span>",
            f"<b>{escape(str(dataset_name))}</b> is profiled. Run detection on Threat Hunting to populate this view.",
        )
    else:
        critical = int((flagged["severity"] == "Critical").sum())
        situation(
            f"{len(flagged):,} <span>of {len(results):,} records flagged</span>"
            + (f" · <em>{critical:,} critical</em>" if critical else ""),
            f"<b>{escape(str(info.get('model_name', 'Anomaly detector')))}</b> on <b>{escape(str(dataset_name))}</b> · "
            f"prediction rate {len(flagged) / max(len(results), 1) * 100:.2f}% (share flagged, not accuracy).",
        )

    kpis = st.columns(5)
    kpis[0].metric("Records analysed", f"{len(dataset):,}")
    if flagged is None:
        kpis[1].metric("Flagged", "Run detection")
        kpis[2].metric("Critical + High", "—")
    else:
        kpis[1].metric(
            "Flagged", f"{len(flagged):,}",
            help=f"Prediction rate {len(flagged) / max(len(results), 1) * 100:.2f}% (share flagged; not accuracy).",
        )
        kpis[2].metric("Critical + High", f"{int(flagged['severity'].isin(['Critical', 'High']).sum()):,}")
    kpis[3].metric(
        "ATT&CK techniques",
        f"{report.technique_summary()['technique_id'].nunique()}" if report is not None else "—",
        help="Techniques with evidence (dataset label or traffic pattern).",
    )
    heldout = (context.get("heldout_accuracy") or "").split(" on ")[0] or "Not measured"
    kpis[4].metric(
        "Held-out accuracy", heldout,
        help="Only from a supervised held-out evaluation; never inferred from anomaly scores.",
    )

    main, side = st.columns([1.75, 1], gap="large")
    with main:
        if flagged is None:
            section("Suspicious activity trend")
            empty_state("Detection not run", "Run threat detection on Threat Hunting to populate the analysis.")
            _goto("Threat Dashboard", "Go to Threat Hunting", "overview_goto_detection")
        else:
            _trend(dataset, flagged, (coverage or {}).get("timestamp_column"))
            _distribution(results)
            left, right = st.columns(2, gap="medium")
            with left:
                _confidence(flagged)
            with right:
                _techniques(report)
        _recent_investigations()
    with side:
        if flagged is not None:
            _critical_findings(dataset, flagged, context.get("columns") or {})
            section("Severity composition")
            severity_strip(
                {**flagged["severity"].value_counts().to_dict(), "Normal": len(results) - len(flagged)},
                len(results),
            )
        section("Ingestion")
        profile = st.session_state.get("dataset_profile")
        health = [("Status", "Scored by model" if flagged is not None else "Profiled · awaiting detection"),
                  ("File", dataset_name, "mono"), ("Records", f"{len(dataset):,}", "mono"),
                  ("Columns", f"{dataset.shape[1]:,}", "mono")]
        if profile is not None:
            health += [("Missing cells", f"{profile.missing_cells:,}", "mono"),
                       ("Duplicate rows", f"{profile.duplicate_rows:,}", "mono")]
        health += [
            ("Label column", (coverage or {}).get("label_column") or "none"),
            ("Timestamps", (coverage or {}).get("timestamp_column") or "none"),
        ]
        kv(health)
        if flagged is not None:
            section("Model")
            kv([
                ("Model", info.get("model_name", "—")),
                ("Reference", info.get("reference_mode", "—")),
                ("Fit rows", f"{info.get('training_records', 0):,}", "mono"),
                ("Held-out accuracy", heldout),
                ("Run id", info.get("run_id", "not saved"), "mono"),
            ])

    intel_col, coverage_col = st.columns([1, 1.6], gap="large")
    with intel_col:
        section("Threat intelligence", "Indicators checked so far, by aggregate verdict.")
        _providers, store = _shared_backend()
        render_intel_statistics(store.history(limit=1000), key="overview_intel")
    with coverage_col:
        _coverage(coverage or {})

    st.markdown("#### Investigation shortcuts")
    links = st.columns(5)
    for column, (page, label) in zip(links, (
        ("Security Events", "Triage alerts"),
        ("Network Analysis", "Network analysis"),
        ("Anomaly Detection", "Model analysis"),
        ("MITRE ATT&CK", "ATT&CK matrix"),
        ("Incident Management", "Incidents"),
    )):
        _goto(page, label, f"overview_link_{page}", column, width="stretch")
