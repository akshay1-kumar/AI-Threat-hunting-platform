"""Security Overview page: one summary across detection, ATT&CK, and intelligence."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.ui import chart_view, page_header

from dashboard.views.mitre_attack import mapping_report
from dashboard.views.threat_intelligence import _shared_backend, render_intel_statistics
from src.soc_visualizations import SEVERITY_COLORS
from src.timestamps import infer_dayfirst, parse_timestamps

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SIGNAL_ORDER = ["Very strong", "Strong", "Moderate", "Weak"]
SIGNAL_COLORS = {"Very strong": "#9B6DFF", "Strong": "#FF9F43", "Moderate": "#FACC15", "Weak": "#60A5FA"}


def _layout(figure, height=300):
    figure.update_layout(
        height=height, margin={"l": 8, "r": 8, "t": 8, "b": 8},
        )
    return figure


def _goto(page: str, label: str, key: str, column=st) -> None:
    if column.button(label, key=key, width="stretch"):
        st.session_state["_soc_next_app_page"] = page
        st.rerun()


def _coverage(coverage: dict) -> None:
    st.subheader("Data coverage")
    st.caption(
        "What this CSV can support. Sections that need missing fields stay empty instead "
        "of showing invented values."
    )
    rows = [
        ("Ground-truth labels", coverage.get("label_column"),
         "Held-out accuracy, supervised evaluation"),
        ("Attack category / label names", coverage.get("attack_type_column"),
         "Attack types in alerts, ATT&CK label mapping"),
        ("Source and destination IP", coverage.get("source_ip_column") and coverage.get("destination_ip_column"),
         "IP context in alerts, threat-intelligence lookups"),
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


def render_security_overview_page(dataset, context: dict | None, coverage: dict | None) -> None:
    st.markdown('<div id="soc-security-overview"></div>', unsafe_allow_html=True)
    page_header(
        "Overview",
        "Posture at a glance for the uploaded dataset: what was flagged, how severe, and where to look next.",
        eyebrow="Monitor",
    )
    st.caption("Dataset analysis summary across detection, ATT&CK mapping, and threat intelligence. Not live telemetry.")

    if dataset is None:
        st.info("Upload a CSV on the Threat Dashboard to start.")
        _goto("Threat Dashboard", "Go to the Threat Dashboard", "overview_goto_dashboard")
        return

    results = (context or {}).get("results")
    report = mapping_report((context or {}).get("mitre")) if context else None
    flagged = results.loc[results["prediction"] == -1] if results is not None else None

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
    kpis[4].metric(
        "Held-out accuracy",
        ((context or {}).get("heldout_accuracy") or "").split(" on ")[0] or "Not measured",
        help="Only from a supervised held-out evaluation; never inferred from anomaly scores.",
    )

    if flagged is None:
        st.info("Run threat detection on the Threat Dashboard to populate the charts below.")
        _goto("Threat Dashboard", "Go to the Threat Dashboard", "overview_goto_detection")
    else:
        left, right = st.columns(2)
        with left:
            st.markdown("#### Threat severity distribution")
            counts = flagged["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
            if counts.sum():
                figure = px.pie(
                    names=counts.index, values=counts.values, hole=0.55, color=counts.index,
                    color_discrete_map=SEVERITY_COLORS,
                )
                figure.update_traces(sort=False, textinfo="label+value")
                chart_view(_layout(figure), width="stretch", key="overview_severity")
            else:
                st.info("No flagged records.")
        with right:
            st.markdown("#### Detection confidence")
            if "signal_strength" in flagged and not flagged.empty:
                signal = flagged["signal_strength"].value_counts().reindex(SIGNAL_ORDER, fill_value=0)
                figure = px.bar(
                    x=signal.index, y=signal.values, color=signal.index,
                    color_discrete_map=SIGNAL_COLORS,
                    labels={"x": "Signal strength vs reference traffic", "y": "Flagged records"},
                )
                figure.update_layout(showlegend=False)
                chart_view(_layout(figure), width="stretch", key="overview_confidence")
                st.caption("Signal strength ranks unusualness; it is not a probability of attack.")
            else:
                st.info("Run detection again to compute confidence indicators.")

        left, right = st.columns(2)
        with left:
            st.markdown("#### Network anomaly trend")
            timestamp_column = (coverage or {}).get("timestamp_column")
            if timestamp_column and not flagged.empty:
                times = parse_timestamps(
                    dataset.loc[flagged.index, timestamp_column],
                    dayfirst=infer_dayfirst(dataset[timestamp_column]),
                )
                trend = pd.DataFrame({"time": times, "severity": flagged["severity"]}).dropna()
                if trend.empty:
                    st.info("Timestamps could not be parsed for the flagged records.")
                else:
                    span = trend["time"].max() - trend["time"].min()
                    freq = "1min" if span <= pd.Timedelta(hours=2) else "1h" if span <= pd.Timedelta(days=3) else "1D"
                    series = (
                        trend.assign(time=trend["time"].dt.floor(freq))
                        .groupby(["time", "severity"]).size().rename("records").reset_index()
                    )
                    figure = px.line(
                        series, x="time", y="records", color="severity", markers=True,
                        color_discrete_map=SEVERITY_COLORS, category_orders={"severity": SEVERITIES},
                        labels={"time": "Dataset time (UTC)", "records": "Flagged records", "severity": "Severity"},
                    )
                    chart_view(_layout(figure), width="stretch", key="overview_trend")
            else:
                st.info("This CSV has no timestamp column, so trends over time cannot be shown.")
        with right:
            st.markdown("#### Attack technique distribution")
            summary = report.technique_summary() if report is not None else pd.DataFrame()
            if summary.empty:
                st.info("No flagged records have ATT&CK evidence (labels or traffic patterns).")
            else:
                top = summary.head(8).sort_values("records")
                figure = px.bar(
                    top, x="records", y="technique_id", orientation="h",
                    hover_data={"technique": True},
                    labels={"records": "Mapped flagged records", "technique_id": "ATT&CK technique"},
                    color_discrete_sequence=["#39D5FF"],
                )
                chart_view(_layout(figure), width="stretch", key="overview_techniques")

    st.markdown("#### Threat intelligence statistics")
    _providers, store = _shared_backend()
    render_intel_statistics(store.history(limit=1000), key="overview_intel")

    _coverage(coverage or {})

    st.markdown("#### Go to")
    links = st.columns(4)
    for column, (page, label) in zip(links, (
        ("Threat Dashboard", "Detection & alerts"),
        ("MITRE ATT&CK", "ATT&CK matrix"),
        ("Threat Intelligence", "Threat intelligence"),
        ("Incident Management", "Incidents"),
    )):
        _goto(page, label, f"overview_link_{page}", column)
