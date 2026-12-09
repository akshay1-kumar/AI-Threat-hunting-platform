
import sys
import hashlib
import logging
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v2 as components_v2
from sklearn.model_selection import GroupShuffleSplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# Handlers below show a short message in the UI; the full traceback goes to
# the server log (the terminal running Streamlit) for diagnosis.
LOGGER = logging.getLogger("ai_threat_hunting.dashboard")
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.feature_selector import select_features
from src.anomaly_detector import train_detector, predict_anomalies
from src.explainer import explain_record
from src.evaluator import (
    LABEL_COLUMNS as EVALUATOR_LABEL_COLUMNS,
    detect_label_column,
    evaluate_torch_autoencoder,
    evaluate_supervised_model,
    get_unmapped_label_counts,
    normalize_dataset_labels,
    prepare_features,
)
from src.soc_visualizations import (
    SEVERITY_COLORS,
    SEVERITY_ORDER,
    assign_relative_severity,
    build_geospatial_threats,
    find_traffic_column,
    make_global_threat_map,
)
from src.soc_dashboard_queue import select_ranked_events_per_severity
from src.model_comparison import reference_percentiles, signal_strength
from src.dataset_profile import BENIGN_VALUES, build_profile
from src.timestamps import infer_dayfirst, parse_timestamps
from src.run_registry import save_run
from src.safe_output import csv_export_bytes, escape_markdown
from dashboard.views.threat_intelligence import render_threat_intelligence_page
from dashboard.views.mitre_attack import render_mitre_attack_page
from dashboard.views.mitre_defend import render_mitre_defend_page
from dashboard.views.model_performance import render_model_performance_page
from dashboard.views.security_overview import render_security_overview_page
from dashboard.views.incident_management import render_incident_management_page
from dashboard.views.reports import render_reports_page
from dashboard import chart_theme  # registers the Plotly template; also used for glow colours
from html import escape

from dashboard.alerts import (
    alert_card_html, alert_footer, alert_modal, metadata_grid_html, notification_item_html,
    notification_list_html,
)
from dashboard.ui import (
    PAGE_LABELS, chart, empty_state, inject_design_system, kv, page_header,
    pane, pane_title, render_brand, section, severity_strip, situation, topbar_html,
)


# =====================================================
# PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="AI Threat Hunting Platform",
    page_icon=":material/security:",
    layout="wide"
)


# =====================================================
# CUSTOM STYLING
# Design system: dashboard/design_system.css (components), dashboard/chart_theme.py
# (Plotly template, registered on import) and .streamlit/config.toml (tokens).
inject_design_system()


SOC_COMPONENT_DIST = Path(__file__).with_name("components") / "soc_control_room" / "dist"


@st.cache_resource(show_spinner=False)
def _registered_soc_control_room(build_fingerprint):
    """Register one cached React bundle version with Streamlit Components v2."""
    css = (SOC_COMPONENT_DIST / "soc-control-room.css").read_text(encoding="utf-8")
    javascript = (SOC_COMPONENT_DIST / "soc-control-room.js").read_text(encoding="utf-8")
    return components_v2.component(
        f"soc_control_room_{build_fingerprint}",
        html='<div class="soc-control-room-root" data-soc-control-room-root></div>',
        css=css,
        js=javascript,
        isolate_styles=True,
    )


@st.cache_data(show_spinner=False)
def _component_asset_hash(css_mtime_ns, js_mtime_ns):
    """Hash of the built bundle; recomputed only when the files change."""
    css_path = SOC_COMPONENT_DIST / "soc-control-room.css"
    js_path = SOC_COMPONENT_DIST / "soc-control-room.js"
    return hashlib.sha256(css_path.read_bytes() + js_path.read_bytes()).hexdigest()[:16]


def render_soc_control_room(data):
    """Render the bundled React event board with a build-aware component key."""
    asset_hash = _component_asset_hash(
        (SOC_COMPONENT_DIST / "soc-control-room.css").stat().st_mtime_ns,
        (SOC_COMPONENT_DIST / "soc-control-room.js").stat().st_mtime_ns,
    )
    return _registered_soc_control_room(asset_hash)(
        data=data,
        key=f"soc-control-room-{asset_hash}",
        height="content",
        on_investigate_change=lambda: None,
    )


def render_soc_chart(figure, **options):
    """Render a Plotly figure through the shared chart component (dashboard/ui.py)."""
    options.pop("theme", None)
    key = options.pop("key", None) or f"chart-{id(figure)}"
    return chart(figure, key=key, **options)


# CONSTANTS
# =====================================================

def identify_benign_records(df, label_column):
    """Identify benign records using recognised label values."""

    if label_column is None:
        return None

    labels = (
        df[label_column]
        .astype("string")
        .str.strip()
        .str.lower()
    )

    return labels.isin(BENIGN_VALUES)


CAPABILITY_LABELS = {
    "supports_anomaly_detection": "Anomaly detection",
    "supports_network_analysis": "Network traffic analysis",
    "supports_source_destination_analysis": "Source / destination analysis",
    "supports_timeline_analysis": "Timeline",
    "supports_attack_distribution": "Attack distribution",
    "supports_geographical_analysis": "Geographical map",
}
FIELD_LABELS = {
    "source_ip": "Source IP", "destination_ip": "Destination IP", "source_port": "Source port",
    "destination_port": "Destination port", "protocol": "Protocol", "timestamp": "Timestamp",
    "source_latitude": "Source latitude", "source_longitude": "Source longitude",
    "destination_latitude": "Destination latitude", "destination_longitude": "Destination longitude",
    "latitude": "Latitude", "longitude": "Longitude", "source_country": "Source country",
    "destination_country": "Destination country", "attack_type": "Attack category",
    "severity": "Severity", "bytes": "Bytes", "packets": "Packets", "duration": "Duration",
}


def render_capability_panel(profile):
    """Which analyses this CSV supports, which fields were recognised, and why others are hidden."""
    supported = [label for key, label in CAPABILITY_LABELS.items() if profile.supports(key)]
    hidden = [profile.reason(key) for key in CAPABILITY_LABELS if not profile.supports(key)]
    st.caption("Supported for this file: " + (" · ".join(supported) if supported else "dataset statistics only"))
    with st.expander(f"Data capabilities · {len(supported)} of {len(CAPABILITY_LABELS)} analyses available"):
        recognised = [
            {"Field": FIELD_LABELS.get(role, role), "Column": check.column}
            for role, check in profile.fields.items() if check.valid
        ]
        if recognised:
            st.dataframe(pd.DataFrame(recognised), hide_index=True, width="stretch")
        else:
            st.caption("No network, time, or location fields were recognised.")
        if profile.label_column:
            st.caption(f"Label column: {escape_markdown(str(profile.label_column))}")
        st.caption(
            f"{len(profile.ml_feature_columns):,} numeric columns are usable as model features. "
            "Column names are matched using config/column_aliases.json and every match is "
            "checked against the values (IP format, coordinate ranges, parseable times)."
        )
        for reason in hidden:
            st.caption(escape_markdown(reason))
        for warning in profile.warnings:
            st.caption(f"Data quality: {escape_markdown(warning)}")


def failure_message(action, error):
    """User-facing text for a caught exception; details stay in the server log.

    ValueError messages in this project are written for users (validation
    failures). Anything else is unexpected and its text could expose internals.
    """
    if isinstance(error, MemoryError):
        return f"{action}: not enough memory for this file. Try a smaller sample."
    if isinstance(error, ValueError) and str(error).strip():
        return f"{action}: {error}"
    return f"{action} because of an unexpected error. Details were written to the server log."


def current_profile(dataset):
    """Capability profile of the uploaded dataset (src/dataset_profile.py).

    Built once per upload; a frame without the profiled columns (for example a
    test frame) gets its own profile.
    """
    profile = st.session_state.get("dataset_profile")
    if profile is not None and all(
        check.column in dataset.columns for check in profile.fields.values() if check.valid
    ) and profile.columns <= len(dataset.columns):
        return profile
    return build_profile(dataset, label_column=detect_label_column(dataset))


def dataset_column(dataset, role):
    """Column validated for ``role`` (source_ip, timestamp, ...) or None."""
    if dataset is None:
        return None
    column = current_profile(dataset).column(role)
    return column if column in dataset.columns else None


def find_attack_type_column(df, label_column=None):
    """Attack category column: explicit category, or a label naming attacks."""
    return dataset_column(df, "attack_type")


def normalize_column_name(column):
    return " ".join(
        str(column).strip().lower().replace("_", " ").replace("-", " ").split()
    )


def display_record_value(value):
    if value is None or pd.isna(value):
        return "Not provided"
    return str(value).strip() or "Not provided"


def is_benign_label(value):
    """True when a dataset label value means normal traffic."""
    if value is None or pd.isna(value):
        return False
    return str(value).strip().lower() in BENIGN_VALUES | {"normal traffic"}


def dataset_times(dataset, column, index=None):
    """Parsed timestamps for ``column``, parsed once per upload and reused.

    Day-first is decided from the whole column (src/timestamps.py), so every
    view of the same column agrees. ``index`` selects a subset of records.
    """
    cache = st.session_state.setdefault("parsed_timestamp_cache", {})
    key = (st.session_state.get("dataset_fingerprint"), id(dataset), column, len(dataset))
    if key not in cache:
        cache[key] = parse_timestamps(dataset[column], dayfirst=infer_dayfirst(dataset[column]))
    parsed = cache[key]
    return parsed if index is None else parsed.loc[index]


def map_by_unique(series, function):
    """``series.map(function)`` evaluated once per distinct value.

    Label columns hold a handful of distinct values across many rows, so this
    avoids one Python call per record on large uploads. Missing values are
    passed to ``function`` as None.
    """
    codes, uniques = pd.factorize(series, use_na_sentinel=True)
    lookup = np.array([function(value) for value in uniques] + [function(None)], dtype=object)
    return pd.Series(lookup[codes], index=series.index)


def describe_dataset_label(value):
    """Show a dataset label as an event type without implying an attack.

    A flagged record that the dataset labels "Benign" has no attack type; the
    bare word in an "Event type" field read as if the type were missing.
    """
    text = display_record_value(value)
    if is_benign_label(value):
        return f"{text} (dataset label: no attack)"
    return text


def dismiss_priority_alert_popup():
    """Clear the alert when an analyst closes the modal with Escape or its X."""
    st.session_state.pop("soc_alert_popup", None)


@alert_modal("Threat alert · dataset analysis", on_dismiss=dismiss_priority_alert_popup)
def render_priority_alert_popup(alert):
    """The new highest-priority alert of a detection run, in the shared alert layout."""
    record_index = alert["record_index"]
    with st.container(key="soc-alert-popup-panel"):
        st.html(alert_card_html(
            alert["severity"],
            f"{alert['severity']} severity threat candidate",
            kicker="Priority review · dataset analysis",
            description=(
                "A suspicious network record was flagged for analyst review. Investigate before taking "
                "action: this is a model lead, not proof of compromise or a live alert."
            ),
            metadata=[
                (label, value, "" if label == "Event type" else "mono")
                for label, value in alert["details"]
            ] + [("Record", f"#{record_index}", "mono")],
        ))
        clicked = alert_footer(
            [
                {"label": "Review later", "key": f"popup_dismiss_{record_index}"},
                {"label": "Acknowledge alert", "key": f"popup_acknowledge_{record_index}"},
                {"label": "Investigate threat", "key": f"popup_investigate_{record_index}", "type": "primary"},
            ],
            key="priority",
            note="Severity is a relative triage tier among flagged records.",
        )
    if clicked[f"popup_investigate_{record_index}"]:
        st.session_state["investigation_anomaly_record"] = record_index
        st.session_state["investigation_severity_filter"] = alert["severity"]
        st.session_state["_soc_next_app_page"] = "Investigate Threats & Remedies"
        st.session_state.pop("soc_alert_popup", None)
        st.rerun()
    if clicked[f"popup_acknowledge_{record_index}"]:
        acknowledged = st.session_state.setdefault("soc_acknowledged_alert_ids", set())
        acknowledged.add(alert["alert_id"])
        st.session_state.pop("soc_alert_popup", None)
        st.rerun()
    if clicked[f"popup_dismiss_{record_index}"]:
        st.session_state.pop("soc_alert_popup", None)
        st.rerun()


def build_anomaly_flag_reason(selected, deviations, known_patterns, reference_is_benign=True):
    model_name = selected.get("model_name", "Isolation Forest")
    if model_name == "PyTorch Deep Autoencoder":
        threshold = selected.get("detection_threshold")
        reasons = [
            "The PyTorch deep autoencoder marked this record as unusual. "
            f"Mean scaled squared reconstruction error: {selected['anomaly_score']:.6f}. "
            f"Relative anomaly percentile: {selected['anomaly_percentile']:.2f}%."
        ]
        if threshold is not None and np.isfinite(threshold):
            reasons.append(
                f"It met or exceeded the validation-reference cutoff {threshold:.6f}."
            )
    else:
        reasons = [
            "Isolation Forest marked this record as anomalous.",
            f"Anomaly score: {selected['anomaly_score']:.6f}; "
            f"relative anomaly percentile: {selected['anomaly_percentile']:.2f}%.",
        ]
    if not deviations.empty:
        top_deviations = deviations.nlargest(3, "robust_deviation")
        feature_summary = ", ".join(
            f"{row['feature']} (deviation {row['robust_deviation']:.2f})"
            for _, row in top_deviations.iterrows()
        )
        reasons.append(
            "Largest differences from the "
            + ("benign reference: " if reference_is_benign else "unlabelled reference data: ")
            +             f"{feature_summary}."
        )
    if known_patterns:
        pattern_names = ", ".join(item["pattern"] for item in known_patterns)
        reasons.append(
            f"Known-pattern checks raised these review hints: {pattern_names}."
        )
    reasons.append(
        "These signals explain model unusualness; they do not prove attack causation."
    )
    return " ".join(reasons)


def render_investigation_documentation(
    dataset,
    record,
    record_id,
    event_type,
    why_flagged,
    case_key,
):
    """Show and save the requested investigation fields for the selected row."""
    source_column = dataset_column(dataset, "source_ip")
    time_column = dataset_column(dataset, "timestamp")
    source_ip = (
        display_record_value(record[source_column])
        if source_column is not None
        else "Not provided by dataset"
    )
    activity_time = (
        display_record_value(record[time_column])
        if time_column is not None
        else "Not provided by dataset"
    )
    destination_column = dataset_column(dataset, "destination_ip")
    destination_ip = (
        display_record_value(record[destination_column])
        if destination_column is not None
        else "Not provided by dataset"
    )
    event_type_text = describe_dataset_label(event_type)
    notes_by_case = st.session_state.setdefault("investigation_observations", {})
    notes_key = str(case_key)

    st.markdown("### Investigation Record")
    st.markdown(f"**Source IP address:** {escape_markdown(source_ip)}")
    st.markdown(f"**Destination IP address:** {escape_markdown(destination_ip)}")
    st.markdown(f"**Event type:** {escape_markdown(event_type_text)}")
    st.markdown(f"**Time of activity:** {escape_markdown(activity_time)}")
    st.markdown(f"**Why the event was flagged:** {escape_markdown(why_flagged)}")
    observations = st.text_area(
        "Investigation observations",
        value=notes_by_case.get(notes_key, ""),
        height=140,
        key=f"investigation_observations_{notes_key}",
        placeholder=(
            "Record corroborating logs, affected assets, analyst findings, "
            "and follow-up actions."
        ),
    )

    save_column, download_column = st.columns(2)
    if save_column.button(
        "Save investigation record",
        key=f"save_investigation_record_{notes_key}",
    ):
        notes_by_case[notes_key] = observations.strip()
        st.success("Investigation observations saved for this record.")

    report = pd.DataFrame(
        [
            {
                "record_id": str(record_id),
                "source_ip_address": source_ip,
                "destination_ip_address": destination_ip,
                "event_type": event_type_text,
                "activity_time": activity_time,
                "why_flagged": why_flagged,
                "investigation_observations": observations.strip(),
            }
        ]
    )
    filename_suffix = "".join(
        character if character.isalnum() or character in "-_" else "_"
        for character in notes_key
    )
    download_column.download_button(
        "Download investigation record",
        data=csv_export_bytes(report),
        file_name=f"threat_investigation_{filename_suffix}.csv",
        mime="text/csv",
        key=f"download_investigation_record_{notes_key}",
    )
    st.caption(
        "Saved observations remain available in this session. Download the CSV "
        "to keep a durable copy of the investigation record."
    )


def render_attack_type_distribution(dataset, flagged_indices, label_column, heading):
    """Show dataset-provided attack labels for records flagged by the model.

    Rendered (heading included) only when the profile found an attack category;
    a binary label alone cannot identify the attack type.
    """
    attack_type_column = find_attack_type_column(dataset, label_column)
    if attack_type_column is None:
        return
    st.markdown(f"#### {heading}")

    labels = (
        dataset.loc[flagged_indices, attack_type_column]
        .astype("string")
        .str.strip()
        .replace("", pd.NA)
        .fillna("Unknown / missing")
    )
    if labels.empty:
        st.info("No flagged records are available to group by attack type.")
        return

    counts = (
        labels.value_counts()
        .head(12)
        .sort_values(ascending=True)
        .rename_axis("Dataset attack label")
        .reset_index(name="Flagged records")
    )
    st.caption(
        f"Using '{attack_type_column}' from the uploaded dataset. Counts show "
        "the labels attached to flagged records, including benign labels when present. "
        "They provide context and do not establish what caused an alert."
    )
    # Category colour, not severity: a label says what the dataset calls the
    # record, not how serious it is. Benign labels are shown neutral.
    counts["Kind"] = np.where(
        map_by_unique(counts["Dataset attack label"], is_benign_label).astype(bool), "Benign label", "Attack label"
    )
    fig = px.bar(
        counts,
        x="Flagged records",
        y="Dataset attack label",
        orientation="h",
        color="Kind",
        color_discrete_map={"Attack label": "#9B6DFF", "Benign label": SEVERITY_COLORS["Normal"]},
        labels={"Dataset attack label": "Dataset-provided category"},
    )
    fig.update_yaxes(categoryorder="total ascending")
    fig.update_layout(
        height=max(300, 34 * len(counts)),
        margin={"l": 8, "r": 12, "t": 12, "b": 8},
        showlegend=False,
    )
    render_soc_chart(fig, width="stretch", key="attack_category_chart")


def render_global_threat_map(dataset, results, label_column):
    """Render a global view using only coordinates supplied by the dataset.

    Nothing is drawn unless the capability profile found valid coordinate
    pairs; an empty world map would suggest data that does not exist.
    """
    profile = current_profile(dataset)
    if not profile.supports("supports_geographical_analysis"):
        return
    st.markdown('<div id="soc-global-map"></div>', unsafe_allow_html=True)
    st.subheader("Global Threat Map")
    st.caption(
        "Dataset analysis view · country outlines use bundled Natural Earth data; threat locations and paths require coordinates in the uploaded CSV. IP addresses are never geolocated or simulated here."
    )

    severity_choice = st.selectbox(
        "Map severity", ["All severities", *SEVERITY_ORDER[:-1]], key="map_severity_filter"
    )
    attack_column = find_attack_type_column(dataset, label_column)
    if attack_column is not None:
        flagged_indices = results.index[results["prediction"] == -1]
        attack_options = (
            dataset.loc[flagged_indices, attack_column]
            .astype("string").dropna().str.strip().replace("", pd.NA).dropna()
            .value_counts().head(30).index.astype(str).tolist()
        )
    else:
        attack_options = []
    map_filter_cols = st.columns([1, 1, 2])
    with map_filter_cols[0]:
        attack_choice = st.selectbox(
            "Attack type",
            ["All attack types", *attack_options],
            key="map_attack_filter",
        )
    time_choice = "All records"
    if profile.supports("supports_timeline_analysis"):
        with map_filter_cols[1]:
            time_choice = st.selectbox(
                "Time range",
                ["All records", "Last 1 hour in file", "Last 24 hours in file", "Last 7 days in file"],
                key="map_time_filter",
                help="Relative to the newest timestamp in this uploaded file; this is not a live clock.",
            )
    map_data = build_geospatial_threats(
        dataset,
        results,
        severity_filter=severity_choice,
        attack_type_column=attack_column,
        attack_type_filter=attack_choice,
        time_range=time_choice,
        columns={role: profile.column(role) for role in profile.fields},
    )
    with map_filter_cols[2]:
        if map_data.get("available"):
            st.metric(
                "Mapped suspicious records",
                f"{map_data['filtered_event_count']:,}",
                help="Only flagged CSV records with valid supplied coordinates are plotted.",
            )
    if not map_data.get("available"):
        st.info(map_data.get("reason", "No flagged records with coordinates match these filters."))
        return

    map_selection = render_soc_chart(
        make_global_threat_map(map_data),
        width="stretch",
        key="soc_global_threat_map",
        alt="World map with country boundaries; plotted points only appear when supplied dataset coordinates are available.",
        on_select="rerun",
        selection_mode="points",
        config={"displaylogo": False, "scrollZoom": True},
    )
    selected_map_points = map_selection.selection.points
    if selected_map_points:
        selected_customdata = selected_map_points[-1].get("customdata", [])
        if len(selected_customdata) > 3:
            try:
                selected_record_index = int(selected_customdata[3])
            except (TypeError, ValueError):
                selected_record_index = selected_customdata[3]
            if selected_record_index in dataset.index:
                st.markdown("#### Selected map event")
                selected_event = dataset.loc[selected_record_index]
                st.write(selected_event.to_frame().T)
                if st.button("Investigate selected map event", key="investigate_map_event"):
                    st.session_state["investigation_anomaly_record"] = selected_record_index
                    st.session_state["investigation_severity_filter"] = results.loc[selected_record_index, "severity"]
                    st.session_state["_soc_next_app_page"] = "Investigate Threats & Remedies"
                    st.rerun()
    if map_data.get("routes", pd.DataFrame()).empty:
        st.caption("No source-to-destination paths were drawn because paired endpoint coordinates are not present.")

    country_columns = [
        column for column in (
            map_data.get("source_country_column"),
            map_data.get("destination_country_column"),
        ) if column and column in map_data["events"].columns
    ]
    if country_columns:
        country_data = pd.concat(
            [map_data["events"][column].dropna().astype(str).rename("Country") for column in country_columns],
            ignore_index=True,
        ).value_counts().head(12).rename_axis("Country").reset_index(name="Flagged events")
        if not country_data.empty:
            country_fig = px.bar(
                country_data.sort_values("Flagged events"),
                x="Flagged events", y="Country", orientation="h",
                color_discrete_sequence=[SEVERITY_COLORS["High"]],
            )
            country_fig.update_layout(
                height=max(280, 30 * len(country_data)),
                margin={"l": 6, "r": 8, "t": 8, "b": 8},
                showlegend=False,
            )
            st.markdown("#### Countries in supplied telemetry")
            render_soc_chart(country_fig, width="stretch", key="country_threat_chart")


def render_priority_alert(dataset, results, label_column):
    """Pop up the top new Critical/High alert once per detection run.

    Runs on every Threat Hunting render (not only in the Events tab) so a new
    run's priority alert is shown wherever the analyst is looking.
    """
    source_column = dataset_column(dataset, "source_ip")
    destination_column = dataset_column(dataset, "destination_ip")
    timestamp_column = dataset_column(dataset, "timestamp")
    attack_column = find_attack_type_column(dataset, label_column)
    if st.session_state.pop("soc_new_alerts_pending", False):
        notified = st.session_state.setdefault("soc_notified_alert_ids", set())
        fingerprint = st.session_state.get("dataset_fingerprint", "dataset")
        high_critical = results.loc[
            (results["prediction"] == -1)
            & results["severity"].isin(["Critical", "High"])
        ].copy()
        new_indices = [
            index for index in high_critical.index
            if f"{fingerprint}:{index}" not in notified
        ]
        new_alert_ids = {f"{fingerprint}:{index}" for index in new_indices}
        notified.update(new_alert_ids)
        if new_indices and not st.session_state.get("soc_alert_popup"):
            candidates = high_critical.loc[new_indices].copy()
            candidates["_severity_rank"] = candidates["severity"].map(
                {"Critical": 0, "High": 1}
            )
            candidates = candidates.sort_values(
                ["_severity_rank", "anomaly_score"],
                ascending=[True, False],
                na_position="last",
            )
            record_index = candidates.index[0]
            traffic_record = dataset.loc[record_index]
            severity = str(results.loc[record_index, "severity"])
            attack_value = traffic_record[attack_column] if attack_column else None
            score = results.loc[record_index, "anomaly_score"]
            details = [
                ("Event type", describe_dataset_label(attack_value)),
                (
                    "Source IP address",
                    display_record_value(traffic_record[source_column]) if source_column else "Not provided",
                ),
                (
                    "Destination IP address",
                    display_record_value(traffic_record[destination_column]) if destination_column else "Not provided",
                ),
                (
                    "Time of activity",
                    display_record_value(traffic_record[timestamp_column]) if timestamp_column else "Not provided",
                ),
                ("Anomaly score", f"{float(score):.6g}" if pd.notna(score) else "Not available"),
            ]
            st.session_state["soc_alert_popup"] = {
                "record_index": record_index,
                "severity": severity,
                "alert_id": f"{fingerprint}:{record_index}",
                "details": details,
            }

    priority_alert = st.session_state.get("soc_alert_popup")
    if priority_alert:
        render_priority_alert_popup(priority_alert)


def render_alert_monitoring(dataset, results, label_column):
    """Events workspace: filter rail, alert queue, and an inspector for the focused alert.

    Everything shown comes from the uploaded CSV and the model output; the
    inspector's related-event counts are exact matches on the file's own fields.
    """
    st.markdown('<div id="soc-live-monitoring"></div>', unsafe_allow_html=True)

    source_column = dataset_column(dataset, "source_ip")
    destination_column = dataset_column(dataset, "destination_ip")
    timestamp_column = dataset_column(dataset, "timestamp")
    port_column = dataset_column(dataset, "destination_port")
    protocol_column = dataset_column(dataset, "protocol")
    attack_column = find_attack_type_column(dataset, label_column)
    source_columns = [
        column for column in (source_column, destination_column, timestamp_column, attack_column)
        if column is not None
    ]
    records = dataset.loc[results.index, source_columns].copy() if source_columns else pd.DataFrame(index=results.index)
    model_fields = [column for column in ("prediction", "severity", "anomaly_score", "anomaly_percentile") if column in results]
    for column in model_fields:
        records[f"_model_{column}"] = results[column]
    records["_record_index"] = records.index
    records["_event_type"] = (
        map_by_unique(records[attack_column], describe_dataset_label)
        if attack_column else "Not provided"
    )
    records["_attack_labelled"] = (
        records[attack_column].notna() & ~map_by_unique(records[attack_column], is_benign_label).astype(bool)
        if attack_column else False
    )
    if timestamp_column:
        records["_event_time"] = dataset_times(dataset, timestamp_column, records.index)

    alerts = records.loc[records["_model_prediction"] == -1].copy()

    section(
        "Alert triage",
        "Alerts computed from the uploaded CSV snapshot. Not connected to a live event stream; nothing is blocked "
        "automatically. Keys: J / K move through the queue, I opens the focused alert.",
    )
    if source_column is None and destination_column is None:
        st.info(
            "This CSV has no source or destination IP address columns, so the "
            "alerts cannot show IP addresses. Upload flow data that includes "
            "fields such as 'Src IP' and 'Dst IP' to see them.",
            icon=":material/lan:",
        )

    rail, queue, inspector = st.columns([0.95, 2.05, 1.4], gap="small")

    # ---- Filter rail: only filters this dataset can support --------------
    attack_only = False
    time_filter, source_search, event_filter = "All records", "", "All categories"
    with rail, pane("filters"):
        pane_title("Filters")
        severity_filter = st.multiselect(
            "Severity", ["Critical", "High", "Medium", "Low"],
            default=["Critical", "High"], key="monitor_severity_filter",
        )
        if timestamp_column:
            time_filter = st.selectbox(
                "Time range", ["All records", "Last 1 hour in file", "Last 24 hours in file", "Last 7 days in file"],
                key="monitor_time_filter",
                help="Relative to the latest timestamp in the uploaded file.",
            )
        event_options = sorted(
            alerts["_event_type"].dropna().astype(str).value_counts().head(100).index.tolist()
        )
        event_filter = st.selectbox(
            "Event category", ["All categories", *event_options[:100]], key="monitor_event_filter"
        )
        if source_column:
            source_search = st.text_input(
                "Source IP contains", key="monitor_source_ip_filter", placeholder="e.g. 10.0.0.",
            )
        show_acknowledged_alerts = st.toggle(
            "Show acknowledged", value=True, key="show_acknowledged_alerts"
        )
        if attack_column is not None and not alerts.empty:
            label_counts = (
                map_by_unique(dataset.loc[alerts.index, attack_column], display_record_value).value_counts()
            )
            attack_labelled = int(alerts["_attack_labelled"].sum())
            if attack_labelled:
                attack_only = st.toggle(
                    f"Only dataset-labelled attacks ({attack_labelled:,})",
                    value=False,
                    key="monitor_attack_only",
                    help=(
                        "Uses the uploaded dataset's labels to hide flagged records it "
                        "marks as benign. Labels are not used for model training or thresholds."
                    ),
                )
            st.caption(
                f"Dataset labels ('{attack_column}') on the {len(alerts):,} flagged records: "
                + " · ".join(f"{label} {count:,}" for label, count in label_counts.head(10).items())
            )
            if attack_labelled == 0:
                dataset_attacks = int(
                    (dataset[attack_column].notna() & ~map_by_unique(dataset[attack_column], is_benign_label).astype(bool)).sum()
                )
                if dataset_attacks:
                    st.warning(
                        f"None of the flagged records carries an attack label, although the "
                        f"dataset labels {dataset_attacks:,} records as attacks. The selected "
                        "model missed them in this run; try the other detection model.",
                        icon=":material/report:",
                    )

    filtered = alerts.loc[alerts["_model_severity"].isin(severity_filter)].copy()
    if attack_only:
        filtered = filtered.loc[filtered["_attack_labelled"]]
    if source_column and source_search.strip():
        filtered = filtered.loc[
            filtered[source_column].astype("string").str.contains(source_search.strip(), case=False, na=False, regex=False)
        ]
    if event_filter != "All categories":
        filtered = filtered.loc[filtered["_event_type"] == event_filter]
    time_windows = {
        "Last 1 hour in file": pd.Timedelta(hours=1),
        "Last 24 hours in file": pd.Timedelta(days=1),
        "Last 7 days in file": pd.Timedelta(days=7),
    }
    if time_filter in time_windows and timestamp_column:
        newest = records["_event_time"].max()
        if pd.notna(newest):
            filtered = filtered.loc[filtered["_event_time"] >= newest - time_windows[time_filter]]

    acknowledged = st.session_state.setdefault("soc_acknowledged_alert_ids", set())
    fingerprint = st.session_state.get("dataset_fingerprint", "dataset")
    if not show_acknowledged_alerts:
        visible = filtered.loc[[f"{fingerprint}:{index}" not in acknowledged for index in filtered.index]]
    else:
        visible = filtered

    # ---- Focus: the alert the inspector shows (J/K move it) -------------
    focus = st.session_state.get("soc_focus_alert")
    if focus not in visible.index:
        focus = visible.index[0] if len(visible) else None
    position = visible.index.get_loc(focus) if focus is not None else 0

    def move_focus(step):
        if len(visible):
            st.session_state["soc_focus_alert"] = visible.index[(position + step) % len(visible)]

    # ---- Queue ----------------------------------------------------------
    with queue:
        head = st.columns([3, 1, 1], vertical_alignment="center")
        head[0].markdown(f"**{len(filtered):,} matching alert records** · {len(alerts):,} total flagged records")
        head[1].button("Prev", key="soc_focus_prev", shortcut="K", on_click=move_focus, args=(-1,),
                       width="stretch", disabled=len(visible) < 2, help="Previous alert (K)")
        head[2].button("Next", key="soc_focus_next", shortcut="J", on_click=move_focus, args=(1,),
                       width="stretch", disabled=len(visible) < 2, help="Next alert (J)")
        if filtered.empty:
            st.info("No alerts match the selected filters.")
        # The queue shows the eight highest-scoring visible alerts plus the
        # focused one if J/K moved past them, for whichever severities are selected.
        queue_indices = list(visible.index[:8])
        if focus is not None and focus not in queue_indices:
            queue_indices.append(focus)
        for record_index in queue_indices:
            event = visible.loc[record_index]
            alert_id = f"{fingerprint}:{record_index}"
            is_acknowledged = alert_id in acknowledged
            severity = event["_model_severity"]
            is_focus = record_index == focus
            row_key = f"alertrow-focus-{record_index}" if is_focus else f"alertrow-{record_index}"
            with st.container(key=row_key):
                meta = [("src", display_record_value(event[source_column]) if source_column else "not in this CSV")]
                if destination_column:
                    meta.append(("dst", display_record_value(event[destination_column])))
                if timestamp_column:
                    meta.append(("time", display_record_value(event.get(timestamp_column))))
                meta.append(("#", record_index))
                score_value = event.get("_model_anomaly_score")
                st.html(notification_item_html(
                    severity, event["_event_type"], meta=meta,
                    score=f"{float(score_value):.5f}" if pd.notna(score_value) else None,
                    status="Acknowledged" if is_acknowledged else "New",
                ))
                clicked = alert_footer(
                    [
                        {"label": "Inspect", "key": f"soc_focus_{record_index}", "disabled": bool(is_focus)},
                        {"label": "Unacknowledge" if is_acknowledged else "Acknowledge", "key": f"soc_ack_{record_index}"},
                        {"label": "Investigate", "key": f"soc_investigate_{record_index}", "type": "primary"},
                    ],
                    key=f"row-{record_index}",
                )
            if clicked[f"soc_focus_{record_index}"]:
                st.session_state["soc_focus_alert"] = record_index
                st.rerun()
            if clicked[f"soc_investigate_{record_index}"]:
                st.session_state["investigation_anomaly_record"] = record_index
                st.session_state["investigation_severity_filter"] = severity
                st.session_state["_soc_next_app_page"] = "Investigate Threats & Remedies"
                st.rerun()
            if clicked[f"soc_ack_{record_index}"]:
                if is_acknowledged:
                    acknowledged.discard(alert_id)
                else:
                    acknowledged.add(alert_id)
                st.rerun()
        if len(visible) > len(queue_indices):
            st.caption(f"{len(visible) - len(queue_indices):,} more matching alerts: use J / K, or the table in Data & export.")

    # ---- Inspector ------------------------------------------------------
    with inspector, pane("inspector"):
        if focus is None:
            pane_title("Inspector")
            empty_state("Nothing selected", "Adjust the filters to bring alerts into the queue.")
        else:
            pane_title("Inspector", f"{position + 1:,} of {len(visible):,}")
            render_alert_inspector(
                dataset, results, focus,
                event_type=visible.loc[focus, "_event_type"],
                columns={
                    "source": source_column, "destination": destination_column, "timestamp": timestamp_column,
                    "port": port_column, "protocol": protocol_column, "attack": attack_column,
                },
                acknowledged=f"{fingerprint}:{focus}" in acknowledged,
            )

    if show_acknowledged_alerts:
        history = alerts.copy()
        history["Alert status"] = [
            "Acknowledged" if f"{fingerprint}:{idx}" in acknowledged else "Open"
            for idx in history.index
        ]
        with st.expander("Alert history · latest 100 flagged records", expanded=False):
            view_columns = [column for column in (
                "Alert status", "_model_severity", "_event_type", "_event_time",
                source_column, destination_column, "_model_anomaly_score", "_record_index",
            ) if column and column in history.columns]
            st.dataframe(history[view_columns].head(100), width="stretch", hide_index=True)


def render_alert_inspector(dataset, results, record_index, *, event_type, columns, acknowledged):
    """Focused alert in the shared alert layout: evidence, fields, related events."""
    model_row = results.loc[record_index]
    record = dataset.loc[record_index]
    flagged_mask = results["prediction"] == -1
    score = pd.to_numeric(pd.Series([model_row.get("anomaly_score")]), errors="coerce").iloc[0]
    metadata = [
        ("Record", f"#{record_index}", "mono"),
        ("Anomaly score", f"{score:.6g}" if pd.notna(score) else None, "score"),
    ]
    if pd.notna(model_row.get("anomaly_percentile")):
        metadata.append(("Rank in file", f"top {max(100 - float(model_row['anomaly_percentile']), 0.01):.2f}%", "score"))
    if pd.notna(model_row.get("reference_percentile")):
        metadata.append(("vs reference", f"{float(model_row['reference_percentile']):.2f}th pct · {model_row.get('signal_strength', '—')}", "score"))
    for label, key in (("Source", "source"), ("Destination", "destination"), ("Port", "port"),
                       ("Protocol", "protocol"), ("Time", "timestamp")):
        column = columns.get(key)
        if column:
            metadata.append((label, display_record_value(record[column]), "mono"))
    metadata.append(("Status", "Acknowledged" if acknowledged else "New"))
    st.html(alert_card_html(model_row["severity"], event_type, kicker="Focused alert", metadata=metadata))

    related = []
    for label, key in (("Same source", "source"), ("Same destination", "destination")):
        column = columns.get(key)
        if column and pd.notna(record[column]):
            same = dataset.index[dataset[column] == record[column]]
            same_flagged = int(flagged_mask.reindex(same, fill_value=False).sum())
            related.append((label, f"{len(same):,} records · {same_flagged:,} flagged", "mono"))
    if columns.get("source") and columns.get("destination"):
        pair = (dataset[columns["source"]] == record[columns["source"]]) & (
            dataset[columns["destination"]] == record[columns["destination"]])
        related.append(("Same pair", f"{int(pair.sum()):,} records", "mono"))
    if related:
        st.markdown("#### Related events")
        st.html(metadata_grid_html(related, columns=1))
        source = columns.get("source")
        if source and pd.notna(record[source]):
            peers = results.loc[flagged_mask].index
            peers = [index for index in peers[dataset.loc[peers, source].to_numpy() == record[source]] if index != record_index][:5]
            if peers:
                attack = columns.get("attack")
                st.html(notification_list_html([
                    notification_item_html(
                        results.loc[index, "severity"],
                        describe_dataset_label(dataset.loc[index, attack]) if attack else f"Record #{index}",
                        meta=[("#", index)] + (
                            [("dst", display_record_value(dataset.loc[index, columns["destination"]]))]
                            if columns.get("destination") else []
                        ),
                        score=f"{float(results.loc[index, 'anomaly_score']):.4f}",
                    )
                    for index in peers
                ]))
    clicked = alert_footer(
        [{"label": "Open investigation", "key": "soc_inspector_open", "type": "primary", "shortcut": "I",
          "help": "Full evidence, explanation and response guidance (I)"}],
        key="inspector",
    )
    if clicked["soc_inspector_open"]:
        st.session_state["investigation_anomaly_record"] = record_index
        st.session_state["investigation_severity_filter"] = str(model_row["severity"])
        st.session_state["_soc_next_app_page"] = "Investigate Threats & Remedies"
        st.rerun()


def render_training_curve(training_history):
    """PyTorch train/validation loss per epoch, when an autoencoder was trained."""
    if training_history:
        history_frame = pd.DataFrame(training_history)
        if not history_frame.empty:
            history_frame.index.name = "epoch"
            history_frame = history_frame.reset_index()
            st.markdown("#### PyTorch reconstruction training")
            fig = px.line(
                history_frame, x="epoch", y=[column for column in ("train_loss", "validation_loss") if column in history_frame],
                markers=True, labels={"value": "Mean squared error", "variable": "Loss"},
            )
            fig.update_layout(
                height=330, margin={"l": 8, "r": 8, "t": 8, "b": 8},
                )
            render_soc_chart(fig, width="stretch", key="torch_training_curve")



def render_activity_timeline(dataset, results):
    """Flagged events per hour; only with a validated timestamp column."""
    timestamp_column = dataset_column(dataset, "timestamp")
    if timestamp_column:
        times = dataset_times(dataset, timestamp_column, results.index)
        activity = pd.DataFrame({"time": times, "severity": results["severity"], "prediction": results["prediction"]}).dropna(subset=["time"])
        flagged_activity = activity.loc[activity["prediction"] == -1]
        if not flagged_activity.empty:
            flagged_activity = flagged_activity.set_index("time").groupby("severity").resample("1h").size().rename("Flagged events").reset_index()
            fig = px.line(
                flagged_activity, x="time", y="Flagged events", color="severity",
                color_discrete_map=SEVERITY_COLORS, category_orders={"severity": SEVERITY_ORDER},
                markers=True, labels={"time": "Dataset time", "severity": "Triage severity"},
            )
            fig.update_layout(
                height=350, margin={"l": 8, "r": 8, "t": 8, "b": 8},
                )
            st.markdown("#### Flagged activity over time · uploaded file")
            render_soc_chart(fig, width="stretch", key="flagged_activity_timeline")



def render_top_sources(dataset, results):
    """Most frequent source IPs among flagged records; only with validated IPs."""
    source_column = dataset_column(dataset, "source_ip")
    if source_column:
        source_counts = (
            dataset.loc[results.index[results["prediction"] == -1], source_column]
            .astype("string").fillna("Not provided").value_counts().head(12)
            .rename_axis("Source IP").reset_index(name="Flagged records")
        )
        if not source_counts.empty:
            fig = px.bar(
                source_counts.sort_values("Flagged records"), x="Flagged records", y="Source IP",
                orientation="h", color_discrete_sequence=[SEVERITY_COLORS["High"]],
            )
            fig.update_layout(
                height=360, margin={"l": 8, "r": 8, "t": 8, "b": 8},
                showlegend=False,
            )
            st.markdown("#### Most frequent source IPs among flagged records")
            render_soc_chart(fig, width="stretch", key="top_source_ips")



def render_country_activity(dataset, results):
    """Countries supplied in the CSV for flagged records."""
    country_columns = [
        column for column in (
            dataset_column(dataset, "source_country"),
            dataset_column(dataset, "destination_country"),
        ) if column is not None
    ]
    if country_columns:
        flagged_rows = dataset.loc[results.index[results["prediction"] == -1], country_columns]
        endpoint_counts = [
            flagged_rows[column].dropna().astype(str).value_counts()
            for column in country_columns
        ]
        country_counts = (
            pd.concat(endpoint_counts, axis=1).fillna(0).sum(axis=1).nlargest(12)
            .rename_axis("Country").reset_index(name="Flagged records")
        )
        if not country_counts.empty:
            fig = px.bar(
                country_counts.sort_values("Flagged records"),
                x="Flagged records", y="Country", orientation="h",
                color_discrete_sequence=[SEVERITY_COLORS["Medium"]],
            )
            fig.update_layout(
                height=max(280, 30 * len(country_counts)),
                margin={"l": 8, "r": 8, "t": 8, "b": 8},
                showlegend=False,
            )
            st.markdown("#### Source and destination countries · uploaded telemetry")
            render_soc_chart(fig, width="stretch", key="country_activity_chart")


NETWORK_NODE_LIMIT = 60


@st.cache_data(show_spinner=False, max_entries=8)
def build_network_graph(edges: pd.DataFrame, seed: int = 7):
    """Deterministic force-directed layout (Fruchterman–Reingold) for a small graph.

    ``edges`` has columns source, target, records, flagged. Returns node and
    edge frames with x/y positions. Pure numpy: no graph dependency.
    """
    nodes = pd.Index(pd.unique(pd.concat([edges["source"], edges["target"]], ignore_index=True)))
    count = len(nodes)
    rng = np.random.default_rng(seed)
    positions = rng.uniform(-1, 1, size=(count, 2))
    src = nodes.get_indexer(edges["source"])
    dst = nodes.get_indexer(edges["target"])
    weights = np.log1p(edges["records"].to_numpy(dtype=float))
    k = 2.4 / np.sqrt(max(count, 1))
    temperature = 0.2
    for _ in range(140):
        delta = positions[:, None, :] - positions[None, :, :]
        distance = np.maximum(np.linalg.norm(delta, axis=-1), 1e-3)
        displacement = (delta / distance[..., None] * (k * k / distance)[..., None]).sum(axis=1)
        edge_delta = positions[src] - positions[dst]
        edge_distance = np.maximum(np.linalg.norm(edge_delta, axis=-1), 1e-3)
        pull = edge_delta / edge_distance[:, None] * (edge_distance ** 2 / k * (1 + 0.15 * weights))[:, None]
        np.add.at(displacement, src, -pull)
        np.add.at(displacement, dst, pull)
        # Gravity keeps disconnected components (common in flow data: many
        # one-to-one pairs) in one frame instead of drifting apart.
        displacement -= positions * np.linalg.norm(positions, axis=-1, keepdims=True) * (count ** 0.5) * 0.5
        length = np.maximum(np.linalg.norm(displacement, axis=-1), 1e-6)
        positions += displacement / length[:, None] * np.minimum(length, temperature)[:, None]
        positions -= positions.mean(axis=0)
        temperature *= 0.97
    node_frame = pd.DataFrame({"node": nodes, "x": positions[:, 0], "y": positions[:, 1]})
    out_stats = edges.groupby("source")[["records", "flagged"]].sum()
    in_stats = edges.groupby("target")[["records", "flagged"]].sum()
    node_frame["sent"] = node_frame["node"].map(out_stats["records"]).fillna(0).astype(int)
    node_frame["received"] = node_frame["node"].map(in_stats["records"]).fillna(0).astype(int)
    node_frame["flagged"] = (
        node_frame["node"].map(out_stats["flagged"]).fillna(0) + node_frame["node"].map(in_stats["flagged"]).fillna(0)
    ).astype(int)
    node_frame["peers"] = [
        int(pd.unique(pd.concat([edges.loc[edges["source"] == n, "target"], edges.loc[edges["target"] == n, "source"]])).size)
        for n in node_frame["node"]
    ]
    node_frame["role"] = np.select(
        [(node_frame["sent"] > 0) & (node_frame["received"] > 0), node_frame["sent"] > 0],
        ["Source and destination", "Source"], "Destination",
    )
    edge_frame = edges.assign(
        x0=positions[src, 0], y0=positions[src, 1], x1=positions[dst, 0], y1=positions[dst, 1],
    )
    return node_frame, edge_frame


def network_edges(dataset, results, source, destination, limit):
    """Source → destination pairs ranked by flagged flows, then by total flows."""
    frame = pd.DataFrame({
        "source": dataset.loc[results.index, source].astype("string"),
        "target": dataset.loc[results.index, destination].astype("string"),
        "flagged": (results["prediction"] == -1).astype(int).to_numpy(),
    }).dropna(subset=["source", "target"])
    edges = (
        frame.groupby(["source", "target"], sort=False)
        .agg(records=("flagged", "size"), flagged=("flagged", "sum"))
        .reset_index()
        .sort_values(["flagged", "records"], ascending=False)
    )
    # Keep the strongest suspicious paths, then add nodes until the cap.
    kept, nodes = [], set()
    for row in edges.itertuples(index=False):
        new = {row.source, row.target} - nodes
        if len(nodes) + len(new) > limit:
            continue
        kept.append(row)
        nodes |= new
        if len(kept) >= limit * 2:
            break
    return pd.DataFrame(kept, columns=edges.columns)


def render_network_graph(dataset, results):
    """Interactive host graph from the file's IP columns; click a node to inspect it."""
    source = dataset_column(dataset, "source_ip")
    destination = dataset_column(dataset, "destination_ip")
    if source is None or destination is None:
        return False
    edges = session_memo(
        "_network_edges", (id(dataset), id(results), source, destination),
        lambda: network_edges(dataset, results, source, destination, NETWORK_NODE_LIMIT),
    )
    if edges.empty:
        return False
    nodes, edge_frame = build_network_graph(edges)
    total_hosts = int(pd.unique(pd.concat([dataset[source], dataset[destination]]).dropna()).size)
    section(
        "Host communication graph",
        f"{len(nodes):,} of {total_hosts:,} hosts and {len(edge_frame):,} source → destination paths from "
        f"'{source}' and '{destination}', strongest suspicious paths first. Node size is flow count; "
        "colour is the number of flagged flows. Select a node to inspect it.",
    )
    graph_col, inspector_col = st.columns([1.85, 1], gap="medium")
    figure = go.Figure()
    for flagged_path, colour, width in ((False, "rgba(116,131,154,0.28)", 0.8), (True, "rgba(255,64,91,0.55)", 1.4)):
        subset = edge_frame.loc[(edge_frame["flagged"] > 0) == flagged_path]
        if subset.empty:
            continue
        xs = np.column_stack([subset["x0"], subset["x1"], np.full(len(subset), np.nan)]).ravel()
        ys = np.column_stack([subset["y0"], subset["y1"], np.full(len(subset), np.nan)]).ravel()
        figure.add_trace(go.Scatter(
            x=xs, y=ys, mode="lines", hoverinfo="skip", line={"color": colour, "width": width},
            name="Path with flagged flows" if flagged_path else "Path, no flagged flows",
        ))
    volume = (nodes["sent"] + nodes["received"]).to_numpy(dtype=float)
    options = nodes.sort_values(["flagged", "sent"], ascending=False)["node"].tolist()
    if st.session_state.get("network_node") not in options:
        st.session_state["network_node"] = options[0]
    selected = st.session_state.get("network_node")
    halo = nodes.loc[nodes["node"] == selected]
    if not halo.empty:
        # Selected-node illumination: a soft ring under the inspected host.
        figure.add_trace(go.Scatter(
            x=halo["x"], y=halo["y"], mode="markers", hoverinfo="skip", showlegend=False, name="Selected host",
            marker={"size": 46, "color": chart_theme.SELECTION_HALO, "line": {"width": 1, "color": chart_theme.GLOW_CYAN}},
        ))
    figure.add_trace(go.Scatter(
        x=nodes["x"], y=nodes["y"], mode="markers", name="Host",
        customdata=np.column_stack([nodes["node"], nodes["role"], nodes["sent"], nodes["received"], nodes["flagged"], nodes["peers"]]),
        marker={
            "size": 7 + 16 * np.sqrt(volume / max(volume.max(), 1)),
            "color": nodes["flagged"], "colorscale": [[0, "#22344D"], [0.001, "#9B6DFF"], [0.5, "#FF9F43"], [1, "#FF405B"]],
            "cmin": 0, "showscale": True,
            "colorbar": {"title": {"text": "Flagged", "font": {"size": 10}}, "thickness": 8, "len": 0.6},
            "line": {"width": [2 if node == selected else 0.5 for node in nodes["node"]],
                     "color": ["#00D9FF" if node == selected else "#070B13" for node in nodes["node"]]},
        },
        hovertemplate=(
            "<b>%{customdata[0]}</b><br>%{customdata[1]}<br>sent %{customdata[2]:,} · received %{customdata[3]:,}"
            "<br>flagged flows %{customdata[4]:,} · peers %{customdata[5]:,}<extra></extra>"
        ),
    ))
    figure.update_xaxes(visible=False)
    figure.update_yaxes(visible=False, scaleanchor="x", scaleratio=1)
    figure.update_layout(showlegend=True, dragmode="pan", clickmode="event+select")
    with graph_col:
        event = render_soc_chart(
            figure, key="network_graph", height=520, on_select="rerun", selection_mode="points",
            alt="Force-directed graph of hosts in the uploaded file; edges are source to destination flows.",
        )
    picked = None
    points = (getattr(event, "selection", None) or {}).get("points", []) if event else []
    for point in points:
        data = point.get("customdata")
        if data:
            picked = str(data[0])
            break
    if picked and picked != st.session_state.get("_network_last_pick"):
        st.session_state["network_node"] = picked
        st.session_state["_network_last_pick"] = picked
        st.rerun()  # redraw so the selected-node halo follows the click
    st.session_state["_network_last_pick"] = picked
    if st.session_state.get("network_node") not in options:
        st.session_state["network_node"] = options[0]
    with inspector_col, pane("node"):
        pane_title("Host inspector", "click a node or choose")
        node = st.selectbox("Host", options, key="network_node", label_visibility="collapsed")
        row = nodes.loc[nodes["node"] == node].iloc[0]
        flagged_mask = results["prediction"] == -1
        as_source = dataset.index[dataset[source].astype("string") == node]
        as_destination = dataset.index[dataset[destination].astype("string") == node]
        kv([
            ("Host", node, "mono"),
            ("Role in file", row["role"]),
            ("Flows sent", f"{len(as_source):,} · {int(flagged_mask.reindex(as_source, fill_value=False).sum()):,} flagged", "mono"),
            ("Flows received", f"{len(as_destination):,} · {int(flagged_mask.reindex(as_destination, fill_value=False).sum()):,} flagged", "mono"),
            ("Peers in graph", f"{int(row['peers']):,}", "mono"),
        ])
        peers = pd.concat([
            edges.loc[edges["source"] == node, ["target", "records", "flagged"]].rename(columns={"target": "Peer"}).assign(Direction="→ out"),
            edges.loc[edges["target"] == node, ["source", "records", "flagged"]].rename(columns={"source": "Peer"}).assign(Direction="← in"),
        ]).sort_values(["flagged", "records"], ascending=False)
        if not peers.empty:
            st.markdown("#### Connections")
            st.dataframe(
                peers.rename(columns={"records": "Flows", "flagged": "Flagged"})[["Direction", "Peer", "Flows", "Flagged"]],
                hide_index=True, width="stretch", height=min(36 + 35 * len(peers), 260),
            )
    return True


def model_score_label(results):
    model_names = set(results["model_name"].dropna().astype(str)) if "model_name" in results else set()
    if model_names == {"PyTorch Deep Autoencoder"}:
        return "Mean squared reconstruction error"
    if model_names == {"Isolation Forest"}:
        return "Isolation Forest anomaly score"
    return "Anomaly score"


def alert_cutoff(results):
    """The model's alert boundary: the stored threshold, else the lowest flagged score."""
    if "detection_threshold" in results and results["detection_threshold"].notna().any():
        return float(results["detection_threshold"].dropna().iloc[0]), "detection threshold"
    flagged = pd.to_numeric(results.loc[results["prediction"] == -1, "anomaly_score"], errors="coerce").dropna()
    if flagged.empty:
        return None, None
    return float(flagged.min()), "lowest flagged score"


def render_score_distribution(results, by="severity", key="anomaly_score_distribution", height=320):
    """Anomaly score histogram with the alert cutoff marked."""
    if "anomaly_score" not in results:
        return
    score_data = results[["anomaly_score", "severity", "prediction"]].copy()
    score_data["anomaly_score"] = pd.to_numeric(score_data["anomaly_score"], errors="coerce")
    score_data = score_data.replace([np.inf, -np.inf], np.nan).dropna(subset=["anomaly_score"])
    if score_data.empty:
        return
    if by == "class":
        score_data["Class"] = np.where(score_data["prediction"] == -1, "Suspicious", "Normal")
        colour_args = {"color": "Class", "color_discrete_map": {"Suspicious": SEVERITY_COLORS["Critical"], "Normal": "#475569"},
                       "category_orders": {"Class": ["Normal", "Suspicious"]}}
    else:
        colour_args = {"color": "severity", "color_discrete_map": SEVERITY_COLORS,
                       "category_orders": {"severity": SEVERITY_ORDER}}
    score_fig = px.histogram(
        score_data, x="anomaly_score", nbins=60, barmode="overlay", opacity=.85,
        labels={"anomaly_score": model_score_label(results), "severity": "Triage severity"}, **colour_args,
    )
    score_fig.update_yaxes(title="Records")
    cutoff, cutoff_kind = alert_cutoff(results)
    if cutoff is not None:
        score_fig.add_vline(
            x=cutoff, line={"color": "#00D9FF", "width": 1, "dash": "dot"},
            annotation={"text": f"cutoff {cutoff:.4g} ({cutoff_kind})", "font": {"size": 10, "color": "#00D9FF",
                        "family": "JetBrains Mono, monospace"}, "xanchor": "left", "yanchor": "top"},
        )
    render_soc_chart(score_fig, width="stretch", key=key, height=height)


def render_signal_strength(results, key="signal_strength_chart"):
    """Flagged records by how far they sit beyond the reference traffic."""
    flagged = results.loc[results["prediction"] == -1]
    if "signal_strength" not in flagged or flagged.empty:
        return False
    order = ["Very strong", "Strong", "Moderate", "Weak"]
    counts = flagged["signal_strength"].value_counts().reindex(order, fill_value=0)
    figure = go.Figure(go.Bar(
        x=counts.values, y=counts.index, orientation="h", marker={"color": "#9B6DFF"},
        text=[f"{value:,}" for value in counts.values], textposition="outside", cliponaxis=False,
        textfont={"family": "JetBrains Mono, monospace", "size": 10.5},
        hovertemplate="%{y}: %{x:,} flagged records<extra></extra>",
    ))
    figure.update_yaxes(autorange="reversed", title=None)
    figure.update_xaxes(title="Flagged records", showgrid=False)
    render_soc_chart(figure, key=key, height=200)
    return True


def session_memo(name, token, compute):
    """Keep one computed value per detection run in session state.

    st.cache_data would re-hash large frames on every rerun; the run's result
    objects already identify it, so their ids are the cache key.
    """
    cached = st.session_state.get(name)
    if cached is not None and cached[0] == token:
        return cached[1]
    value = compute()
    st.session_state[name] = (token, value)
    return value


def feature_deviation(features: pd.DataFrame, reference: pd.DataFrame, flagged_index, top=15):
    """Standardised mean difference of flagged records from the reference, per feature."""
    flagged = features.loc[features.index.intersection(flagged_index)]
    if flagged.empty or reference.empty:
        return pd.DataFrame()
    spread = reference.std(ddof=0).replace(0, np.nan)
    shift = (flagged.mean() - reference.mean()) / spread
    shift = shift.replace([np.inf, -np.inf], np.nan).dropna()
    if shift.empty:
        return pd.DataFrame()
    ranked = shift.reindex(shift.abs().sort_values(ascending=False).index).head(top)
    return ranked.rename("shift").rename_axis("feature").reset_index()


def render_feature_deviation(features, reference, results):
    """Which features separate flagged records from the reference (descriptive)."""
    if features is None or reference is None:
        return False
    flagged_index = results.index[results["prediction"] == -1]
    frame = session_memo(
        "_feature_deviation", (id(features), id(reference), id(results)),
        lambda: feature_deviation(features, reference, flagged_index),
    )
    if frame.empty:
        return False
    frame["label"] = [scatter_feature_label(name) for name in frame["feature"]]
    frame = frame.iloc[::-1]
    figure = go.Figure(go.Bar(
        x=frame["shift"], y=frame["label"], orientation="h",
        marker={"color": np.where(frame["shift"] >= 0, "#9B6DFF", "#397BFF")},
        hovertemplate="%{y}<br>%{x:+.2f} reference standard deviations<extra></extra>",
    ))
    figure.add_vline(x=0, line={"color": "#2E4763", "width": 1})
    figure.update_xaxes(title="Mean shift of flagged records (reference standard deviations)")
    figure.update_yaxes(title=None)
    section(
        "Feature deviation",
        "How far the flagged records' mean sits from the reference rows, per model feature, in reference "
        "standard deviations. Descriptive evidence of what separates them, not the model's internal attribution. "
        "Features with no spread in the reference are left out.",
    )
    render_soc_chart(figure, key="feature_deviation", height=max(300, 26 * len(frame)))
    return True


def render_confusion_matrix(metrics, key):
    """Held-out confusion matrix, only from a labelled evaluation."""
    matrix = (metrics or {}).get("confusion_matrix")
    if not matrix:
        return False
    values = [[matrix["true_negative"], matrix["false_positive"]], [matrix["false_negative"], matrix["true_positive"]]]
    total = max(sum(sum(row) for row in values), 1)
    figure = go.Figure(go.Heatmap(
        z=values, x=["Predicted normal", "Predicted attack"], y=["Actual normal", "Actual attack"],
        colorscale=[[0, "#111B2A"], [1, "#397BFF"]], showscale=False,
        text=[[f"{value:,}<br>{value / total:.1%}" for value in row] for row in values],
        texttemplate="%{text}", textfont={"family": "JetBrains Mono, monospace", "size": 12, "color": "#E6EDF7"},
        hovertemplate="%{y} · %{x}: %{z:,}<extra></extra>", xgap=2, ygap=2,
    ))
    figure.update_yaxes(autorange="reversed", showgrid=False, showline=False)
    figure.update_xaxes(showgrid=False, showline=False, side="top")
    st.markdown("#### Held-out confusion matrix")
    render_soc_chart(figure, key=key, height=260)
    return True


def assign_severity(scores, flagged_mask):
    """Rank flagged records into relative critical, high, medium, and low tiers."""
    return assign_relative_severity(scores, flagged_mask)


def store_supervised_evaluation(evaluation):
    """Persist only the metrics and held-out predictions needed by the UI."""
    predictions = evaluation["predictions"].copy()
    predictions["severity"] = assign_severity(
        predictions["attack_probability"],
        predictions["predicted"] == 1,
    )
    st.session_state["supervised_evaluation"] = {
        key: evaluation[key]
        for key in (
            "evaluation_method",
            "split_strategy",
            "label_column",
            "training_records",
            "validation_records",
            "testing_records",
            "selected_features",
            "validation_metrics",
            "metrics",
        )
    }
    st.session_state["supervised_evaluation"]["predictions"] = predictions


SCATTER_FEATURE_LABELS = {
    "flow duration": "Flow duration",
    "duration": "Flow duration",
    "dur": "Flow duration",
    "destination port": "Destination port",
    "dst port": "Destination port",
    "dstport": "Destination port",
    "dport": "Destination port",
    "protocol": "Protocol",
    "total fwd packets": "Forward packets",
    "tot fwd pkts": "Forward packets",
    "spkts": "Forward packets",
    "total backward packets": "Backward packets",
    "total bwd packets": "Backward packets",
    "tot bwd pkts": "Backward packets",
    "dpkts": "Backward packets",
    "total length of fwd packets": "Forward bytes",
    "total length of bwd packets": "Backward bytes",
    "total length of backward packets": "Backward bytes",
    "sbytes": "Forward bytes",
    "dbytes": "Backward bytes",
    "flow bytes s": "Flow bytes per second",
    "flow packets s": "Flow packets per second",
    "rate": "Flow rate",
    "flow iat mean": "Mean flow inter-arrival time",
    "fwd iat mean": "Mean forward inter-arrival time",
    "bwd iat mean": "Mean backward inter-arrival time",
    "fwd packet length mean": "Mean forward packet length",
    "bwd packet length mean": "Mean backward packet length",
    "sload": "Forward bit rate",
    "dload": "Backward bit rate",
}


def scatter_feature_key(column):
    """Normalize names so CIC-style "Flow Bytes/s" matches "flow bytes s"."""
    return normalize_column_name(str(column).replace("/", " "))


def scatter_feature_label(column):
    """Return a concise analyst-facing label for a traffic feature."""
    normalized = scatter_feature_key(column)
    if normalized in SCATTER_FEATURE_LABELS:
        return SCATTER_FEATURE_LABELS[normalized]
    return normalized.replace("fwd", "forward").replace("bwd", "backward").title()


def scatter_tickformat(values):
    """SI ticks for large ranges; plain digits when values stay small.

    The "~s" SI format renders 0.5 as "500m", which reads like millions on a
    ratio or rate axis, so it is only used once magnitudes reach 1,000.
    """
    finite = pd.to_numeric(values, errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
    if not finite.empty and finite.abs().max() >= 1000:
        return "~s"
    return ",.4~g"


def render_protocol_distribution(dataset, results):
    """Protocols among all and flagged records; only with a validated protocol column."""
    column = dataset_column(dataset, "protocol")
    if column is None:
        return False
    protocols = dataset.loc[results.index, column].astype("string").fillna("Not provided")
    flagged = results["prediction"] == -1
    top = protocols.value_counts().head(10).index
    frame = pd.DataFrame({
        "Protocol": protocols.where(protocols.isin(top), "Other"),
        "Status": np.where(flagged, "Flagged", "Normal"),
    }).value_counts().rename("Records").reset_index()
    figure = px.bar(
        frame, x="Records", y="Protocol", color="Status", orientation="h", barmode="stack",
        color_discrete_map={"Flagged": SEVERITY_COLORS["High"], "Normal": SEVERITY_COLORS["Normal"]},
    )
    figure.update_yaxes(categoryorder="total ascending", title=None)
    section("Protocol distribution", f"From '{column}' in the uploaded file.")
    render_soc_chart(figure, key="protocol_distribution", height=max(240, 34 * frame["Protocol"].nunique()))
    return True


def render_flow_relationships(dataset, results, limit=20):
    """Source → destination pairs among flagged records; needs both validated IP columns."""
    source = dataset_column(dataset, "source_ip")
    destination = dataset_column(dataset, "destination_ip")
    if source is None or destination is None:
        return False
    flagged_index = results.index[results["prediction"] == -1]
    pairs = (
        dataset.loc[flagged_index, [source, destination]].astype("string").dropna()
        .value_counts().head(limit).rename("flows").reset_index()
    )
    if pairs.empty:
        return False
    sources = [f"src {value}" for value in pairs[source]]
    targets = [f"dst {value}" for value in pairs[destination]]
    nodes = list(dict.fromkeys(sources + targets))
    lookup = {name: position for position, name in enumerate(nodes)}
    figure = go.Figure(go.Sankey(
        arrangement="snap",
        node={
            "label": [name[4:] for name in nodes], "pad": 10, "thickness": 10,
            "color": ["#397BFF" if name.startswith("src") else "#9B6DFF" for name in nodes],
            "line": {"width": 0},
            "hovertemplate": "%{label}<br>%{value:,} flagged flows<extra></extra>",
        },
        link={
            "source": [lookup[name] for name in sources], "target": [lookup[name] for name in targets],
            "value": pairs["flows"].tolist(), "color": "rgba(0, 217, 255, 0.18)",
            "hovertemplate": "%{source.label} → %{target.label}<br>%{value:,} flagged flows<extra></extra>",
        },
    ))
    figure.update_layout(font={"size": 11, "family": "JetBrains Mono, ui-monospace, monospace"})
    section(
        "Suspicious communication paths",
        f"Top {len(pairs)} source → destination pairs among flagged records ('{source}' → '{destination}').",
    )
    render_soc_chart(figure, key="flow_relationships", height=max(320, 22 * len(nodes)))
    return True


def render_traffic_scatter(
    feature_frame,
    classifications,
    candidate_features,
    key_prefix,
    title="Traffic Feature Scatter Plot",
):
    """Plot important traffic features with a small, readable numeric axis scale."""
    available_features = [
        column
        for column in candidate_features
        if column in feature_frame.columns
    ]
    recognized_features = [
        column for column in available_features
        if scatter_feature_key(column) in SCATTER_FEATURE_LABELS
    ]
    if len(recognized_features) >= 2:
        features = recognized_features
    else:
        metadata_terms = {"id", "index", "label", "class", "attack", "timestamp", "time", "ip", "address"}
        features = [
            column for column in available_features
            if not metadata_terms.intersection(normalize_column_name(column).split())
        ]
        st.caption(
            "This dataset has fewer than two recognized common traffic features; "
            "the axis selectors use its remaining numeric traffic fields."
        )
    if len(features) < 2:
        st.info("At least two usable numeric traffic features are needed for a scatter plot.")
        return

    st.markdown(f"#### {title}")
    x_column, y_column = st.columns(2)
    x_feature = x_column.selectbox(
        "Horizontal axis",
        options=features,
        index=0,
        key=f"{key_prefix}_scatter_x",
    )
    y_feature = y_column.selectbox(
        "Vertical axis",
        options=features,
        index=1,
        key=f"{key_prefix}_scatter_y",
    )
    if x_feature == y_feature:
        # Selecting one column twice produced a duplicate-column frame and
        # crashed pd.to_numeric; a feature plotted against itself adds nothing.
        st.info("Choose two different features for the horizontal and vertical axes.")
        return

    labels = classifications.reindex(feature_frame.index)
    selected_indices = []
    max_points_per_class = 2500
    available_categories = labels.dropna().unique().tolist()
    category_order = [
        category
        for category in ("Critical", "High", "Medium", "Suspicious", "Normal")
        if category in available_categories
    ]
    category_order.extend(
        category for category in available_categories if category not in category_order
    )
    for category in category_order:
        category_indices = labels.index[labels == category]
        if len(category_indices) > max_points_per_class:
            category_indices = labels.loc[category_indices].sample(
                n=max_points_per_class,
                random_state=42,
            ).index
        selected_indices.extend(category_indices.tolist())

    plot_data = feature_frame.loc[
        selected_indices,
        [x_feature, y_feature],
    ].copy()
    for column in (x_feature, y_feature):
        plot_data[column] = pd.to_numeric(plot_data[column], errors="coerce")
    plot_data = plot_data.replace([np.inf, -np.inf], np.nan).dropna()
    plot_data["Severity"] = labels.loc[plot_data.index]

    if plot_data.empty:
        st.info("No usable numeric values were available for this feature pair.")
        return

    color_map = {
        **SEVERITY_COLORS,
        "Suspicious": SEVERITY_COLORS["High"],
    }
    x_label = scatter_feature_label(x_feature)
    y_label = scatter_feature_label(y_feature)
    fig = px.scatter(
        plot_data,
        x=x_feature,
        y=y_feature,
        color="Severity",
        color_discrete_map=color_map,
        category_orders={"Severity": [*SEVERITY_ORDER, "Suspicious"]},
        opacity=0.72,
        hover_data={"Severity": True},
        render_mode="webgl",
        labels={x_feature: x_label, y_feature: y_label},
    )
    fig.update_traces(
        marker={"size": 6, "line": {"width": 0}},
        hovertemplate=(
            "<b>%{fullData.name}</b><br>"
            f"{x_label}: %{{x:,.4g}}<br>"
            f"{y_label}: %{{y:,.4g}}<extra></extra>"
        ),
    )
    fig.update_traces(marker={"size": 6, "line": {"width": 0}})
    fig.update_layout(
        height=420,
        margin={"l": 12, "r": 12, "t": 14, "b": 12},
        legend_title_text="Triage severity",
    )
    fig.update_xaxes(
        title_text=x_label,
        nticks=5,
        tickformat=scatter_tickformat(plot_data[x_feature]),
        automargin=True,
        showgrid=True,
        gridcolor="rgba(57, 213, 255, .10)",
        zeroline=False,
        tickfont={"color": "#AFC4DA"},
        title_font={"color": "#DCEBFA"},
    )
    fig.update_yaxes(
        title_text=y_label,
        nticks=5,
        tickformat=scatter_tickformat(plot_data[y_feature]),
        automargin=True,
        showgrid=True,
        gridcolor="rgba(57, 213, 255, .10)",
        zeroline=False,
        tickfont={"color": "#AFC4DA"},
        title_font={"color": "#DCEBFA"},
    )
    render_soc_chart(
        fig,
        width="stretch",
        key=f"{key_prefix}_scatter_chart",
        config={"displaylogo": False, "scrollZoom": True},
    )
    st.caption(
        f"Showing {len(plot_data):,} records at most (up to {max_points_per_class:,} "
        "per group) so large uploads remain responsive."
    )


def clean_attack_type(attack_type):
    if attack_type is None or pd.isna(attack_type):
        return None
    value = str(attack_type).strip()
    return value or None


def build_soc_control_room_data(
    dataset,
    results,
    suspicious_results,
    severity_counts,
    label_column,
    accuracy_display,
    prediction_rate,
    model_name,
):
    """Pass a small, JSON-safe view of actual model results to the React UI."""
    source_column = dataset_column(dataset, "source_ip")
    destination_column = dataset_column(dataset, "destination_ip")
    timestamp_column = dataset_column(dataset, "timestamp")
    attack_type_column = find_attack_type_column(dataset, label_column)
    duration_column = find_traffic_column(
        dataset, ("Flow Duration", "flow_duration", "duration", "dur")
    )
    forward_bytes_column = find_traffic_column(
        dataset,
        (
            "Total Length of Fwd Packets",
            "Fwd Packet Length Total",
            "TotLen Fwd Pkts",
            "sbytes",
            "source bytes",
        ),
    )
    backward_bytes_column = find_traffic_column(
        dataset,
        (
            "Total Length of Bwd Packets",
            "Bwd Packet Length Total",
            "TotLen Bwd Pkts",
            "dbytes",
            "destination bytes",
        ),
    )
    total_bytes_column = find_traffic_column(
        dataset, ("total bytes", "total packet length", "total_length")
    )
    use_traffic_axes = duration_column is not None and (
        total_bytes_column is not None
        or forward_bytes_column is not None
        or backward_bytes_column is not None
    )
    if use_traffic_axes:
        scatter_x_label = "Flow duration (dataset units)"
        scatter_y_label = "Total transferred bytes (B)"
    else:
        scatter_x_label = "Model anomaly score"
        scatter_y_label = "Dataset-relative percentile"

    events = []
    queue_results = select_ranked_events_per_severity(
        suspicious_results, per_severity=60
    )
    for record_index, detection in queue_results.iterrows():
        record = dataset.loc[record_index]
        score = pd.to_numeric(detection.get("anomaly_score"), errors="coerce")
        percentile = pd.to_numeric(detection.get("anomaly_percentile"), errors="coerce")
        if use_traffic_axes:
            plot_x = pd.to_numeric(record[duration_column], errors="coerce")
            if total_bytes_column is not None:
                plot_y = pd.to_numeric(record[total_bytes_column], errors="coerce")
            else:
                forward_bytes = (
                    pd.to_numeric(record[forward_bytes_column], errors="coerce")
                    if forward_bytes_column is not None
                    else 0.0
                )
                backward_bytes = (
                    pd.to_numeric(record[backward_bytes_column], errors="coerce")
                    if backward_bytes_column is not None
                    else 0.0
                )
                plot_y = forward_bytes + backward_bytes
            plot_x = float(plot_x) if pd.notna(plot_x) else None
            plot_y = float(plot_y) if pd.notna(plot_y) else None
        else:
            plot_x = float(score) if pd.notna(score) else None
            plot_y = float(percentile) if pd.notna(percentile) else None
        raw_index = record_index.item() if isinstance(record_index, np.generic) else record_index
        if not isinstance(raw_index, (str, int, float, bool)):
            raw_index = str(raw_index)
        events.append(
            {
                "id": raw_index,
                "severity": str(detection.get("severity", "Low")),
                "score": float(score) if pd.notna(score) else 0.0,
                "percentile": float(percentile) if pd.notna(percentile) else 0.0,
                "eventType": (
                    describe_dataset_label(record[attack_type_column])
                    if attack_type_column is not None
                    else "Unclassified anomaly"
                ),
                "sourceIp": (
                    display_record_value(record[source_column])
                    if source_column is not None
                    else ""
                ),
                "destinationIp": (
                    display_record_value(record[destination_column])
                    if destination_column is not None
                    else ""
                ),
                "timestamp": (
                    display_record_value(record[timestamp_column])
                    if timestamp_column is not None
                    else ""
                ),
                "plotX": plot_x,
                "plotY": plot_y,
            }
        )

    score_values = pd.to_numeric(
        suspicious_results["anomaly_score"].head(36), errors="coerce"
    ).dropna()
    snapshot_material = (
        f"{len(dataset)}|{','.join(map(str, dataset.columns))}|"
        + "|".join(f"{event['id']}:{event['score']:.8g}" for event in events)
    )
    snapshot_id = hashlib.sha256(snapshot_material.encode("utf-8")).hexdigest()[:20]
    return {
        "snapshotId": snapshot_id,
        "totalRecords": int(len(results)),
        "normalCount": int((results["prediction"] == 1).sum()),
        "suspiciousCount": int((results["prediction"] == -1).sum()),
        "severityCounts": {
            name: int(severity_counts.get(name, 0))
            for name in ("Critical", "High", "Medium", "Low")
        },
        "accuracy": str(accuracy_display),
        "predictionRate": float(prediction_rate * 100),
        "modelName": str(model_name),
        "trendScores": [float(value) for value in score_values.tolist()],
        "scatterXAxis": scatter_x_label,
        "scatterYAxis": scatter_y_label,
        "scatterLogScale": bool(use_traffic_axes),
        "scatterPoints": [
            event for event in events
            if event["plotX"] is not None and event["plotY"] is not None
        ],
        "eventsTruncated": len(events) < int(len(suspicious_results)),
        "events": events,
    }


def response_guidance(attack_type):
    """Return cautious triage guidance for a dataset-provided attack label."""
    attack_type = clean_attack_type(attack_type)
    label = attack_type.lower() if attack_type else ""
    web_attack_guidance = (
        "Web-attack triage",
        [
            "Preserve the request details and correlate them with application and WAF logs.",
            "Check for successful changes, data access, or errors in the targeted application.",
            "Patch the affected application and validate input handling if exploitation is confirmed.",
        ],
    )
    if label in BENIGN_VALUES:
        return (
            "Possible false positive",
            [
                "Compare the alert with nearby flows and the benign reference distribution.",
                "Check whether the service, scanner, or scheduled job is expected.",
                "Do not block the source based on this alert alone; record why it is benign if confirmed.",
            ],
        )
    if "ddos" in label or "dos" in label:
        return (
            "Denial-of-service triage",
            [
                "Confirm the affected service, traffic volume, and time window with network telemetry.",
                "Coordinate with the network or hosting team on rate limits or upstream traffic scrubbing.",
                "Preserve flow and packet evidence and monitor service health while controls are applied.",
            ],
        )
    # CIC-IDS2018 names its XSS attack "Brute Force -XSS"; check injection-style
    # web attacks before the generic "brute" credential-abuse match.
    if any(term in label for term in ("xss", "sql", "injection")):
        return web_attack_guidance
    if any(term in label for term in ("brute", "ssh", "ftp", "password")):
        return (
            "Credential-abuse triage",
            [
                "Correlate the source, account, and timestamps with authentication logs.",
                "If abuse is confirmed, reset affected credentials, enforce MFA, and apply login rate limits.",
                "Review successful logins and sessions after the failed attempts for signs of compromise.",
            ],
        )
    if any(term in label for term in ("scan", "recon")):
        return (
            "Reconnaissance triage",
            [
                "Check which hosts and ports were contacted and whether the source is an approved scanner.",
                "Review firewall and service logs for follow-on access attempts.",
                "Restrict exposed services through the approved firewall process if the activity is unauthorized.",
            ],
        )
    if "web" in label:
        return web_attack_guidance
    # "infilteration" is the CIC-IDS2018 spelling of the infiltration class.
    if any(
        term in label
        for term in ("exploit", "shellcode", "worm", "backdoor", "infiltration", "infilteration")
    ):
        return (
            "Exploit or compromise triage",
            [
                "Check the destination host and endpoint alerts for execution or persistence evidence.",
                "If compromise is confirmed, isolate the affected asset under the incident-response process.",
                "Patch the vulnerable service, preserve evidence, and rotate exposed credentials as needed.",
            ],
        )
    return (
        "General threat triage",
        [
            "Verify source, destination, protocol, port, and event time against firewall and endpoint logs.",
            "Review related flows and alerts to establish whether the event is isolated or part of a pattern.",
            "If malicious activity is confirmed, contain it using the organization's incident-response process and preserve evidence.",
        ],
    )


def render_response_guidance(attack_type, severity=None):
    attack_type = clean_attack_type(attack_type)
    heading, actions = response_guidance(attack_type)
    st.subheader("Response and remedies")
    severity_guidance = {
        "Critical": (
            "Critical priority: investigate immediately, correlate related alerts, "
            "and use the incident-response process if malicious activity is confirmed."
        ),
        "High": (
            "High priority: investigate promptly and check related flows and endpoint or firewall logs."
        ),
        "Medium": (
            "Medium priority: review and monitor the record, then escalate if corroborating evidence appears."
        ),
        "Low": (
            "Low priority: retain for context and review if related events or corroborating evidence appear."
        ),
    }
    if severity in severity_guidance:
        st.markdown(f"**Severity: {severity}** — {severity_guidance[severity]}")
    if attack_type:
        st.caption(
            f"Suggested focus for dataset-provided label '{attack_type}'. "
            "Confirm the activity before taking containment action."
        )
    else:
        st.caption(
            "No specific attack category is available; use these general triage steps."
        )
    st.markdown(f"**{heading}**")
    for action in actions:
        st.markdown(f"- {action}")
    st.warning(
        "A model alert is a lead for investigation, not proof of compromise. "
        "Do not automatically block traffic or isolate a host from this score alone."
    )
    render_record_attack_mapping(attack_type)


def render_record_attack_mapping(attack_type):
    """ATT&CK context for one record, from its dataset label only."""
    from dashboard.views.mitre_attack import knowledge_base
    from src.mitre.attack_mapper import label_mapping

    st.markdown("#### MITRE ATT&CK mapping")
    rule, reason = label_mapping(attack_type)
    if rule is None:
        st.caption(f"No evidence-based ATT&CK mapping: {reason} The anomaly score alone is not mapped.")
        return
    kb = knowledge_base()
    st.markdown(
        f"**{rule.technique_id} · {kb.display_name(rule.technique_id)}** "
        f"({', '.join(kb.tactic_names(rule.technique_id))}) · {rule.confidence} confidence"
    )
    st.caption(f"Evidence: dataset label '{escape_markdown(attack_type)}'. {rule.rationale}")
    if st.button("View D3FEND countermeasures", key=f"record_d3fend_{rule.technique_id}"):
        st.session_state["d3fend_focus_technique"] = rule.technique_id
        st.session_state["_soc_next_app_page"] = "MITRE D3FEND"
        st.rerun()


def render_anomaly_investigation(df, results, benign_reference, label_column, reference_is_benign=True):
    """Render details and response guidance for one flagged anomaly."""
    suspicious = results.loc[results["prediction"] == -1].sort_values(
        "anomaly_score",
        ascending=False,
    )
    if suspicious.empty:
        st.success("No suspicious records are available to investigate.")
        return

    if "severity" not in suspicious.columns:
        suspicious = suspicious.copy()
        suspicious["severity"] = assign_severity(
            suspicious["anomaly_score"],
            pd.Series(True, index=suspicious.index),
        )

    selector = st.columns([1, 2.6], gap="small")
    severity_filter = selector[0].selectbox(
        "Severity group",
        options=["All", "Critical", "High", "Medium", "Low"],
        key="investigation_severity_filter",
    )
    if severity_filter != "All":
        suspicious = suspicious.loc[suspicious["severity"] == severity_filter]
    if suspicious.empty:
        st.info(f"No flagged records are currently in the {severity_filter} group.")
        return

    selected_index = selector[1].selectbox(
        "Select a flagged record",
        options=suspicious.index.tolist(),
        format_func=lambda index: (
            f"Record {index} · anomaly score "
            f"{suspicious.loc[index, 'anomaly_score']:.6f}"
        ),
        key="investigation_anomaly_record",
    )
    selected = suspicious.loc[selected_index]
    record = df.loc[selected_index]

    attack_type_column = find_attack_type_column(df, label_column)
    attack_type = clean_attack_type(
        record[attack_type_column]
        if attack_type_column is not None
        else None
    )

    evidence_col, record_col = st.columns([1.65, 1], gap="large")
    with record_col, pane("record"):
        pane_title("Record", f"#{selected_index}")
        identity_roles = (("source_ip", "Source"), ("destination_ip", "Destination"), ("destination_port", "Port"),
                          ("protocol", "Protocol"), ("timestamp", "Time"))
        identity = []
        for role, label in identity_roles:
            column = dataset_column(df, role)
            if column:
                identity.append((label, display_record_value(record[column]), "mono"))
        kv(identity + [
            ("Severity", selected["severity"]),
            ("Anomaly score", f"{selected['anomaly_score']:.6f}", "score"),
            ("Dataset label", describe_dataset_label(attack_type)),
        ])
        st.markdown("#### All fields")
        st.dataframe(
            record.to_frame("Observed value").astype("string"),
            alt="All uploaded traffic fields for the selected flagged record.",
            height=320,
        )
        open_incident = st.button("Open an incident for this record", key=f"incident_from_{selected_index}",
                                  icon=":material/add_alert:", width="stretch")
    with evidence_col:
        section("Case", f"Record #{selected_index} · {describe_dataset_label(attack_type)}")
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Record", str(selected_index))
        col2.metric("Anomaly score", f"{selected['anomaly_score']:.6f}")
        col3.metric("Severity", selected["severity"])
        col4.metric(
            "Dataset attack type",
            describe_dataset_label(attack_type),
        )
        st.caption(
            f"Relative anomaly percentile: {selected['anomaly_percentile']:.2f}%. "
            "This ranks unusualness within the uploaded data; it is not an attack probability."
        )
        reference_percentile = selected.get("reference_percentile")
        if reference_percentile is not None and pd.notna(reference_percentile):
            st.caption(
                f"Detection signal: {selected.get('signal_strength', 'Not available')} · "
                f"more unusual than {reference_percentile:.2f}% of the model's reference "
                "traffic. A confidence indicator for triage, not a probability of attack."
            )


        deviations = pd.DataFrame()
        known_patterns = []
        if isinstance(benign_reference, pd.DataFrame) and not benign_reference.empty:
            explanation = explain_record(record, benign_reference, top_n=10)
            deviations = explanation["feature_deviations"]
            known_patterns = explanation["known_patterns"]

            section("Evidence and anomaly signals")
            if not deviations.empty:
                # Without benign labels the reference is every uploaded row, so it
                # must not be described as confirmed-benign traffic.
                reference_description = (
                    "the benign-labelled reference distribution"
                    if reference_is_benign
                    else "the unlabelled reference data (all uploaded records, not confirmed benign)"
                )
                st.caption(
                    f"Features are compared with {reference_description}. "
                    "These deviations are not causal model explanations."
                )
                st.dataframe(
                    deviations,
                    alt="Selected record feature values compared with benign traffic statistics.",
                    hide_index=True,
                )
                deviation_chart = deviations.replace([np.inf, -np.inf], np.nan).dropna(subset=["robust_deviation"])
                if not deviation_chart.empty:
                    deviation_chart = deviation_chart.iloc[::-1]
                    render_soc_chart(
                        go.Figure(go.Bar(
                            x=deviation_chart["robust_deviation"], y=deviation_chart["feature"], orientation="h",
                            marker={"color": "#9B6DFF"},
                            hovertemplate="%{y}: %{x:.3g} robust deviations<extra></extra>",
                        )).update_xaxes(title="Robust deviation from the reference (median / IQR units)"),
                        key=f"investigation_deviation_{selected_index}", height=max(240, 26 * len(deviation_chart)),
                        alt="Features with the largest robust deviation from the model reference traffic.",
                    )
            else:
                st.info("No usable numeric feature deviations were available.")

            if explanation["known_patterns"]:
                section("Known pattern checks")
                for warning in explanation["known_patterns"]:
                    st.warning(
                        f"**{warning['pattern']}**\n\n"
                        f"{warning['observation']}\n\n"
                        f"**Review note:** {warning['recommendation']}"
                    )

        why_flagged = build_anomaly_flag_reason(
            selected,
            deviations,
            known_patterns,
            reference_is_benign=reference_is_benign,
        )
        render_investigation_documentation(
            dataset=df,
            record=record,
            record_id=selected_index,
            event_type=attack_type,
            why_flagged=why_flagged,
            case_key=f"anomaly_{selected_index}",
        )
        render_response_guidance(attack_type, selected["severity"])
    if open_incident:
        st.session_state["incident_prefill"] = [selected_index]
        st.session_state["incident_select_mode"] = "Pick records"
        st.session_state["_soc_next_app_page"] = "Incident Management"
        st.rerun()


def render_supervised_investigation(df, evaluation):
    """Render the highest-scoring held-out records with remediation guidance."""
    predictions = evaluation["predictions"]
    if "severity" not in predictions.columns:
        predictions = predictions.copy()
        predictions["severity"] = assign_severity(
            predictions["attack_probability"],
            predictions["predicted"] == 1,
        )
    flagged = predictions.loc[predictions["predicted"] == 1].sort_values(
        "attack_probability",
        ascending=False,
    )
    if flagged.empty:
        st.success("No held-out records were predicted as suspicious.")
        return

    severity_filter = st.selectbox(
        "Severity group",
        options=["All", "Critical", "High", "Medium", "Low"],
        key="investigation_supervised_severity_filter",
    )
    if severity_filter != "All":
        flagged = flagged.loc[flagged["severity"] == severity_filter]
    if flagged.empty:
        st.info(f"No held-out records are currently in the {severity_filter} group.")
        return

    selected_index = st.selectbox(
        "Select a flagged held-out record",
        options=flagged.index.tolist(),
        format_func=lambda index: (
            f"Record {index} · model score "
            f"{flagged.loc[index, 'attack_probability']:.4f}"
        ),
        key="investigation_supervised_record",
    )
    prediction = flagged.loc[selected_index]
    record = df.loc[selected_index]
    label_column = evaluation.get("label_column")
    attack_type_column = find_attack_type_column(df, label_column)
    attack_type = clean_attack_type(
        record[attack_type_column]
        if attack_type_column is not None
        else None
    )

    st.markdown("### Selected Held-out Threat Candidate")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Model prediction", prediction["status"])
    col2.metric("Severity", prediction["severity"])
    col3.metric(
        "Dataset actual label",
        "Attack" if int(prediction["actual"]) == 1 else "Normal",
    )
    col4.metric(
        "Dataset attack type",
        describe_dataset_label(attack_type),
    )
    st.caption(
        f"Uncalibrated model attack score: {prediction['attack_probability']:.4f}. "
        "Use it to rank records for review, not as a certainty estimate."
    )

    if int(prediction["actual"]) == 0:
        st.warning(
            "The held-out label is normal. This is a false positive in the evaluation; "
            "review it as a candidate rather than a confirmed threat."
        )
    else:
        st.error(
            "The held-out label marks this record as an attack. Verify its context "
            "before taking response action."
        )

    st.markdown("### Network Traffic Details")
    st.dataframe(
        record.to_frame("Observed value").astype("string"),
        alt="All uploaded traffic fields for the selected held-out record.",
    )
    actual_label = "Attack" if int(prediction["actual"]) == 1 else "Normal"
    why_flagged = (
        "The supervised classifier predicted this held-out record as suspicious. "
        f"Uncalibrated model score: {prediction['attack_probability']:.4f}. "
        f"Ground-truth held-out label: {actual_label}. "
        "The score ranks records for review; it is not a probability or proof of compromise."
    )
    render_investigation_documentation(
        dataset=df,
        record=record,
        record_id=selected_index,
        event_type=attack_type,
        why_flagged=why_flagged,
        case_key=f"supervised_{selected_index}",
    )
    render_response_guidance(attack_type, prediction["severity"])


# =====================================================
# SESSION STATE
# =====================================================

def mitre_context(dataset):
    """Columns and results the ATT&CK/D3FEND pages need for the current run."""
    results = st.session_state.get("detection_results")
    if dataset is None or results is None:
        return None
    label_column = (st.session_state.get("detection_info") or {}).get("label_column")
    return {
        "dataset": dataset,
        "results": results,
        "fingerprint": st.session_state.get("dataset_fingerprint"),
        "attack_type_column": find_attack_type_column(dataset, label_column),
        "source_ip_column": dataset_column(dataset, "source_ip"),
        "destination_port_column": dataset_column(dataset, "destination_port"),
        "timestamp_column": dataset_column(dataset, "timestamp"),
    }


def detection_run_context(dataset, dataset_name):
    """The current detection run and its mappings, for incidents and the overview."""
    results = st.session_state.get("detection_results")
    if dataset is None or results is None:
        return None
    info = dict(st.session_state.get("detection_info") or {})
    info["dataset_name"] = dataset_name
    label_column = info.get("label_column")
    supervised = st.session_state.get("supervised_evaluation")
    return {
        "dataset": dataset,
        "results": results,
        "info": info,
        "mitre": mitre_context(dataset),
        "label_column": label_column,
        "heldout_accuracy": (
            f"{supervised['metrics']['accuracy'] * 100:.2f}% on {supervised['testing_records']:,} "
            "held-out test records (ExtraTrees, supervised)"
            if supervised else None
        ),
        "columns": {
            "attack_type": find_attack_type_column(dataset, label_column),
            "source_ip": dataset_column(dataset, "source_ip"),
            "destination_ip": dataset_column(dataset, "destination_ip"),
            "destination_port": dataset_column(dataset, "destination_port"),
            "timestamp": dataset_column(dataset, "timestamp"),
        },
    }


def data_coverage(dataset):
    """Which optional fields the uploaded CSV provides (for the overview)."""
    label_column = st.session_state.get("cached_label_column") or detect_label_column(dataset)
    pairs = current_profile(dataset).coordinate_pairs
    return {
        "label_column": label_column,
        "attack_type_column": find_attack_type_column(dataset, label_column),
        "source_ip_column": dataset_column(dataset, "source_ip"),
        "destination_ip_column": dataset_column(dataset, "destination_ip"),
        "destination_port_column": dataset_column(dataset, "destination_port"),
        "timestamp_column": dataset_column(dataset, "timestamp"),
        "geo_columns": "; ".join(f"{lat}, {lon}" for lat, lon in pairs) or None,
    }


def clear_detection_state():
    keys = [
        "uploaded_dataset",
        "dataset_profile",
        "parsed_timestamp_cache",
        "dataset_missing_value_count",
        "feature_cache_fingerprint",
        "cached_selected_features",
        "cached_feature_report",
        "label_cache_fingerprint",
        "cached_label_column",
        "cached_supervised_labels",
        "cached_supervised_unavailable_reason",
        "cached_benign_mask",
        "cached_reference_positions",
        "reference_cache_fingerprint",
        "cached_reference_count",
        "detection_results",
        "detection_features",
        "benign_reference",
        "original_dataset",
        "detection_info",
        "dataset_fingerprint",
        "selected_threat_record",
        "supervised_evaluation",
        "torch_evaluation",
        "torch_detection_model",
        "torch_training_history",
        "torch_detection_info",
        "torch_feature_error_summary",
        "torch_reconstruction_error_distribution",
        "analysis_mode",
        "investigation_anomaly_record",
        "investigation_supervised_record",
        "investigation_severity_filter",
        "investigation_supervised_severity_filter",
        "dashboard_severity_filter",
        "heldout_accuracy_error",
        "investigation_observations",
        "soc_new_alerts_pending",
        "soc_alert_popup",
        "threat_report_csv",
        "mitre_mapping_report",
        "dataset_sha256",
        "model_agreement",
        "incident_prefill",
        "incident_records",
        "incident_pdf",
        "d3fend_techniques",
    ]

    for key in keys:
        st.session_state.pop(key, None)

    # Widgets whose options or targets come from the previous dataset (filters,
    # scatter axes, per-record notes and buttons, extracted IOCs) must not carry
    # stale values into the next upload.
    dataset_widget_prefixes = (
        "map_", "monitor_", "investigation_", "anomaly_scatter", "supervised_scatter",
        "torch_eval_scatter", "soc_ack_", "soc_investigate_", "popup_", "record_d3fend_",
        "incident_from_", "save_investigation_record_", "download_investigation_record_",
        "cti_extracted", "cti_last_enrichments", "incident_selected",
    )
    for key in [key for key in st.session_state if str(key).startswith(dataset_widget_prefixes)]:
        st.session_state.pop(key, None)


def cached_label_analysis(df, fingerprint):
    if st.session_state.get("label_cache_fingerprint") == fingerprint:
        return (
            st.session_state.get("cached_label_column"),
            st.session_state.get("cached_supervised_labels"),
            st.session_state.get("cached_supervised_unavailable_reason"),
        )

    label_column = detect_label_column(df)
    supervised_labels = None
    unavailable_reason = None
    if label_column is not None:
        supervised_labels = normalize_dataset_labels(df, label_column)
        if supervised_labels is None:
            unavailable_reason = (
                f"Label column '{label_column}' contains values that this project "
                "does not map safely to normal and attack."
            )
            unmapped_counts = get_unmapped_label_counts(df[label_column])
            if not unmapped_counts.empty:
                examples = []
                for value, count in unmapped_counts.head(8).items():
                    display_value = str(value)
                    if len(display_value) > 80:
                        display_value = display_value[:77] + "..."
                    examples.append(f"{display_value!r}: {int(count):,}")
                remaining_values = len(unmapped_counts) - len(examples)
                value_summary = "; ".join(examples)
                if remaining_values:
                    value_summary += f"; plus {remaining_values:,} other values"
                unavailable_reason += f" Unmapped label values and counts: {value_summary}."
        elif supervised_labels.nunique() != 2:
            unavailable_reason = (
                f"Label column '{label_column}' must include both normal and attack "
                "records for supervised evaluation."
            )

    st.session_state["label_cache_fingerprint"] = fingerprint
    st.session_state["cached_label_column"] = label_column
    st.session_state["cached_supervised_labels"] = supervised_labels
    st.session_state["cached_supervised_unavailable_reason"] = unavailable_reason
    return label_column, supervised_labels, unavailable_reason


def ground_truth_columns(df, label_column):
    """Columns that carry labels or dataset attack categories, not traffic."""
    columns = {}
    attack_type_column = find_attack_type_column(df, label_column)
    for column in df.columns:
        if (
            column == label_column
            or column == attack_type_column
            or str(column).strip().lower() in EVALUATOR_LABEL_COLUMNS
        ):
            columns[column] = "Detected label or attack-category column"
    return columns


def cached_feature_selection(df, fingerprint, label_column=None):
    if st.session_state.get("feature_cache_fingerprint") == fingerprint:
        return (
            st.session_state["cached_selected_features"],
            st.session_state["cached_feature_report"],
        )

    with st.status("Selecting numeric traffic features…", expanded=False) as feature_status:
        # The keyword filter misses label names such as "Type" or
        # "Traffic Type"; a numeric label would otherwise become a model
        # input and leak ground truth into the anomaly scores.
        excluded_label_columns = ground_truth_columns(df, label_column)
        features, report = select_features(df.drop(columns=list(excluded_label_columns)))
        report["excluded_features"] = {
            **excluded_label_columns,
            **report["excluded_features"],
        }
        report["excluded_count"] = len(report["excluded_features"])
        report["total_columns"] = len(df.columns)
        st.session_state["cached_selected_features"] = features
        st.session_state["cached_feature_report"] = report
        st.session_state["feature_cache_fingerprint"] = fingerprint
        feature_status.update(
            label=f"Feature selection complete · {len(report['selected_features']):,} numeric features",
            state="complete",
            expanded=False,
        )
    return features, report


NEAR_PERFECT_ACCURACY = 0.995


def render_heldout_sample_note(metrics):
    """Show how many records back the held-out metrics, and flag near-perfect scores."""
    confusion = metrics["confusion_matrix"]
    normal = confusion["true_negative"] + confusion["false_positive"]
    attack = confusion["false_negative"] + confusion["true_positive"]
    st.caption(
        f"Held-out test set: {normal:,} normal and {attack:,} attack records. "
        "Small classes make percentages move in large steps."
    )
    if metrics["accuracy"] >= NEAR_PERFECT_ACCURACY:
        st.warning(
            "Near-perfect held-out accuracy usually means the attacks in this file are "
            "trivially separable (for example one feature, a port, or a capture artifact "
            "distinguishes them), not that the model will perform this well on other "
            "traffic. Duplicate rows are already kept within one partition. Validate on a "
            "different capture before citing this figure.",
            icon=":material/priority_high:",
        )


def render_supervised_evaluation(df, label_column):
    """Run and display a grouped held-out evaluation for labelled data."""
    st.divider()
    st.subheader("Supervised model evaluation")
    st.caption(
        "The labelled dataset is divided into training, validation, and "
        "held-out test partitions. Exact duplicate traffic-feature rows are "
        "kept together; labels and identifiers are excluded from grouping."
    )

    if st.button("Run supervised evaluation", key="run_supervised_evaluation", icon=":material/rocket_launch:"):
        try:
            with st.spinner(
                "Training the classifier and evaluating the held-out partition..."
            ):
                result = evaluate_supervised_model(df, random_state=42)
            if result.get("available"):
                store_supervised_evaluation(result)
            else:
                st.session_state.pop("supervised_evaluation", None)
                st.warning(result.get("reason", "Evaluation is unavailable."))
        except Exception as error:
            LOGGER.exception("Supervised evaluation failed")
            st.session_state.pop("supervised_evaluation", None)
            st.error(failure_message("Supervised evaluation failed", error))

    result = st.session_state.get("supervised_evaluation")
    if not result:
        st.info("Run the evaluation to see validation and held-out test results.")
        return

    st.success(
        f"Evaluation completed using label column '{label_column}'. "
        "The metrics below describe this upload's held-out test partition."
    )

    st.markdown("#### Held-out Test Performance")
    metrics = result["metrics"]
    metric_columns = st.columns(5)
    for column, title, key in zip(
        metric_columns,
        (
            "Accuracy Rate",
            "Prediction Rate",
            "Precision",
            "Recall",
            "F1 score",
        ),
        (
            "accuracy",
            "prediction_rate",
            "precision",
            "recall",
            "f1_score",
        ),
    ):
        column.metric(title, f"{metrics[key] * 100:.2f}%")
    render_heldout_sample_note(metrics)

    validation = result["validation_metrics"]
    st.caption(
        f"Validation accuracy: {validation['accuracy'] * 100:.2f}% · "
        f"Validation F1: {validation['f1_score'] * 100:.2f}% · "
        f"False positive rate: {metrics['false_positive_rate'] * 100:.2f}%"
    )

    split_columns = st.columns(4)
    split_columns[0].metric("Training records", f"{result['training_records']:,}")
    split_columns[1].metric("Validation records", f"{result['validation_records']:,}")
    split_columns[2].metric("Held-out test records", f"{result['testing_records']:,}")
    split_columns[3].metric("Selected features", len(result["selected_features"]))

    st.caption(
        f"Model: {result['evaluation_method']} · "
        f"Split: {result['split_strategy']}"
    )

    confusion = metrics["confusion_matrix"]
    confusion_frame = pd.DataFrame(
        [
            [confusion["true_negative"], confusion["false_positive"]],
            [confusion["false_negative"], confusion["true_positive"]],
        ],
        index=pd.Index(["Normal", "Attack"], name="Actual"),
        columns=pd.Index(["Normal", "Attack"], name="Predicted"),
    )
    st.markdown("#### Held-out Test Confusion Matrix")
    st.dataframe(
        confusion_frame,
        alt="Confusion matrix for normal and attack records in the held-out test partition.",
    )

    predictions = result["predictions"].copy()
    if "severity" not in predictions.columns:
        predictions["severity"] = assign_severity(
            predictions["attack_probability"],
            predictions["predicted"] == 1,
        )
    report = df.loc[predictions.index].copy()
    if "attack_probability" in predictions.columns:
        predictions = predictions.rename(
            columns={"attack_probability": "model_attack_score_uncalibrated"}
        )
    for column in predictions.columns:
        output_column = column
        if output_column in report.columns:
            output_column = f"evaluation_{output_column}"
        report[output_column] = predictions[column]

    st.markdown("#### :material/flag: Highest-risk held-out threats")
    suspicious_indices = predictions.loc[
        predictions["predicted"] == 1
    ].sort_values(
        "model_attack_score_uncalibrated",
        ascending=False,
    ).index

    if len(suspicious_indices):
        st.caption(
            "These held-out records were predicted as suspicious and are ranked "
            "by model attack score. Original traffic fields and actual labels "
            "are included for investigation. The score is not calibrated."
        )
        st.dataframe(
            report.loc[suspicious_indices].head(100),
            alt="Highest-scoring held-out traffic records predicted as suspicious, including traffic fields and actual labels.",
            height=400,
        )
    else:
        st.success("No held-out traffic records were predicted as suspicious.")

    render_attack_type_distribution(
        df, suspicious_indices, label_column, "Attack types among flagged test records"
    )

    test_plot_features = df.loc[
        predictions.index,
        result["selected_features"],
    ]
    render_traffic_scatter(
        test_plot_features,
        predictions["severity"],
        result["selected_features"],
        key_prefix="supervised",
        title="Held-out Traffic Feature Scatter Plot",
    )

    st.markdown("#### Held-out Test Predictions")
    st.caption(
        "Predictions are shown only for held-out test rows. "
        "The model attack score is not a calibrated probability."
    )
    st.dataframe(
        report.head(1000),
        alt="First 1,000 held-out traffic records with their actual labels and model predictions.",
        height=400,
    )

    csv_data = csv_export_bytes(report)
    st.download_button(
        label="Download Held-out Evaluation Report",
        data=csv_data,
        file_name="held_out_evaluation_report.csv",
        mime="text/csv",
        key="download_supervised_evaluation",
    )

    st.info(
        "These results measure performance on one grouped split of the uploaded "
        "dataset. They do not guarantee the same performance on another dataset "
        "or in live network traffic."
    )


def render_torch_evaluation(df, label_column):
    """Display a validation-tuned PyTorch autoencoder evaluation."""
    st.divider()
    st.subheader("PyTorch deep autoencoder evaluation")
    st.caption(
        "The autoencoder learns from benign training traffic. Validation labels "
        "select the alert threshold, and the grouped held-out test partition is "
        "used only for final metrics."
    )
    control_columns = st.columns(2)
    max_epochs = control_columns[0].slider(
        "Maximum training epochs",
        min_value=5,
        max_value=100,
        value=30,
        step=5,
        key="torch_eval_max_epochs",
    )
    max_validation_fpr = control_columns[1].slider(
        "Validation false-positive-rate budget",
        min_value=1,
        max_value=20,
        value=5,
        step=1,
        format="%d%%",
        key="torch_eval_max_validation_fpr",
        help="The cutoff maximizes validation recall while staying within this FPR budget.",
    )
    if st.button(
        "Train and evaluate PyTorch autoencoder",
        key="run_torch_autoencoder_evaluation",
        width="stretch",
    ):
        try:
            with st.spinner("Training on benign traffic and evaluating the held-out partition..."):
                evaluation = evaluate_torch_autoencoder(
                    df,
                    random_state=42,
                    max_epochs=max_epochs,
                    patience=8,
                    max_validation_fpr=max_validation_fpr / 100.0,
                    device="cpu",
                )
            if evaluation.get("available"):
                predictions = evaluation["predictions"].copy()
                predictions["severity"] = assign_severity(
                    predictions["anomaly_score"],
                    predictions["predicted"] == 1,
                )
                evaluation["predictions"] = predictions
                st.session_state["torch_evaluation"] = evaluation
                st.session_state.pop("heldout_accuracy_error", None)
            else:
                st.session_state.pop("torch_evaluation", None)
                st.warning(evaluation.get("reason", "PyTorch evaluation is unavailable."))
        except Exception as error:
            LOGGER.exception("PyTorch held-out evaluation failed")
            st.session_state.pop("torch_evaluation", None)
            st.error(failure_message("PyTorch evaluation failed", error))

    result = st.session_state.get("torch_evaluation")
    if not result:
        st.info("Train the autoencoder to see validation and held-out test results.")
        return

    st.success(
        f"Evaluation completed using label column '{label_column}'. "
        "Displayed test metrics use the untouched grouped test partition."
    )
    metrics = result["metrics"]
    with st.container(horizontal=True):
        st.metric("Held-out accuracy", f"{metrics['accuracy'] * 100:.2f}%")
        st.metric("Balanced accuracy", f"{metrics['balanced_accuracy'] * 100:.2f}%")
        st.metric("Precision", f"{metrics['precision'] * 100:.2f}%")
        st.metric("Recall", f"{metrics['recall'] * 100:.2f}%")
        st.metric("F1 score", f"{metrics['f1_score'] * 100:.2f}%")
    render_heldout_sample_note(metrics)

    validation = result["validation_metrics"]
    st.caption(
        f"Validation F1: {validation['f1_score'] * 100:.2f}% · "
        f"Validation FPR budget: {result['max_validation_fpr'] * 100:.1f}% · "
        f"Validation FPR: {validation['false_positive_rate'] * 100:.2f}% · "
        f"Held-out false-positive rate: {metrics['false_positive_rate'] * 100:.2f}% · "
        f"ROC-AUC: {metrics['roc_auc'] * 100:.2f}% · "
        f"PR-AUC: {metrics['pr_auc'] * 100:.2f}% · "
        f"Threshold: {result['threshold']:.6f}"
    )
    split_columns = st.columns(4)
    split_columns[0].metric("Training rows", f"{result['training_records']:,}")
    split_columns[1].metric("Benign training rows", f"{result['benign_training_records']:,}")
    split_columns[2].metric("Validation rows", f"{result['validation_records']:,}")
    split_columns[3].metric("Held-out test rows", f"{result['testing_records']:,}")
    st.caption(
        f"Split: {result['split_strategy']} · "
        f"Training time: {metrics['training_time_seconds']:.2f}s · "
        f"Held-out inference: {metrics['inference_ms_per_record']:.3f}ms/record"
    )

    history = pd.DataFrame(result["training_history"])
    history.index.name = "epoch"
    history = history.reset_index()
    st.markdown("#### Training and validation loss")
    st.line_chart(
        history,
        x="epoch",
        y=["train_loss", "validation_loss"],
        alt="Training and benign-validation reconstruction loss by epoch",
    )

    confusion = metrics["confusion_matrix"]
    confusion_frame = pd.DataFrame(
        [
            [confusion["true_negative"], confusion["false_positive"]],
            [confusion["false_negative"], confusion["true_positive"]],
        ],
        index=pd.Index(["Normal", "Attack"], name="Actual"),
        columns=pd.Index(["Normal", "Attack"], name="Predicted"),
    )
    st.markdown("#### Held-out test confusion matrix")
    st.dataframe(
        confusion_frame,
        alt="Held-out true and false predictions for normal and attack traffic.",
    )

    predictions = result["predictions"].copy()
    report = df.loc[predictions.index].copy()
    for column in predictions.columns:
        output_column = column if column not in report.columns else f"evaluation_{column}"
        report[output_column] = predictions[column]

    st.markdown("#### Highest-risk held-out records")
    suspicious_indices = predictions.loc[
        predictions["predicted"] == 1
    ].sort_values("anomaly_score", ascending=False).index
    if len(suspicious_indices):
        st.caption(
            "These held-out records have the largest reconstruction errors. "
            "The error is a ranking score, not an attack probability."
        )
        st.dataframe(
            report.loc[suspicious_indices].head(100),
            alt="Highest-error held-out traffic records predicted as suspicious.",
            height=400,
        )
    else:
        st.success("No held-out traffic records crossed the validation-selected threshold.")

    render_attack_type_distribution(
        df, suspicious_indices, label_column, "Dataset-provided attack labels among flagged test rows"
    )
    test_plot_features = df.loc[predictions.index, result["selected_features"]]
    render_traffic_scatter(
        test_plot_features,
        predictions["severity"],
        result["selected_features"],
        key_prefix="torch_eval",
        title="Held-out traffic scatter plot by severity",
    )

    if len(suspicious_indices):
        from src.torch_autoencoder import reconstruction_errors

        top_indices = suspicious_indices[:250]
        top_features = prepare_features(
            df.loc[top_indices],
            result["selected_features"],
            result["medians"],
        )
        feature_errors = reconstruction_errors(result["model"], top_features)
        feature_summary = (
            feature_errors.mean()
            .nlargest(12)
            .sort_values(ascending=True)
            .rename("mean squared reconstruction error")
        )
        st.markdown("#### Features contributing most to held-out reconstruction error")
        st.bar_chart(
            feature_summary,
            color="#ef4444",
            horizontal=True,
            alt="Mean per-feature reconstruction error for the highest-risk held-out records.",
        )

    st.markdown("#### Held-out evaluation report")
    st.dataframe(
        report.head(1000),
        alt="Up to 1,000 held-out traffic records with actual labels and autoencoder predictions.",
        height=400,
    )
    st.download_button(
        "Download PyTorch held-out evaluation report",
        data=csv_export_bytes(report),
        file_name="pytorch_autoencoder_held_out_report.csv",
        mime="text/csv",
        key="download_torch_evaluation",
    )
    st.info(
        "These results describe one grouped split of this labelled dataset. "
        "They do not guarantee performance on a different dataset or on live traffic."
    )


def render_torch_investigation(df, evaluation):
    """Investigate a validation-tuned autoencoder alert from held-out rows."""
    predictions = evaluation["predictions"]
    flagged = predictions.loc[predictions["predicted"] == 1].sort_values(
        "anomaly_score", ascending=False
    )
    if flagged.empty:
        st.success("No held-out records crossed the validation-selected threshold.")
        return

    severity_filter = st.selectbox(
        "Severity group",
        options=["All", "Critical", "High", "Medium", "Low"],
        key="investigation_torch_severity_filter",
    )
    if severity_filter != "All":
        flagged = flagged.loc[flagged["severity"] == severity_filter]
    if flagged.empty:
        st.info(f"No held-out autoencoder alerts are in the {severity_filter} group.")
        return

    selected_index = st.selectbox(
        "Select a flagged held-out record",
        options=flagged.index.tolist(),
        format_func=lambda index: (
            f"Record {index} · reconstruction error "
            f"{flagged.loc[index, 'anomaly_score']:.6f}"
        ),
        key="investigation_torch_record",
    )
    prediction = flagged.loc[selected_index]
    record = df.loc[selected_index]
    attack_type_column = find_attack_type_column(df, evaluation.get("label_column"))
    attack_type = clean_attack_type(
        record[attack_type_column] if attack_type_column is not None else None
    )

    st.markdown("### Selected PyTorch threat candidate")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Model prediction", prediction["status"])
    col2.metric("Severity", prediction["severity"])
    col3.metric("Dataset actual label", "Attack" if int(prediction["actual"]) else "Normal")
    col4.metric("Dataset attack type", describe_dataset_label(attack_type))
    st.caption(
        f"Mean scaled squared reconstruction error: {prediction['anomaly_score']:.6f} · "
        f"Validation-selected threshold: {evaluation['threshold']:.6f}. "
        "This score is not an attack probability."
    )
    st.dataframe(
        record.to_frame("Observed value").astype("string"),
        alt="All uploaded fields for the selected held-out autoencoder alert.",
    )
    actual_label = "Attack" if int(prediction["actual"]) else "Normal"
    why_flagged = (
        "The PyTorch deep autoencoder reconstructed this held-out record with "
        f"a mean scaled squared error of {prediction['anomaly_score']:.6f}, "
        f"at or above the validation-selected threshold {evaluation['threshold']:.6f}. "
        f"The held-out ground-truth label is {actual_label}. This is a review lead, "
        "not proof of compromise."
    )
    render_investigation_documentation(
        dataset=df,
        record=record,
        record_id=selected_index,
        event_type=attack_type,
        why_flagged=why_flagged,
        case_key=f"torch_{selected_index}",
    )
    render_response_guidance(attack_type, prediction["severity"])


def goto_page(page, label, key, *, primary=False):
    """Navigation button to another route (same mechanism the pages already use)."""
    if st.button(label, key=key, type="primary" if primary else "secondary"):
        st.session_state["_soc_next_app_page"] = page
        st.rerun()


RESULT_PAGES = {
    "Security Events": ("Security Events", "Triage flagged records: filter, inspect, acknowledge and open investigations.", "Hunt"),
    "Network Analysis": ("Network Analysis", "Hosts, communication paths, protocols and locations from the file's own network fields.", "Hunt"),
    "Anomaly Detection": ("Anomaly Detection", "How the model separated normal from suspicious records, what drives it, and how it was evaluated.", "Hunt"),
}


def build_run_context(df, fingerprint):
    """Everything the results views need from the current detection run."""
    results = st.session_state["detection_results"]
    if "severity" not in results.columns:
        results = results.copy()
        results["severity"] = assign_severity(results["anomaly_score"], results["prediction"] == -1)
        st.session_state["detection_results"] = results
    label_column, supervised_labels, supervised_unavailable_reason = cached_label_analysis(df, fingerprint)
    severity_counts = results.loc[results["prediction"] == -1, "severity"].value_counts()
    suspicious_count = int((results["prediction"] == -1).sum())
    saved_evaluation = st.session_state.get("supervised_evaluation")
    labels_are_usable = supervised_labels is not None and supervised_labels.nunique() == 2
    if saved_evaluation:
        accuracy_display = f"{saved_evaluation['metrics']['accuracy'] * 100:.2f}%"
    elif labels_are_usable:
        accuracy_display = "Not run"
    else:
        accuracy_display = "Unavailable"
    last_detection_info = st.session_state.get("detection_info", {}) or {}
    return {
        "df": df,
        "results": results,
        "original_dataset": st.session_state["original_dataset"],
        "detection_features": st.session_state["detection_features"],
        "benign_reference": st.session_state["benign_reference"],
        "label_column": label_column,
        "supervised_labels": supervised_labels,
        "supervised_unavailable_reason": supervised_unavailable_reason,
        "labels_are_usable": labels_are_usable,
        "saved_evaluation": saved_evaluation,
        "accuracy_display": accuracy_display,
        "last_detection_info": last_detection_info,
        "model_name": last_detection_info.get("model_name", "Anomaly detector"),
        "normal_count": int((results["prediction"] == 1).sum()),
        "suspicious_count": suspicious_count,
        "suspicious_results": results[results["prediction"] == -1].sort_values("anomaly_score", ascending=False),
        "severity_counts": severity_counts,
        "critical_count": int(severity_counts.get("Critical", 0)),
        "high_count": int(severity_counts.get("High", 0)),
        "medium_count": int(severity_counts.get("Medium", 0)),
        "low_count": int(severity_counts.get("Low", 0)),
        "prediction_rate": suspicious_count / len(results) if len(results) else 0.0,
    }


def render_results_summary(run, headline=True):
    """Headline, ticker band and severity summary of the run."""
    results = run["results"]
    accuracy_display = run["accuracy_display"]
    model_name = run["model_name"]
    suspicious_count = run["suspicious_count"]
    critical_count = run["critical_count"]
    high_count = run["high_count"]
    medium_count = run["medium_count"]
    low_count = run["low_count"]
    prediction_rate = run["prediction_rate"]
    st.markdown('<div id="soc-overview"></div>', unsafe_allow_html=True)
    if headline:
        situation(
            f"{suspicious_count:,} <span>of {len(results):,} records flagged</span>"
            + (f" · <em>{critical_count:,} critical</em>" if critical_count else ""),
            f"<b>{escape(model_name)}</b> · prediction rate {prediction_rate * 100:.2f}% (share flagged, not accuracy). "
            "Severity is a relative triage tier among flagged records (top 5% Critical, next 20% High, next 35% "
            "Medium, rest Low), not a confirmed impact rating.",
        )
    with st.container(key="kpis"):
        kpi = st.columns(6)
        kpi[0].metric("Events analysed", f"{len(results):,}")
        kpi[1].metric("Suspicious", f"{suspicious_count:,}", help="Records the model flagged as anomalous.")
        kpi[2].metric("Critical", f"{critical_count:,}")
        kpi[3].metric("High", f"{high_count:,}")
        kpi[4].metric("Prediction rate", f"{prediction_rate * 100:.2f}%",
                      help="Share of records flagged. This is not an accuracy score.")
        kpi[5].metric(
            "Held-out accuracy", accuracy_display,
            help=(
                "Only from comparing supervised predictions with labels in a held-out test partition; "
                "never inferred from the unsupervised detector."
            ),
        )
    if not headline:
        return
    if suspicious_count:
        st.error(
            f"{suspicious_count:,} suspicious records detected: "
            f"{critical_count:,} Critical, {high_count:,} High, "
            f"{medium_count:,} Medium, and {low_count:,} Low. Review Critical records first."
        )
    else:
        st.success("No suspicious records were identified by the current model.")


def render_hunt_overview(run):
    """Threat Hunting overview: activity, scores, severity, top detections."""
    results = run["results"]
    original_dataset = run["original_dataset"]
    label_column = run["label_column"]
    normal_count = run["normal_count"]
    suspicious_results = run["suspicious_results"]
    severity_counts = run["severity_counts"]
    main, side = st.columns([1.75, 1], gap="large")
    with main:
        render_activity_timeline(original_dataset, results)
        st.markdown("#### Anomaly score distribution")
        render_score_distribution(results)
    with side:
        st.markdown("#### Severity composition · all records")
        severity_strip({**severity_counts.to_dict(), "Normal": normal_count}, len(results))
        st.markdown("#### Signal strength vs reference traffic")
        if not render_signal_strength(results, key="overview_signal_strength"):
            st.caption("Run detection again to compute reference-based signal strength.")
        st.markdown("#### Highest-risk detections")
        top_flagged = suspicious_results.head(8)
        if top_flagged.empty:
            empty_state("No flagged records", "The current model did not flag any record in this file.")
        else:
            attack_column_top = find_attack_type_column(original_dataset, label_column)
            source_column_top = dataset_column(original_dataset, "source_ip")
            destination_column_top = dataset_column(original_dataset, "destination_ip")
            st.html(notification_list_html([
                notification_item_html(
                    row["severity"],
                    describe_dataset_label(original_dataset.loc[index, attack_column_top])
                    if attack_column_top else f"Record #{index}",
                    meta=[("#", index)]
                    + ([("src", display_record_value(original_dataset.loc[index, source_column_top]))] if source_column_top else [])
                    + ([("dst", display_record_value(original_dataset.loc[index, destination_column_top]))] if destination_column_top else []),
                    score=f"{float(row['anomaly_score']):.4f}",
                )
                for index, row in top_flagged.iterrows()
            ]))
            goto_page("Security Events", "Triage in Security Events", "hunt_goto_events")
    render_attack_type_distribution(
        original_dataset, suspicious_results.index, label_column, "Attack types among flagged records"
    )


def render_events_section(run):
    """Security Events: triage workspace and event board."""
    results = run["results"]
    original_dataset = run["original_dataset"]
    label_column = run["label_column"]
    accuracy_display = run["accuracy_display"]
    model_name = run["model_name"]
    suspicious_results = run["suspicious_results"]
    severity_counts = run["severity_counts"]
    prediction_rate = run["prediction_rate"]
    render_alert_monitoring(original_dataset, results, label_column)
    section(
        "Event board",
        "Every flagged record as a sortable board. Investigate opens the record in Investigations.",
    )
    control_room_result = render_soc_control_room(build_soc_control_room_data(
        original_dataset,
        results,
        suspicious_results,
        severity_counts,
        label_column,
        accuracy_display,
        prediction_rate,
        model_name,
    ))
    investigation_action = getattr(control_room_result, "investigate", None)
    if isinstance(investigation_action, dict):
        record_id = investigation_action.get("recordId")
        severity_value = investigation_action.get("severity")
        if record_id not in results.index:
            matching_ids = results.index[results.index.astype(str) == str(record_id)]
            record_id = matching_ids[0] if len(matching_ids) else None
        if record_id is not None:
            st.session_state["investigation_anomaly_record"] = record_id
            if severity_value in SEVERITY_ORDER[:-1]:
                st.session_state["investigation_severity_filter"] = severity_value
            st.session_state["_soc_next_app_page"] = "Investigate Threats & Remedies"
            st.rerun()


def render_network_section(run):
    """Network Analysis: host graph, paths, protocols, geography."""
    results = run["results"]
    original_dataset = run["original_dataset"]
    detection_features = run["detection_features"]
    label_column = run["label_column"]
    network_profile = current_profile(original_dataset)
    shown = [render_network_graph(original_dataset, results)]
    left, right = st.columns(2, gap="large")
    with left:
        shown.append(render_flow_relationships(original_dataset, results))
        shown.append(render_protocol_distribution(original_dataset, results))
    with right:
        render_top_sources(original_dataset, results)
        render_country_activity(original_dataset, results)
    render_global_threat_map(original_dataset, results, label_column)
    shown.append(network_profile.supports("supports_geographical_analysis"))
    st.markdown('<div id="soc-traffic-analysis"></div>', unsafe_allow_html=True)
    render_traffic_scatter(
        detection_features,
        results["severity"],
        list(detection_features.columns),
        key_prefix="anomaly",
        title="Traffic scatter plot by severity",
    )
    if not any(shown):
        empty_state(
            "No network fields",
            "This file has no validated IP, protocol or coordinate fields, so only the feature-space scatter is "
            "shown. See Data capabilities on Threat Hunting for details.",
        )


def render_model_section(run):
    """Anomaly Detection: separation, drivers and evaluation of the model."""
    df = run["df"]
    results = run["results"]
    detection_features = run["detection_features"]
    benign_reference = run["benign_reference"]
    supervised_unavailable_reason = run["supervised_unavailable_reason"]
    labels_are_usable = run["labels_are_usable"]
    saved_evaluation = run["saved_evaluation"]
    last_detection_info = run["last_detection_info"]
    model_name = run["model_name"]
    suspicious_count = run["suspicious_count"]
    suspicious_results = run["suspicious_results"]
    prediction_rate = run["prediction_rate"]
    st.markdown('<div id="soc-model-performance"></div>', unsafe_allow_html=True)
    cutoff_value, cutoff_kind = alert_cutoff(results)
    separation, facts = st.columns([1.75, 1], gap="large")
    with separation:
        section(
            "Normal vs suspicious separation",
            "Every scored record by anomaly score, split by the model's decision. Records right of the "
            "cutoff are flagged.",
        )
        render_score_distribution(results, by="class", key="model_score_separation", height=340)
    with facts:
        section("Run")
        kv([
            ("Model", model_name),
            ("Reference", last_detection_info.get("reference_mode", "—")),
            ("Fit rows", f"{last_detection_info.get('training_records', 0):,}", "mono"),
            ("Scored records", f"{last_detection_info.get('scored_records', len(results)):,}", "mono"),
            ("Flagged", f"{suspicious_count:,} · {prediction_rate * 100:.2f}%", "mono"),
            ("Alert cutoff", f"{cutoff_value:.6g} ({cutoff_kind})" if cutoff_value is not None else "—", "score"),
            ("Features", f"{detection_features.shape[1]:,}", "mono"),
            ("Run id", last_detection_info.get("run_id", "not saved"), "mono"),
        ])
        st.markdown("#### Signal strength (detection confidence)")
        if not render_signal_strength(results, key="model_signal_strength"):
            st.caption("Reference-based signal strength is not available for this run.")
        st.caption("Signal strength ranks how unusual a flagged record is versus the reference rows; it is not a probability of attack.")
    render_feature_deviation(detection_features, benign_reference, results)
    section("Model evaluation")
    if saved_evaluation:
        performance = saved_evaluation.get("metrics", {})
        performance_cols = st.columns(4)
        for column, metric, label in zip(
            performance_cols,
            ("accuracy", "precision", "recall", "f1_score"),
            ("Held-out accuracy", "Precision", "Recall", "F1 score"),
        ):
            column.metric(label, f"{performance.get(metric, 0.0) * 100:.2f}%")
        st.caption(
            f"Measured on {saved_evaluation['testing_records']:,} grouped test records "
            "held out from model fitting and threshold selection; the unsupervised alert count is a separate result."
        )
        render_confusion_matrix(performance, key="model_confusion_supervised")
    elif st.session_state.get("torch_evaluation"):
        torch_metrics = st.session_state["torch_evaluation"].get("metrics", {})
        performance_cols = st.columns(4)
        for column, metric, label in zip(
            performance_cols,
            ("accuracy", "precision", "recall", "f1_score"),
            ("Held-out accuracy", "Precision", "Recall", "F1 score"),
        ):
            column.metric(label, f"{torch_metrics.get(metric, 0.0) * 100:.2f}%")
        st.caption("PyTorch held-out metrics use test records excluded from training and threshold tuning.")
        render_confusion_matrix(torch_metrics, key="model_confusion_torch")
    else:
        st.info(
            "Run a labelled held-out evaluation to display measured accuracy, precision, recall, and F1. "
            "Unsupervised anomaly results do not produce accuracy."
        )
    if labels_are_usable and not saved_evaluation:
        if st.button(
            "Calculate held-out accuracy",
            key="calculate_heldout_accuracy",
            help="Runs a grouped train/validation/test evaluation using recognized labels.",
        ):
            try:
                with st.spinner(
                    "Training a supervised model and scoring the held-out test records..."
                ):
                    accuracy_result = evaluate_supervised_model(df, random_state=42)
                if accuracy_result.get("available"):
                    store_supervised_evaluation(accuracy_result)
                    st.session_state.pop("heldout_accuracy_error", None)
                    st.rerun()
                st.session_state["heldout_accuracy_error"] = accuracy_result.get(
                    "reason",
                    "Held-out accuracy is unavailable for this dataset.",
                )
            except Exception as error:
                LOGGER.exception("Held-out accuracy calculation failed")
                st.session_state["heldout_accuracy_error"] = failure_message("Held-out accuracy could not be computed", error)

    if st.session_state.get("heldout_accuracy_error"):
        st.warning(
            "Held-out accuracy could not be calculated: "
            f"{st.session_state['heldout_accuracy_error']}"
        )

    if saved_evaluation:
        st.caption(
            f"Held-out accuracy is from {saved_evaluation['testing_records']:,} "
            "grouped test records; the unsupervised alert count remains a separate result."
        )
    elif supervised_unavailable_reason:
        st.caption(f"Held-out accuracy unavailable: {supervised_unavailable_reason}")


    if last_detection_info.get("training_records"):
        st.caption(
            f"{model_name} fit rows: {last_detection_info['training_records']:,} of "
            f"{last_detection_info.get('reference_records', last_detection_info['training_records']):,} reference rows · "
            f"scored records: {last_detection_info.get('scored_records', len(results)):,}."
        )
    torch_detection_info = st.session_state.get("torch_detection_info")
    if torch_detection_info:
        st.caption(
            f"PyTorch detection cutoff: validation-reference {torch_detection_info['reference_percentile']:.1f}th "
            f"percentile ({torch_detection_info['threshold']:.6f}); "
            f"training time {torch_detection_info['training_seconds']:.2f}s. "
            "No accuracy is calculated for this unsupervised detection run."
        )
    render_training_curve(st.session_state.get("torch_training_history"))
    if st.session_state.get("torch_detection_model") is not None and suspicious_count:
        st.markdown("#### Feature-level reconstruction error")
        if st.button(
            "Analyze feature reconstruction errors",
            key="analyze_torch_feature_errors",
        ):
            try:
                from src.torch_autoencoder import reconstruction_errors

                top_indices = suspicious_results.head(1000).index
                top_feature_rows = detection_features.loc[top_indices]
                error_frame = reconstruction_errors(
                    st.session_state["torch_detection_model"],
                    top_feature_rows,
                )
                st.session_state["torch_feature_error_summary"] = (
                    error_frame.mean()
                    .nlargest(15)
                    .sort_values(ascending=True)
                    .rename("mean squared reconstruction error")
                )
                st.session_state["torch_reconstruction_error_distribution"] = (
                    error_frame.mean(axis=1).rename("Reconstruction error")
                )
            except Exception as error:
                LOGGER.exception("Feature reconstruction analysis failed")
                st.warning(failure_message("Feature reconstruction analysis failed", error))

        feature_error_summary = st.session_state.get("torch_feature_error_summary")
        if feature_error_summary is not None:
            error_data = feature_error_summary.rename_axis("Feature").reset_index(name="Mean squared error")
            error_fig = px.bar(
                error_data, x="Mean squared error", y="Feature", orientation="h",
                color_discrete_sequence=[SEVERITY_COLORS["Critical"]],
            )
            error_fig.update_layout(
                height=420, margin={"l": 8, "r": 8, "t": 8, "b": 8},
                showlegend=False,
            )
            render_soc_chart(error_fig, width="stretch", key="feature_reconstruction_errors")
            reconstruction_distribution = st.session_state.get("torch_reconstruction_error_distribution")
            if reconstruction_distribution is not None and not reconstruction_distribution.empty:
                distribution_fig = px.histogram(
                    reconstruction_distribution.rename_axis("Record").reset_index(),
                    x="Reconstruction error", nbins=36,
                    color_discrete_sequence=[SEVERITY_COLORS["Critical"]],
                    labels={"Reconstruction error": "Mean per-record reconstruction error"},
                )
                distribution_fig.update_layout(
                    height=320, margin={"l": 8, "r": 8, "t": 8, "b": 8},
                    showlegend=False,
                )
                st.markdown("#### Autoencoder reconstruction error distribution")
                st.caption("Distribution is calculated over up to the 1,000 highest-ranked suspicious records.")
                render_soc_chart(distribution_fig, width="stretch", key="torch_reconstruction_error_distribution_chart")


def render_data_section(run):
    """Flagged records, all results, export and data scope."""
    results = run["results"]
    original_dataset = run["original_dataset"]
    model_name = run["model_name"]
    suspicious_results = run["suspicious_results"]
    st.markdown('<div id="soc-investigation"></div>', unsafe_allow_html=True)
    section("Flagged records", "Flagged records with their original fields and model scores, ranked by anomaly score.")
    if not suspicious_results.empty:

        severity_filter = st.selectbox(
            "Show threat severity",
            options=["All severities", "Critical", "High", "Medium", "Low"],
            key="dashboard_severity_filter",
        )
        displayed_results = suspicious_results
        if severity_filter != "All severities":
            displayed_results = suspicious_results.loc[
                suspicious_results["severity"] == severity_filter
            ]

        high_priority_records = original_dataset.loc[
            displayed_results.index
        ].copy()
        for column in displayed_results.columns:
            output_column = column
            if output_column in high_priority_records.columns:
                output_column = f"model_{output_column}"
            high_priority_records[output_column] = displayed_results[column]

        st.caption(
            f"Showing {len(displayed_results):,} {severity_filter.lower()} flagged "
            "records, ranked by anomaly score. Severity is a relative triage tier; "
            "the score does not confirm attacks."
        )

        st.dataframe(
            high_priority_records.head(100),
            alt="Severity-filtered anomalous traffic records with original uploaded fields and model scores.",
            width="stretch",
            height=400
        )

    else:

        st.info("No suspicious records to display.")

    section("All detection results", "Original traffic fields plus model output; first 1,000 rows by anomaly score.")
    display_indices = results.index[:1000]
    all_detection_records = original_dataset.loc[display_indices].copy()
    display_results = results.loc[display_indices]
    for column in display_results.columns:
        output_column = column
        if output_column in all_detection_records.columns:
            output_column = f"model_{output_column}"
        all_detection_records[output_column] = display_results[column]

    st.dataframe(
        all_detection_records.head(1000),
        alt="First 1,000 network traffic records with their model predictions and anomaly scores.",
        width="stretch",
        height=400
    )



    st.markdown('<div id="soc-reports"></div>', unsafe_allow_html=True)
    section("Export", "Prepare the complete CSV only when you need it; large exports take a moment.")
    if st.button("Prepare complete detection report", key="prepare_threat_report"):
        with st.spinner("Building the complete report from the uploaded dataset..."):
            report = original_dataset.join(results, rsuffix="_model")
            st.session_state["threat_report_csv"] = csv_export_bytes(report)
    if "threat_report_csv" in st.session_state:
        st.download_button(
            label="Download Complete Detection Report",
            data=st.session_state["threat_report_csv"],
            file_name="threat_detection_report.csv",
            mime="text/csv",
            width="stretch",
        )


    st.markdown('<div id="soc-settings"></div>', unsafe_allow_html=True)
    section("Data scope")
    with st.container(border=True, key="panel-scope"):
        settings_cols = st.columns(3)
        settings_cols[0].metric("Analysis model", model_name)
        settings_cols[1].metric("Timestamp field", dataset_column(original_dataset, "timestamp") or "Not available")
        has_geo = current_profile(original_dataset).supports("supports_geographical_analysis")
        settings_cols[2].metric("Geolocation", "Provided" if has_geo else "Not provided")
        st.caption(
            "Detection runs on the uploaded dataset snapshot. The map uses only CSV coordinates; this app "
            "does not subscribe to live telemetry, resolve IP geolocation, or take containment actions. "
            "Anomaly scores indicate unusual behaviour relative to the reference data; they do not confirm "
            "attacks. Analyst review is required."
        )




# HEADER
# =====================================================

render_brand()
if "_soc_next_app_page" in st.session_state:
    st.session_state["app_page"] = st.session_state.pop("_soc_next_app_page")

# Page values are stable identifiers (other pages navigate by setting
# st.session_state["_soc_next_app_page"]); the sidebar shows PAGE_LABELS.
APP_PAGES = list(PAGE_LABELS)
st.sidebar.html('<div class="ath-nav-label">Workspace</div>')
current_page = st.sidebar.radio(
    "Navigation",
    options=APP_PAGES,
    index=APP_PAGES.index("Threat Dashboard"),
    format_func=PAGE_LABELS.get,
    label_visibility="collapsed",
    key="app_page",
)
st.sidebar.html(
    '<div class="ath-sidebar-foot">Analyses uploaded CSV snapshots. Not connected to live '
    "telemetry; no automated blocking or containment.</div>"
)

TOPBAR = st.empty()


def refresh_topbar():
    """Breadcrumb and status pills from the current session facts."""
    dataset = None
    if "uploaded_dataset" in st.session_state:
        dataset = {
            "name": st.session_state.get("uploaded_dataset_name", "Uploaded CSV"),
            "rows": len(st.session_state["uploaded_dataset"]),
        }
    model = None
    results = st.session_state.get("detection_results")
    if results is not None:
        priority = results.index[(results["prediction"] == -1) & results["severity"].isin(["Critical", "High"])]
        fingerprint_prefix = f"{st.session_state.get('dataset_fingerprint', 'dataset')}:"
        acknowledged_count = sum(
            1 for alert_id in st.session_state.get("soc_acknowledged_alert_ids", set())
            if str(alert_id).startswith(fingerprint_prefix)
        )
        model = {
            "name": (st.session_state.get("detection_info") or {}).get("model_name", "Anomaly detector"),
            "flagged": int((results["prediction"] == -1).sum()),
            "open_alerts": max(len(priority) - acknowledged_count, 0) if "severity" in results else None,
        }
    TOPBAR.html(topbar_html(current_page, dataset, model))


refresh_topbar()




# =====================================================
# DATASET UPLOAD
# =====================================================

if st.session_state.get("model_performance_notice"):
    st.info(st.session_state.pop("model_performance_notice"), icon=":material/tune:")

if current_page == "Threat Dashboard":
    page_header(
        "Threat Hunting",
        "Upload a network traffic CSV, check what it supports, run anomaly detection, and triage "
        "what it flags. Sections appear only when the file has the data behind them.",
        eyebrow="Hunt",
    )

# One keyed uploader: the main drop zone on Threat Hunting, a compact control in
# the sidebar elsewhere. The key keeps the same file loaded across pages.
upload_area = st if current_page == "Threat Dashboard" else st.sidebar
if current_page != "Threat Dashboard":
    st.sidebar.html('<div class="ath-nav-label">Dataset</div>')
uploaded_file = upload_area.file_uploader(
    "Network traffic CSV",
    type=["csv"],
    key="dataset_upload",
    help="Comma-separated flow records (for example CIC-IDS or UNSW-NB15 exports). Nothing is sent off this server.",
)


if uploaded_file is None:

    clear_detection_state()

    if current_page == "Threat Intelligence":
        render_threat_intelligence_page(None)
    elif current_page == "MITRE ATT&CK":
        render_mitre_attack_page(None)
    elif current_page == "MITRE D3FEND":
        render_mitre_defend_page(None)
    elif current_page == "Model Performance":
        render_model_performance_page(None)
    elif current_page == "Security Overview":
        render_security_overview_page(None, None, None)
    elif current_page == "Incident Management":
        render_incident_management_page(None)
    elif current_page == "Reports & Analytics":
        render_reports_page(None)
    elif current_page in RESULT_PAGES:
        title, description, group = RESULT_PAGES[current_page]
        page_header(title, description, eyebrow=group)
        empty_state(
            "No dataset loaded",
            "Upload a network traffic CSV (sidebar) and run detection on Threat Hunting. This view then shows "
            "the results for that file.",
        )
    elif current_page == "Investigate Threats & Remedies":
        page_header(
            "Investigations",
            "Inspect one flagged record at a time: evidence, why it was flagged, ATT&CK context and response guidance.",
            eyebrow="Respond",
        )
        st.info(
            "Upload a CSV and run an analysis from the Threat Dashboard first. "
            "Flagged records and response guidance will appear here."
        )
    else:
        st.info(
            "Upload a CSV dataset to begin. The dashboard then shows only the analyses the file "
            "supports: for example, the map needs latitude/longitude columns and the timeline "
            "needs timestamps."
        )

    st.stop()


# =====================================================
# LOAD DATASET
# =====================================================

try:

    upload_id = getattr(uploaded_file, "file_id", None)
    if upload_id is None:
        upload_id = "|".join((
            str(uploaded_file.name),
            str(getattr(uploaded_file, "size", "unknown")),
            str(getattr(uploaded_file, "last_modified", "unknown")),
        ))
    fingerprint = str(upload_id)

    if (
        st.session_state.get("dataset_fingerprint") != fingerprint
        or "uploaded_dataset" not in st.session_state
    ):
        clear_detection_state()
        st.session_state["dataset_fingerprint"] = fingerprint
        with st.status("Reading the uploaded CSV…", expanded=False) as load_status:
            uploaded_file.seek(0)
            # Hash the upload buffer in place; getvalue() would copy the whole file.
            with uploaded_file.getbuffer() as upload_view:
                st.session_state["dataset_sha256"] = hashlib.sha256(upload_view).hexdigest()
            df = load_csv(uploaded_file)
            load_status.update(label="Checking which analyses this CSV supports…")
            profile = build_profile(df, label_column=detect_label_column(df))
            st.session_state["uploaded_dataset"] = df
            st.session_state["uploaded_dataset_name"] = uploaded_file.name
            st.session_state["dataset_profile"] = profile
            st.session_state["dataset_missing_value_count"] = profile.missing_cells
            load_status.update(
                label=f"CSV loaded · {len(df):,} records · {len(df.columns):,} columns",
                state="complete",
                expanded=False,
            )
    else:
        df = st.session_state["uploaded_dataset"]

    refresh_topbar()

except ValueError as error:
    # load_csv raises ValueError with a user-facing explanation.
    LOGGER.warning("Dataset rejected: %s", error)
    clear_detection_state()
    st.error(f"Unable to load dataset: {error}")
    st.stop()

except Exception:
    LOGGER.exception("Dataset load failed")
    clear_detection_state()
    st.error("Unable to load dataset: the file could not be read as a CSV. Check that it is a "
             "comma-separated text file and try again.")
    st.stop()


if current_page in RESULT_PAGES:
    title, description, group = RESULT_PAGES[current_page]
    page_header(title, description, eyebrow=group)
    if "detection_results" not in st.session_state:
        empty_state(
            "Detection not run",
            "Run threat detection on Threat Hunting first. This view then shows the results for the uploaded file.",
        )
        goto_page("Threat Dashboard", "Go to Threat Hunting", f"route_goto_hunt_{current_page}", primary=True)
        st.stop()
    run = build_run_context(df, fingerprint)
    render_results_summary(run, headline=False)
    if current_page == "Security Events":
        render_priority_alert(run["original_dataset"], run["results"], run["label_column"])
        render_events_section(run)
    elif current_page == "Network Analysis":
        render_network_section(run)
    else:
        render_model_section(run)
    st.stop()

if current_page == "Threat Intelligence":
    render_threat_intelligence_page(df)
    st.stop()

if current_page in ("MITRE ATT&CK", "MITRE D3FEND"):
    page_renderer = (
        render_mitre_attack_page if current_page == "MITRE ATT&CK" else render_mitre_defend_page
    )
    page_renderer(mitre_context(df))
    st.stop()

if current_page == "Incident Management":
    render_incident_management_page(detection_run_context(df, uploaded_file.name))
    st.stop()

if current_page == "Reports & Analytics":
    render_reports_page()
    st.stop()

if current_page == "Security Overview":
    render_security_overview_page(
        df, detection_run_context(df, uploaded_file.name), data_coverage(df)
    )
    st.stop()

if current_page == "Model Performance":
    render_model_performance_page(
        {
            "results": st.session_state["detection_results"],
            "info": st.session_state.get("detection_info") or {},
            "features": st.session_state["detection_features"],
            "reference_features": st.session_state["benign_reference"],
        }
        if "detection_results" in st.session_state else None
    )
    st.stop()


if current_page == "Investigate Threats & Remedies":
    st.markdown('<div id="soc-investigation"></div>', unsafe_allow_html=True)
    page_header(
        "Investigations",
        "Inspect one flagged record at a time: evidence, why it was flagged, ATT&CK context and response guidance.",
        eyebrow="Respond",
    )
    evaluation = st.session_state.get("supervised_evaluation")
    torch_evaluation = st.session_state.get("torch_evaluation")
    active_mode = st.session_state.get("analysis_mode")

    if active_mode == "PyTorch autoencoder held-out evaluation":
        if torch_evaluation:
            render_torch_investigation(df, torch_evaluation)
        else:
            st.info("Run the PyTorch held-out evaluation from the Threat Dashboard first.")

    elif evaluation and (
        active_mode == "Supervised held-out evaluation"
        or "detection_results" not in st.session_state
    ):
        render_supervised_investigation(df, evaluation)

    elif "detection_results" in st.session_state:
        render_anomaly_investigation(
            df,
            st.session_state["detection_results"],
            st.session_state.get("benign_reference"),
            (st.session_state.get("detection_info") or {}).get("label_column"),
            reference_is_benign=(
                (st.session_state.get("detection_info") or {}).get("reference_mode")
                == "Benign-labelled reference"
            ),
        )

    else:
        st.info(
            "Run supervised evaluation or anomaly detection from the Threat Dashboard. "
            "The resulting records will be available here for investigation."
        )
    st.stop()


# =====================================================
# DATASET OVERVIEW
# =====================================================

setup_main, setup_run = st.columns([1.7, 1], gap="large")
run_panel = setup_run.container(key="pane-run")
with run_panel:
    pane_title("Run configuration", "model · reference · cutoff")
with setup_main:
    section("Dataset profile", f"{uploaded_file.name} · what this file supports")

    dataset_profile = current_profile(df)
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Records", f"{dataset_profile.rows:,}")
    col2.metric("Total Columns", dataset_profile.columns)
    col3.metric("Missing Values", f"{dataset_profile.missing_cells:,}")
    col4.metric("Duplicate Rows", f"{dataset_profile.duplicate_rows:,}")
    render_capability_panel(dataset_profile)

    with st.expander("Preview Uploaded Dataset"):

        st.dataframe(
            df.head(10),
            width="stretch"
        )


if not dataset_profile.supports("supports_anomaly_detection"):
    st.warning(dataset_profile.reason("supports_anomaly_detection"), icon=":material/block:")
    st.caption("Detection and model evaluation are hidden for this file. Upload a CSV with numeric traffic features.")
    st.stop()


# =====================================================
# SUPERVISED EVALUATION ROUTE
# =====================================================

label_column, supervised_labels, supervised_unavailable_reason = cached_label_analysis(
    df,
    fingerprint,
)

if supervised_labels is not None and supervised_labels.nunique() == 2:
    with run_panel:
        analysis_mode = st.radio(
            "Choose how to analyse this labelled dataset",
            options=[
                "Supervised held-out evaluation",
                "PyTorch autoencoder held-out evaluation",
                "Unsupervised anomaly detection",
            ],
            index=2,
            key="analysis_mode",
        )

    if analysis_mode == "Supervised held-out evaluation":
        render_supervised_evaluation(df, label_column)
        st.stop()

    if analysis_mode == "PyTorch autoencoder held-out evaluation":
        render_torch_evaluation(df, label_column)
        st.stop()

elif supervised_unavailable_reason:
    setup_main.warning(
        f"Supervised evaluation is unavailable: {supervised_unavailable_reason} "
        "Continuing with the existing unsupervised anomaly detection path."
    )


# =====================================================
# AUTOMATIC FEATURE SELECTION
# =====================================================

try:
    features, feature_report = cached_feature_selection(df, fingerprint, label_column)

except Exception as error:
    LOGGER.exception("Feature selection failed")

    st.error(failure_message("Feature selection failed", error))

    st.stop()


with setup_main:

    section("Model features", "Numeric traffic features chosen automatically; identifiers and label columns are excluded.")


    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Selected Features",
        len(feature_report["selected_features"])
    )

    col2.metric(
        "Excluded Features",
        len(feature_report["excluded_features"])
    )

    col3.metric(
        "Total Columns",
        feature_report["total_columns"]
    )

    with st.expander("View Selected Features"):

        st.dataframe(
            pd.DataFrame({
                "Feature Name": feature_report["selected_features"]
            }),
            width="stretch",
            hide_index=True
        )

    with st.expander("View Excluded Features"):

        if feature_report["excluded_features"]:

            excluded_df = pd.DataFrame([
                {
                    "Feature": column,
                    "Reason": reason
                }
                for column, reason
                in feature_report["excluded_features"].items()
            ])

            st.dataframe(
                excluded_df,
                width="stretch",
                hide_index=True
            )

        else:

            st.info("No features were excluded.")


# =====================================================
# AUTOMATIC REFERENCE DATA SELECTION
# =====================================================

benign_mask = st.session_state.get("cached_benign_mask")
if st.session_state.get("reference_cache_fingerprint") != fingerprint:
    benign_mask = identify_benign_records(df, label_column)
    if benign_mask is not None and int(benign_mask.sum()) >= 2:
        reference_positions = np.flatnonzero(benign_mask.to_numpy())
        reference_mode = "Benign-labelled reference"
        reference_note = (
            f"Detected label column: {label_column}. Benign-labelled rows are used as the model reference."
        )
    else:
        benign_mask = None
        reference_positions = np.arange(len(features), dtype=np.int64)
        reference_mode = "Unsupervised reference"
        if label_column is None:
            reference_note = (
                "No recognised label column was found. All uploaded records are available as an unsupervised reference; they are not confirmed benign."
            )
        else:
            reference_note = (
                f"Label column '{label_column}' was found, but fewer than two recognised benign records were available. Using all records as an unsupervised reference."
            )
    st.session_state["cached_benign_mask"] = benign_mask
    st.session_state["cached_reference_positions"] = reference_positions
    st.session_state["cached_reference_count"] = len(reference_positions)
    st.session_state["reference_cache_fingerprint"] = fingerprint
else:
    reference_positions = st.session_state["cached_reference_positions"]
    if benign_mask is not None:
        reference_mode = "Benign-labelled reference"
        reference_note = f"Detected label column: {label_column}. Benign-labelled rows are used as the model reference."
    else:
        reference_mode = "Unsupervised reference"
        reference_note = (
            "No recognised label column was found. All uploaded records are available as an unsupervised reference; they are not confirmed benign."
            if label_column is None
            else f"Label column '{label_column}' was found, but fewer than two recognised benign records were available. Using all records as an unsupervised reference."
        )

reference_count = int(st.session_state["cached_reference_count"])


with setup_main:
    section("Training reference", "Rows the model learns normal behaviour from.")
    st.info(reference_note)
    st.write(f"**Training strategy:** {reference_mode}")

with run_panel:
    # Widgets that saved runs can re-apply take their defaults from session
    # state (not value=) so applying settings does not trigger Streamlit's
    # "default value and Session State" conflict warning.
    st.session_state.setdefault("training_row_cap", 50_000)
    training_row_cap = st.select_slider(
        "Maximum reference rows used for model fitting",
        options=[10_000, 25_000, 50_000, 100_000],
        key="training_row_cap",
        help="A deterministic sample caps model fitting time. Every uploaded record is still scored after training.",
    )

if reference_count > training_row_cap:
    rng = np.random.default_rng(42)
    fit_positions = np.sort(
        rng.choice(reference_positions, size=training_row_cap, replace=False)
    )
else:
    fit_positions = reference_positions
reference_features = features.iloc[fit_positions]
with setup_main:
    st.write(
        f"**Reference records:** {reference_count:,} · **Rows used to fit:** {len(reference_features):,}"
    )
    st.caption(
        f"Training is capped at {training_row_cap:,} rows for responsiveness; all {len(features):,} uploaded rows remain in the scoring pass."
    )


# =====================================================
# THREAT DETECTION
# =====================================================

with run_panel:

    st.markdown('<div id="soc-anomaly-detection"></div>', unsafe_allow_html=True)
    pane_title("Detection model")

    st.markdown('<div id="soc-pytorch"></div>', unsafe_allow_html=True)
    detection_model_choice = st.selectbox(
        "Detection model",
        options=["Isolation Forest", "PyTorch Deep Autoencoder"],
        key="detection_model_choice",
        help=(
            "Isolation Forest remains the default. The PyTorch autoencoder learns "
            "from the selected reference rows and uses a validation-reference "
            "percentile cutoff; it does not report accuracy without labels."
        ),
    )

    torch_epochs = 12
    torch_reference_percentile = 99.0
    if_contamination = 0.10
    if detection_model_choice == "Isolation Forest":
        st.session_state.setdefault("if_contamination", 0.10)
        if_contamination = st.select_slider(
            "Isolation Forest alert rate (contamination)",
            options=[0.01, 0.02, 0.05, 0.10, 0.15, 0.20],
            format_func=lambda value: f"{value:.0%}",
            key="if_contamination",
            help=(
                "Expected share of reference rows treated as anomalous; it sets the "
                "Isolation Forest cutoff. 10% is the original default. Lower values "
                "create fewer alerts. This is not an accuracy setting."
            ),
        )
    if detection_model_choice == "PyTorch Deep Autoencoder":
        torch_control_columns = st.columns(2)
        st.session_state.setdefault("torch_detection_epochs", 12)
        st.session_state.setdefault("torch_detection_percentile", 99.0)
        torch_epochs = torch_control_columns[0].slider(
            "Maximum epochs",
            min_value=5,
            max_value=40,
            step=5,
            key="torch_detection_epochs",
        )
        torch_reference_percentile = torch_control_columns[1].slider(
            "Validation reference percentile",
            min_value=90.0,
            max_value=99.9,
            step=0.5,
            key="torch_detection_percentile",
            help="Higher cutoffs create fewer alerts. This is not accuracy or a calibrated probability.",
        )
        st.caption(
            "For labelled data, use the separate PyTorch held-out evaluation mode "
            "to tune a cutoff against validation labels and measure test performance."
        )

    if st.button(
        "Start Threat Detection",
        icon=":material/search:",
        width="stretch",
        type="primary",
        shortcut="Ctrl+Enter",
        help="Fit the model on the reference rows and score every record (Ctrl+Enter).",
    ):

        try:

            torch_model = None
            torch_history = None
            torch_detection_info = None

            if detection_model_choice == "Isolation Forest":
                with st.status(
                    f"Fitting Isolation Forest on {len(reference_features):,} reference rows…",
                    expanded=True,
                ) as detection_status:
                    model = train_detector(
                        reference_features,
                        contamination=if_contamination,
                        random_state=42,
                        n_estimators=100,
                    )
                    # Reference scores back the "more unusual than X% of the
                    # reference traffic" confidence indicator.
                    reference_scores = predict_anomalies(
                        model, reference_features, batch_size=50_000
                    )["anomaly_score"].to_numpy()
                    detection_status.write("Model fitted. Scoring every uploaded record in batches…")
                    score_progress = st.progress(0, text="Scoring uploaded traffic · 0%")
                    results = predict_anomalies(
                        model,
                        features,
                        index=features.index,
                        batch_size=50_000,
                        progress_callback=lambda fraction: score_progress.progress(
                            fraction,
                            text=f"Scoring uploaded traffic · {fraction:.0%}",
                        ),
                    )
                    detection_status.update(
                        label=f"Scored all {len(features):,} uploaded records",
                        state="complete",
                        expanded=False,
                    )
                results["model_name"] = "Isolation Forest"
            else:
                from src.torch_autoencoder import (
                    predict_autoencoder,
                    reconstruction_errors,
                    train_autoencoder,
                )

                reference_groups = pd.util.hash_pandas_object(
                    reference_features,
                    index=False,
                ).to_numpy()
                split = GroupShuffleSplit(
                    n_splits=1,
                    test_size=0.20,
                    random_state=42,
                )
                train_positions, validation_positions = next(
                    split.split(reference_features, groups=reference_groups)
                )
                reference_train = reference_features.iloc[train_positions]
                reference_validation = reference_features.iloc[validation_positions]
                if len(reference_train) < 2 or len(reference_validation) < 1:
                    raise ValueError(
                        "The reference data needs at least two distinct traffic rows "
                        "for training and one for validation."
                    )

                with st.status(
                    f"Training PyTorch autoencoder · up to {torch_epochs} epochs · {len(reference_features):,} reference rows…",
                    expanded=True,
                ) as detection_status:
                    training_progress = st.progress(0, text="Training autoencoder · 0%")
                    torch_model = train_autoencoder(
                        reference_train,
                        reference_validation,
                        max_epochs=torch_epochs,
                        patience=8,
                        random_state=42,
                        device="cpu",
                        progress_callback=lambda fraction: training_progress.progress(
                            fraction,
                            text=f"Training autoencoder · epoch progress {fraction:.0%}",
                        ),
                    )
                    detection_status.write("Training complete. Selecting the reference percentile cutoff…")
                    validation_scores = reconstruction_errors(
                        torch_model,
                        reference_validation,
                    ).mean(axis=1).to_numpy()
                    threshold = float(
                        np.quantile(
                            validation_scores,
                            torch_reference_percentile / 100.0,
                        )
                    )
                    torch_model.threshold = threshold
                    reference_scores = validation_scores
                    score_progress = st.progress(0, text="Scoring uploaded traffic · 0%")
                    predictions = predict_autoencoder(
                        torch_model,
                        features,
                        threshold=threshold,
                        batch_size=8_192,
                        progress_callback=lambda fraction: score_progress.progress(
                            fraction,
                            text=f"Scoring uploaded traffic · {fraction:.0%}",
                        ),
                    )
                    detection_status.update(
                        label=f"Scored all {len(features):,} uploaded records",
                        state="complete",
                        expanded=False,
                    )
                results = pd.DataFrame(
                    {
                        "prediction": np.where(predictions["predicted"] == 1, -1, 1),
                        "status": predictions["status"],
                        "anomaly_score": predictions["anomaly_score"],
                        "model_name": "PyTorch Deep Autoencoder",
                        "detection_threshold": threshold,
                    },
                    index=features.index,
                )
                torch_history = torch_model.history
                torch_detection_info = {
                    "threshold": threshold,
                    "reference_percentile": torch_reference_percentile,
                    "training_seconds": torch_model.training_seconds,
                    "best_validation_loss": torch_model.best_validation_loss,
                    "validation_records": len(reference_validation),
                    "training_records": len(reference_train),
                    "reference_records": reference_count,
                    "scored_records": len(features),
                }

            results["risk_level"] = results["prediction"].map({
                -1: "HIGH",
                1: "NORMAL"
            })

            results["anomaly_percentile"] = (
                results["anomaly_score"]
                .rank(pct=True) * 100
            )
            results["severity"] = assign_severity(
                results["anomaly_score"],
                results["prediction"] == -1,
            )
            results["reference_percentile"] = reference_percentiles(
                results["anomaly_score"].to_numpy(), reference_scores
            )
            results["signal_strength"] = [
                signal_strength(value) for value in results["reference_percentile"]
            ]

            results = results.sort_values(
                "anomaly_score",
                ascending=False
            )

            st.session_state["detection_results"] = results
            st.session_state["soc_new_alerts_pending"] = True
            st.session_state.pop("torch_feature_error_summary", None)

            st.session_state["detection_features"] = features

            st.session_state["benign_reference"] = reference_features

            st.session_state["original_dataset"] = df

            st.session_state["detection_info"] = {
                "model_name": detection_model_choice,
                "reference_mode": reference_mode,
                "reference_note": reference_note,
                "label_column": label_column,
                "reference_records": reference_count,
                "training_records": len(reference_features),
                "scored_records": len(features),
            }
            try:
                run_id = save_run(
                    {
                        "model": detection_model_choice,
                        "dashboard_settings": {
                            "detection_model_choice": detection_model_choice,
                            "training_row_cap": int(training_row_cap),
                            "if_contamination": float(if_contamination),
                            "torch_detection_epochs": int(torch_epochs),
                            "torch_detection_percentile": float(torch_reference_percentile),
                        },
                        "parameters": (
                            {"contamination": float(if_contamination), "n_estimators": 100, "random_state": 42}
                            if torch_model is None else {
                                "max_epochs": int(torch_epochs), "patience": 8, "random_state": 42,
                                "reference_percentile": float(torch_reference_percentile),
                                "hidden_dims": list(torch_model.hidden_dims),
                                "latent_dim": int(torch_model.latent_dim),
                                "threshold": float(torch_model.threshold),
                                "validation_split": "GroupShuffleSplit test_size=0.20 random_state=42",
                            }
                        ),
                        "reference": {
                            "mode": reference_mode,
                            "label_column": label_column,
                            "reference_records": int(reference_count),
                            "fit_rows": int(len(reference_features)),
                            "sampling": "numpy default_rng(42).choice without replacement when above the cap",
                        },
                        "features": list(features.columns),
                        "dataset": {
                            "name": uploaded_file.name,
                            "sha256": st.session_state.get("dataset_sha256"),
                            "rows": int(len(df)),
                            "columns": int(len(df.columns)),
                        },
                        "results": {
                            "flagged": int((results["prediction"] == -1).sum()),
                            "prediction_rate": float((results["prediction"] == -1).mean()),
                        },
                    },
                    autoencoder=torch_model,
                )
                st.session_state["detection_info"]["run_id"] = run_id
            except Exception as error:
                LOGGER.exception("Saving the run configuration failed")
                st.warning(failure_message("The run configuration could not be saved", error))
            if torch_model is not None:
                st.session_state["torch_detection_model"] = torch_model
                st.session_state["torch_training_history"] = torch_history
                st.session_state["torch_detection_info"] = torch_detection_info
            else:
                st.session_state.pop("torch_detection_model", None)
                st.session_state.pop("torch_training_history", None)
                st.session_state.pop("torch_detection_info", None)

            st.success("Threat detection completed!")

        except Exception as error:
            LOGGER.exception("Threat detection failed")

            st.error(failure_message("Threat detection failed", error))


# =====================================================
# DISPLAY RESULTS
# =====================================================

if "detection_results" not in st.session_state:

    st.info("Click Start Threat Detection (or press Ctrl+Enter) to analyse the dataset with the run configuration on the right.")

    st.stop()


run = build_run_context(df, fingerprint)
if run["last_detection_info"].get("model_name", "Isolation Forest") != detection_model_choice:
    st.info(
        "The selected detection model changed. Existing results remain visible until you start a new run."
    )
refresh_topbar()
render_results_summary(run)
render_priority_alert(run["original_dataset"], run["results"], run["label_column"])

with st.container(horizontal=True, gap="small", key="hunt-shortcuts"):
    for page, label in (("Security Events", "Security Events"), ("Network Analysis", "Network Analysis"),
                        ("Anomaly Detection", "Anomaly Detection"), ("Investigate Threats & Remedies", "Investigations")):
        goto_page(page, f"{label} →", f"hunt_shortcut_{page}")

HUNT_TABS = ["Overview", "Data & export"]
tab_overview, tab_data = st.tabs(HUNT_TABS, key="hunt_view", on_change="rerun")

# Only the open tab is built: a large upload does not pay for charts nobody sees.
if tab_overview.open:
    with tab_overview:
        render_hunt_overview(run)
if tab_data.open:
    with tab_data:
        render_data_section(run)
