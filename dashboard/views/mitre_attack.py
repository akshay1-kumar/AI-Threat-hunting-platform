"""MITRE ATT&CK page: evidence-based technique mapping, matrix, and timeline."""

from __future__ import annotations

import html

import pandas as pd
import plotly.express as px
import streamlit as st

from src.mitre.attack_mapper import MappingReport, build_timeline, map_detections
from src.mitre.technique_database import ATTRIBUTION, MitreKnowledgeBase, load_knowledge_base


CONFIDENCE_COLORS = {"high": "#FF3158", "medium": "#F97316", "low": "#FACC15"}
DESCRIPTION_PREVIEW = 900


@st.cache_resource(show_spinner=False)
def knowledge_base() -> MitreKnowledgeBase:
    return load_knowledge_base()


def mapping_report(context: dict | None) -> MappingReport | None:
    """Map the current detection run once and reuse it across reruns."""
    if not context or context.get("results") is None:
        return None
    results = context["results"]
    cache_key = (context.get("fingerprint"), id(results), len(results))
    cached = st.session_state.get("mitre_mapping_report")
    if cached is not None and cached[0] == cache_key:
        return cached[1]
    report = map_detections(
        context["dataset"],
        results,
        knowledge_base(),
        attack_type_column=context.get("attack_type_column"),
        source_ip_column=context.get("source_ip_column"),
        destination_port_column=context.get("destination_port_column"),
        timestamp_column=context.get("timestamp_column"),
    )
    st.session_state["mitre_mapping_report"] = (cache_key, report)
    return report


def _matrix_html(kb: MitreKnowledgeBase, summary: pd.DataFrame, show_all: bool) -> str:
    observed: dict[str, list[dict]] = {}
    for row in summary.itertuples(index=False):
        technique = kb.technique(row.technique_id)
        parent = technique.parent if technique and technique.parent else row.technique_id
        observed.setdefault(parent, []).append(row._asdict())

    columns = []
    grouped = kb.top_level_techniques_by_tactic()
    for tactic in kb.tactics:
        techniques = grouped[tactic.shortname]
        hits = [technique for technique in techniques if technique.id in observed]
        shown = techniques if show_all else hits
        if not show_all and not hits:
            continue
        cells = []
        for technique in shown:
            entries = observed.get(technique.id, [])
            if entries:
                best = min(entries, key=lambda item: {"high": 0, "medium": 1, "low": 2}[item["confidence"]])
                records = sum(item["records"] for item in entries)
                ids = ", ".join(item["technique_id"] for item in entries)
                cells.append(
                    f"<div class='am-cell am-hit' style='border-color:{CONFIDENCE_COLORS[best['confidence']]}' "
                    f"title='{html.escape(ids)} · {records:,} records · {best['confidence']} confidence'>"
                    f"<b>{html.escape(technique.id)}</b> {html.escape(technique.name)}"
                    f"<span>{records:,} · {best['confidence']}</span></div>"
                )
            else:
                cells.append(
                    f"<div class='am-cell'><b>{html.escape(technique.id)}</b> {html.escape(technique.name)}</div>"
                )
        columns.append(
            f"<div class='am-col'><div class='am-head'>{html.escape(tactic.name)}"
            f"<small>{len(hits)} of {len(techniques)}</small></div>{''.join(cells)}</div>"
        )
    if not columns:
        return ""
    return (
        "<style>"
        ".am-grid{display:flex;gap:8px;overflow-x:auto;padding:4px 2px 10px}"
        ".am-col{min-width:170px;max-width:190px;flex:0 0 auto}"
        ".am-head{font-weight:700;font-size:.8rem;color:#EAF4FF;padding:8px;border-radius:10px;"
        "background:rgba(57,213,255,.10);border:1px solid rgba(57,213,255,.25);margin-bottom:6px}"
        ".am-head small{display:block;font-weight:400;color:#91A4BE}"
        ".am-cell{font-size:.72rem;color:#91A4BE;padding:6px 7px;margin-bottom:4px;border-radius:8px;"
        "border:1px solid rgba(145,164,190,.18);background:rgba(12,24,40,.6)}"
        ".am-cell b{color:#C7D8EF;font-weight:600}"
        ".am-hit{color:#EAF4FF;border-width:2px;background:rgba(255,49,88,.10);"
        "box-shadow:0 0 12px rgba(255,49,88,.18)}"
        ".am-hit span{display:block;margin-top:3px;font-size:.7rem;color:#FACC15}"
        "</style>"
        f"<div class='am-grid' role='table' aria-label='MITRE ATT&CK matrix'>{''.join(columns)}</div>"
    )


def _render_technique_detail(kb: MitreKnowledgeBase, report: MappingReport, technique_id: str) -> None:
    technique = kb.technique(technique_id)
    if technique is None:
        return
    st.markdown(f"#### {technique_id} · {kb.display_name(technique_id)}")
    st.caption("Tactics: " + (", ".join(kb.tactic_names(technique_id)) or "—"))
    description = technique.description
    if len(description) > DESCRIPTION_PREVIEW:
        description = description[:DESCRIPTION_PREVIEW].rsplit(" ", 1)[0] + "…"
    st.markdown(description)
    if technique.url:
        st.link_button("Open on attack.mitre.org", technique.url)
    evidence = report.observations.loc[report.observations["technique_id"] == technique_id]
    st.markdown("**Supporting evidence (up to 50 records)**")
    st.dataframe(
        evidence[["record_index", "confidence", "evidence_source", "evidence", "severity", "anomaly_score", "timestamp"]]
        .head(50),
        hide_index=True, width="stretch",
    )
    if st.button("View D3FEND countermeasures", key=f"mitre_goto_d3fend_{technique_id}"):
        st.session_state["d3fend_focus_technique"] = technique_id
        st.session_state["_soc_next_app_page"] = "MITRE D3FEND"
        st.rerun()


def render_mitre_attack_page(context: dict | None) -> None:
    st.markdown('<div id="soc-mitre-attack"></div>', unsafe_allow_html=True)
    st.title("MITRE ATT&CK", icon=":material/account_tree:")
    kb = knowledge_base()
    st.caption(
        f"ATT&CK Enterprise v{kb.attack_version}. Flagged records are mapped only when "
        "there is evidence: a recognised dataset attack label or a documented traffic "
        "pattern. An anomaly score alone is never mapped to a technique."
    )

    report = mapping_report(context)
    if report is None:
        st.info("Upload a CSV and run threat detection on the Threat Dashboard to map flagged records.")
        _render_matrix(kb, pd.DataFrame(columns=["technique_id", "records", "confidence"]), report=None)
        st.caption(ATTRIBUTION)
        return

    metrics = st.columns(4)
    metrics[0].metric("Flagged records", f"{report.flagged_total:,}")
    metrics[1].metric("Mapped to ATT&CK", f"{report.mapped_records:,}")
    metrics[2].metric("Labelled benign", f"{report.benign_labelled_flagged:,}")
    metrics[3].metric("Anomaly only · no evidence", f"{report.anomaly_only_flagged:,}")
    for note in report.notes:
        st.caption(note)

    summary = report.technique_summary()
    if summary.empty:
        st.info(
            "No flagged record has evidence that supports an ATT&CK technique. "
            "Flagged records without a recognised attack label or traffic pattern are "
            "left unmapped rather than guessed."
        )
    else:
        st.subheader("Potentially observed techniques", icon=":material/target:")
        st.caption(
            "Confidence is the strongest evidence among the records: high = the dataset "
            "label names the behaviour; medium = a broad label category or traffic pattern."
        )
        selection = st.dataframe(
            summary, hide_index=True, width="stretch",
            on_select="rerun", selection_mode="single-row", key="mitre_summary_table",
        )
        distribution = px.bar(
            summary.sort_values("records"),
            x="records", y="technique_id", orientation="h", color="confidence",
            color_discrete_map=CONFIDENCE_COLORS,
            hover_data={"technique": True, "tactics": True},
            labels={"records": "Mapped flagged records", "technique_id": "ATT&CK technique", "confidence": "Confidence"},
        )
        distribution.update_layout(
            height=max(240, 46 * len(summary)), margin={"l": 8, "r": 8, "t": 8, "b": 8},
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#D7E4F5",
        )
        st.plotly_chart(distribution, width="stretch", key="mitre_technique_distribution")

        rows = selection.selection.rows if selection and selection.selection else []
        selected_id = summary.iloc[rows[0]]["technique_id"] if rows else summary.iloc[0]["technique_id"]
        _render_technique_detail(kb, report, selected_id)

    if not report.unmapped_labels.empty:
        with st.expander(f"Dataset labels left unmapped ({len(report.unmapped_labels)})"):
            st.dataframe(report.unmapped_labels, hide_index=True, width="stretch")

    _render_matrix(kb, summary, report)
    _render_timeline(report)
    st.caption(ATTRIBUTION)


def _render_matrix(kb: MitreKnowledgeBase, summary: pd.DataFrame, report) -> None:
    st.subheader("ATT&CK matrix", icon=":material/grid_view:")
    show_all = st.toggle(
        "Show every technique", value=summary.empty, key="mitre_matrix_show_all",
        help="Off: only tactics with potentially observed techniques. Sub-techniques roll up to their parent cell.",
    )
    matrix = _matrix_html(kb, summary, show_all)
    if matrix:
        st.html(matrix)
    else:
        st.caption("No tactics have potentially observed techniques.")


def _render_timeline(report: MappingReport) -> None:
    st.subheader("Attack investigation timeline", icon=":material/timeline:")
    timeline = build_timeline(report.observations)
    if timeline.empty:
        st.info(
            "The mapped records have no usable timestamps, so a timeline cannot be drawn. "
            "Upload data with a timestamp column to order techniques in time."
        )
        return
    figure = px.scatter(
        timeline, x="time", y="technique_id", size="records", color="technique_id",
        hover_data={"technique": True, "records": True},
        labels={"time": "Dataset time (UTC)", "technique_id": "ATT&CK technique", "records": "Mapped records"},
    )
    figure.update_layout(
        height=max(260, 60 * timeline["technique_id"].nunique()), showlegend=False,
        margin={"l": 8, "r": 8, "t": 8, "b": 8},
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#D7E4F5",
    )
    st.plotly_chart(figure, width="stretch", key="mitre_attack_timeline")
    st.caption("Times come from the uploaded file; this is not a live feed.")
