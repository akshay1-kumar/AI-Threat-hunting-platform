"""MITRE D3FEND page: candidate countermeasures for observed ATT&CK techniques."""

from __future__ import annotations

import streamlit as st

from dashboard.ui import page_header

from dashboard.views.mitre_attack import knowledge_base, mapping_report
from src.mitre.defend_mapper import D3FEND_TACTIC_ORDER, recommendations_for
from src.mitre.technique_database import ATTRIBUTION


def render_mitre_defend_page(context: dict | None) -> None:
    st.markdown('<div id="soc-mitre-defend"></div>', unsafe_allow_html=True)
    page_header(
        "MITRE D3FEND",
        "Defensive countermeasures related to the ATT&CK techniques observed in this dataset.",
        eyebrow="Intelligence",
    )
    kb = knowledge_base()
    st.caption(
        f"D3FEND v{kb.d3fend_version}. Countermeasures come from MITRE's own ATT&CK-to-D3FEND "
        "mappings for techniques with evidence in this dataset. They are candidate controls "
        "for analyst review; nothing is applied, blocked, or isolated automatically."
    )

    report = mapping_report(context)
    observed = report.technique_summary() if report is not None else None
    evidence_counts = (
        dict(zip(observed["technique_id"], observed["records"])) if observed is not None else {}
    )
    available = sorted(kb.d3fend_mappings)
    default = [technique for technique in evidence_counts if technique in available]
    focus = st.session_state.pop("d3fend_focus_technique", None)
    if focus in available:
        st.session_state["d3fend_techniques"] = [focus]
    elif "d3fend_techniques" not in st.session_state:
        st.session_state["d3fend_techniques"] = default

    if report is None:
        st.info(
            "No detection run is available, so no techniques are observed yet. You can still "
            "browse countermeasures for the techniques this platform can map."
        )
    elif not default:
        st.info("No ATT&CK techniques with evidence were found in the current detection run.")

    selected = st.multiselect(
        "ATT&CK techniques",
        options=available,
        format_func=lambda technique: (
            f"{technique} · {kb.display_name(technique)}"
            + (f" · {evidence_counts[technique]:,} records" if technique in evidence_counts else "")
        ),
        key="d3fend_techniques",
    )
    tactics = st.multiselect(
        "D3FEND tactics",
        options=[tactic for tactic in D3FEND_TACTIC_ORDER if tactic != "Model"],
        default=[],
        key="d3fend_tactic_filter",
        placeholder="All tactics",
    )

    for recommendation in recommendations_for(selected, kb, tactics=tactics or None):
        records = evidence_counts.get(recommendation.technique_id)
        heading = f"{recommendation.technique_id} · {recommendation.technique}"
        st.subheader(heading)
        st.caption(
            f"Evidence: {records:,} mapped flagged records in this dataset."
            if records else "Not observed in the current detection run (browsing only)."
        )
        if recommendation.note:
            st.info(recommendation.note)
            continue
        frame = recommendation.countermeasures
        st.dataframe(
            frame[["d3fend_id", "countermeasure", "d3fend_tactic", "category", "relationships"]],
            hide_index=True, width="stretch",
            column_config={"relationships": st.column_config.TextColumn(
                "How it counters the technique", width="large",
                help="D3FEND links defensive and offensive techniques through the digital artifacts both act on.",
            )},
        )
        for row in frame.itertuples(index=False):
            with st.expander(f"{row.d3fend_id} · {row.countermeasure} ({row.d3fend_tactic})"):
                if row.definition:
                    st.markdown(f"**Definition.** {row.definition}")
                if row.guidance:
                    st.markdown("**Implementation guidance (D3FEND)**")
                    st.markdown(row.guidance)
                if row.relationships:
                    st.caption(f"Relationship: {row.relationships}")
                if row.url:
                    st.link_button("Open on d3fend.mitre.org", row.url)

    st.warning(
        "Choose controls that fit your environment and change process. Confirm the "
        "activity before containment; this platform does not block traffic or isolate hosts.",
        icon=":material/gpp_maybe:",
    )
    st.caption(ATTRIBUTION)
