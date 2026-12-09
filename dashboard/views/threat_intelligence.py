"""Threat Intelligence page: IOC extraction, reputation enrichment, history, STIX export."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from dashboard.ui import chart_view, page_header

from src.audit_log import read_audit_events
from src.safe_output import escape_markdown
from src.threat_intelligence import (
    ThreatIntelService,
    Verdict,
    build_stix_bundle,
    extract_from_dataframe,
    extract_indicators,
    load_watchlist,
    parse_indicator,
)
from src.threat_intelligence.cache import ThreatIntelStore
from src.threat_intelligence.service import default_providers, summarize_history
import plotly.express as px


MAX_BATCH = 25
MAX_TEXT_LENGTH = 20_000
VERDICT_LABELS = {
    Verdict.MALICIOUS: "Malicious",
    Verdict.SUSPICIOUS: "Suspicious",
    Verdict.NOT_FLAGGED: "Not flagged",
    Verdict.UNKNOWN: "Unknown · no reputation data",
    Verdict.UNSUPPORTED: "Not supported",
    Verdict.NOT_CONFIGURED: "Not configured",
    Verdict.SKIPPED: "Not sent",
    Verdict.ERROR: "Error",
}


@st.cache_resource(show_spinner=False)
def _shared_backend():
    """Providers (with their rate limiters) and the cache are process-wide."""
    return default_providers(), ThreatIntelStore()


def _service() -> ThreatIntelService:
    providers, store = _shared_backend()
    return ThreatIntelService(
        providers, store=store, watchlist=st.session_state.get("cti_watchlist", {})
    )


INTEL_VERDICT_COLORS = {
    "malicious": "#FF405B", "suspicious": "#FF9F43", "not_flagged": "#22D3A6", "unknown": "#475569",
}


def render_intel_statistics(history_rows: list[dict], *, key: str) -> None:
    """Bar chart of checked indicators by aggregate verdict."""
    counts = summarize_history(history_rows)
    if not counts:
        st.info("No threat-intelligence lookups recorded yet.")
        return
    frame = pd.DataFrame(
        [{"verdict": name, "indicators": counts.get(name, 0)} for name in INTEL_VERDICT_COLORS]
    )
    figure = px.bar(
        frame, x="verdict", y="indicators", color="verdict",
        color_discrete_map=INTEL_VERDICT_COLORS,
        labels={"verdict": "Aggregate verdict (latest per source)", "indicators": "Indicators checked"},
    )
    figure.update_layout(
        height=260, showlegend=False, margin={"l": 8, "r": 8, "t": 8, "b": 8},
        )
    chart_view(figure, width="stretch", key=key)
    st.caption("'unknown' means no source had data for the indicator; it is not a malicious finding.")


def _estimated_seconds(service: ThreatIntelService, count: int, allow_external: bool) -> float:
    if not allow_external:
        return 0.0
    return sum(
        provider.min_interval_seconds * count
        for provider in service.providers
        if provider.configured
    )


def _run_enrichment(service, indicators, allow_external):
    progress = st.progress(0.0, text="Checking indicators…")
    enrichments = service.enrich_many(
        indicators,
        allow_external=allow_external,
        progress_callback=lambda done, total: progress.progress(
            done / total, text=f"Checked {done} of {total} indicators"
        ),
    )
    progress.empty()
    st.session_state["cti_last_enrichments"] = enrichments
    return enrichments


def _render_results(enrichments) -> None:
    if not enrichments:
        return
    st.markdown("#### Results")
    summary = pd.DataFrame([item.summary_row() for item in enrichments])
    summary["verdict"] = summary["verdict"].map(lambda value: VERDICT_LABELS[Verdict(value)])
    st.dataframe(summary, hide_index=True, width="stretch")

    counts = pd.Series([item.verdict.value for item in enrichments]).value_counts()
    st.caption(
        "Aggregate verdict = most severe verdict from a source that returned data. "
        "'Unknown' means no source had information; it is not a clean bill of health "
        "and is never treated as malicious. "
        + " · ".join(f"{VERDICT_LABELS[Verdict(name)]}: {count}" for name, count in counts.items())
    )

    for item in enrichments:
        with st.expander(f"{escape_markdown(item.indicator.value)} · {VERDICT_LABELS[item.verdict]}"):
            rows = []
            for result in item.results:
                rows.append({
                    "source": result.provider,
                    "verdict": VERDICT_LABELS[result.verdict],
                    "confidence": (
                        f"{result.confidence * 100:.0f}%" if result.confidence is not None else "n/a"
                    ),
                    "confidence basis": result.confidence_basis or "—",
                    "checked": result.checked_at + (" (cached)" if result.from_cache else ""),
                    "note": result.error or "",
                })
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            for result in item.results:
                if result.evidence:
                    st.markdown(f"**{result.provider} evidence**")
                    # Provider text is untrusted: render as plain text, not markdown.
                    st.text("\n".join(f"- {line}" for line in result.evidence))
                if result.reference_url:
                    st.link_button(
                        f"Open in {result.provider}", result.reference_url,
                    )

    bundle = build_stix_bundle([(item.indicator, item.results) for item in enrichments])
    st.download_button(
        "Download STIX 2.1 bundle",
        data=json.dumps(bundle, indent=2).encode("utf-8"),
        file_name="threat_intel_indicators.stix21.json",
        mime="application/json",
        key="cti_download_stix",
    )


def render_threat_intelligence_page(dataset: pd.DataFrame | None) -> None:
    st.markdown('<div id="soc-threat-intelligence"></div>', unsafe_allow_html=True)
    page_header(
        "Threat Intelligence",
        "Indicators extracted from the uploaded file, enriched with reputation lookups (AbuseIPDB, VirusTotal, local watchlist) where configured.",
        eyebrow="Intelligence",
    )
    st.caption(
        "Check IP addresses, domains, URLs, and file hashes against AlienVault OTX, "
        "AbuseIPDB, VirusTotal, and a local watchlist. Reputation is context for an "
        "investigation, not proof: a missing record means unknown, never malicious."
    )

    service = _service()

    st.subheader("Sources")
    status = pd.DataFrame(service.provider_status())
    status["configured"] = status["configured"].map({True: "Configured", False: "Not configured"})
    st.dataframe(status, hide_index=True, width="stretch")
    if not any(provider.configured for provider in service.providers):
        st.info(
            "No API keys are configured. Set them as environment variables before "
            "starting the app, for example in PowerShell: "
            "`$env:VIRUSTOTAL_API_KEY = '<your key>'`. Keys are read only on the "
            "server and are never shown or entered in this page.",
            icon=":material/key:",
        )

    allow_external = st.toggle(
        "Allow lookups to external services",
        value=False,
        key="cti_allow_external",
        help=(
            "When on, public indicators are sent to the configured providers. "
            "Private and internal indicators are never sent. Each request is audit-logged."
        ),
    )
    if allow_external:
        st.warning(
            "External lookups are on: indicator values you check will be sent to the "
            "configured third-party services and recorded in the audit log.",
            icon=":material/cloud_upload:",
        )

    check_tab, dataset_tab, watchlist_tab, history_tab = st.tabs(
        ["Check indicators", "Indicators in dataset", "Local watchlist", "History & audit"]
    )

    with check_tab:
        text = st.text_area(
            "Indicators or text",
            key="cti_manual_text",
            height=140,
            max_chars=MAX_TEXT_LENGTH,
            placeholder="One indicator per line, or paste text such as an alert; defanged forms like 1.2.3[.]4 and hxxp:// are accepted.",
        )
        if st.button("Check indicators", key="cti_check_manual", icon=":material/search:"):
            indicators = []
            invalid = []
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    indicators.append(parse_indicator(line))
                except ValueError:
                    found = extract_indicators(line, source="manual")
                    if found:
                        indicators.extend(found)
                    else:
                        invalid.append(line.strip()[:80])
            unique = list({item.key(): item for item in indicators}.values())
            if invalid:
                st.warning(f"Ignored {len(invalid)} line(s) without a valid indicator.")
            if not unique:
                st.info("No valid indicators were found.")
            else:
                if len(unique) > MAX_BATCH:
                    st.warning(f"Checking the first {MAX_BATCH} of {len(unique)} indicators.")
                    unique = unique[:MAX_BATCH]
                _run_enrichment(service, unique, allow_external)

    with dataset_tab:
        if dataset is None:
            st.info("Upload a CSV on the Threat Dashboard to extract indicators from it.")
        else:
            fingerprint = st.session_state.get("dataset_fingerprint")
            cached = st.session_state.get("cti_extracted")
            if cached is None or cached[0] != fingerprint:
                with st.spinner("Scanning text columns for indicators…"):
                    cached = (fingerprint, extract_from_dataframe(dataset))
                st.session_state["cti_extracted"] = cached
            extracted = cached[1]
            if extracted.empty:
                st.info(
                    "No IP addresses, domains, URLs, or file hashes were found in this "
                    "dataset's text columns, so there is nothing to look up."
                )
            else:
                public = extracted.loc[extracted["public"]]
                st.caption(
                    f"Found {len(extracted):,} distinct indicators "
                    f"({len(public):,} public, {len(extracted) - len(public):,} private or internal)."
                )
                st.dataframe(extracted, hide_index=True, width="stretch", height=280)
                if public.empty:
                    st.info(
                        "All indicators are private or internal addresses, which are never "
                        "sent to external services. Only the local watchlist can match them."
                    )
                limit = st.number_input(
                    "Indicators to check (most frequent first)",
                    min_value=1, max_value=MAX_BATCH,
                    value=min(10, MAX_BATCH, len(extracted)), key="cti_dataset_limit",
                )
                selected = [
                    parse_indicator(value, source="dataset")
                    for value in extracted["indicator"].head(int(limit))
                ]
                seconds = _estimated_seconds(
                    service, sum(item.is_public for item in selected), allow_external
                )
                if seconds:
                    st.caption(f"Provider rate limits mean this may take about {seconds / 60:.1f} minutes.")
                if st.button("Check dataset indicators", key="cti_check_dataset"):
                    _run_enrichment(service, selected, allow_external)

    with watchlist_tab:
        st.caption(
            "Indicators your team already tracks. Matches are marked suspicious with "
            "'watchlist match' as the evidence; the list stays in this browser session."
        )
        watchlist_text = st.text_area(
            "Watchlist entries (one per line, # for comments)",
            key="cti_watchlist_text", height=140, max_chars=MAX_TEXT_LENGTH,
        )
        if st.button("Save watchlist", key="cti_save_watchlist"):
            st.session_state["cti_watchlist"] = load_watchlist(watchlist_text.splitlines())
            st.success(f"Watchlist saved with {len(st.session_state['cti_watchlist'])} valid entries.")
        current = st.session_state.get("cti_watchlist", {})
        if current:
            st.dataframe(
                pd.DataFrame([
                    {"indicator": item.value, "type": item.type.value} for item in current.values()
                ]),
                hide_index=True, width="stretch",
            )

    with history_tab:
        history = pd.DataFrame(service.store.history(limit=200))
        st.markdown("#### Lookup history")
        if history.empty:
            st.info("No lookups recorded yet.")
        else:
            render_intel_statistics(history.to_dict("records"), key="cti_statistics_chart")
            st.dataframe(history, hide_index=True, width="stretch", height=280)
        audit = [
            event for event in read_audit_events(limit=500)
            if str(event.get("action", "")).startswith("threat_intel.")
        ][:100]
        st.markdown("#### External request audit log")
        if not audit:
            st.info("No requests have been sent to external services.")
        else:
            st.dataframe(
                pd.DataFrame([
                    {"timestamp": event["timestamp"], "actor": event["actor"], **event["details"]}
                    for event in audit
                ]),
                hide_index=True, width="stretch",
            )

    _render_results(st.session_state.get("cti_last_enrichments", []))
