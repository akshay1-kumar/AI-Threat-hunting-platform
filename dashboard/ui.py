"""Shared interface components: shell, headers, badges, charts.

Every page builds its layout from these, so spacing, typography and colours
come from one place (dashboard/design_system.css).
"""

from __future__ import annotations

from html import escape
from pathlib import Path

import streamlit as st

from dashboard.chart_theme import PLOTLY_CONFIG

DESIGN_SYSTEM_PATH = Path(__file__).with_name("design_system.css")

# Internal page values stay stable (other code navigates by them); only the
# labels shown in the sidebar changed in the redesign.
PAGE_LABELS = {
    "Security Overview": "Overview",
    "Threat Dashboard": "Threat Hunting",
    "Investigate Threats & Remedies": "Investigations",
    "Incident Management": "Incidents",
    "Threat Intelligence": "Threat Intelligence",
    "MITRE ATT&CK": "MITRE ATT&CK",
    "MITRE D3FEND": "MITRE D3FEND",
    "Model Performance": "Detection Models",
    "Reports & Analytics": "Reports",
}
PAGE_GROUPS = {
    "Security Overview": "Monitor",
    "Threat Dashboard": "Detect",
    "Investigate Threats & Remedies": "Respond",
    "Incident Management": "Respond",
    "Threat Intelligence": "Intelligence",
    "MITRE ATT&CK": "Intelligence",
    "MITRE D3FEND": "Intelligence",
    "Model Performance": "Analyse",
    "Reports & Analytics": "Analyse",
}

_BRAND_MARK = (
    '<svg viewBox="0 0 24 24" fill="none" stroke="#04121A" stroke-width="2.2" stroke-linecap="round" '
    'stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 '
    '7.5-4.9 7.5-9.5V6L12 3Z"/><path d="m9 12 2 2 4-4"/></svg>'
)


def inject_design_system() -> None:
    st.html(DESIGN_SYSTEM_PATH.read_text(encoding="utf-8"))


def render_brand() -> None:
    st.sidebar.html(
        f'<div class="ath-brand"><div class="ath-brand-mark">{_BRAND_MARK}</div>'
        '<div><div class="ath-brand-name">Threat Hunting Platform</div>'
        '<div class="ath-brand-sub">Network detection &amp; response</div></div></div>'
    )


def topbar_html(page: str, dataset: dict | None, model: dict | None) -> str:
    """Breadcrumb plus dataset and model status, from session facts only."""
    group = PAGE_GROUPS.get(page, "")
    label = PAGE_LABELS.get(page, page)
    if dataset:
        dataset_pill = (
            f'<span class="ath-pill" title="{escape(dataset["name"])}"><span class="ath-dot ok"></span>'
            f'<b>{escape(dataset["name"])}</b>&nbsp;· {dataset["rows"]:,} rows</span>'
        )
    else:
        dataset_pill = '<span class="ath-pill"><span class="ath-dot"></span>No dataset loaded</span>'
    if model:
        model_pill = (
            f'<span class="ath-pill"><span class="ath-dot active"></span><b>{escape(model["name"])}</b>'
            f'&nbsp;· {model["flagged"]:,} flagged</span>'
        )
    else:
        model_pill = '<span class="ath-pill"><span class="ath-dot"></span>Model not run</span>'
    return (
        '<div class="ath-topbar" role="banner"><nav class="ath-crumbs" aria-label="Breadcrumb">'
        f'<span>Workspace</span><span class="sep">/</span><span>{escape(group)}</span>'
        f'<span class="sep">/</span><strong>{escape(label)}</strong></nav>'
        f'<div class="ath-topbar-status">{dataset_pill}{model_pill}'
        '<span class="ath-pill"><span class="ath-dot warn"></span>Offline dataset analysis</span></div></div>'
    )


def page_header(title: str, description: str, *, eyebrow: str | None = None) -> None:
    """Page title (an h1 for accessibility and tests) with a one-line purpose."""
    eyebrow_html = f'<div class="eyebrow">{escape(eyebrow)}</div>' if eyebrow else ""
    st.html(
        f'<header class="ath-page-header">{eyebrow_html}<h1>{escape(title)}</h1>'
        f"<p>{escape(description)}</p></header>"
    )


def section(title: str, note: str | None = None) -> None:
    """Section heading. Uses st.subheader so the heading is a real element."""
    st.subheader(title, anchor=False)
    if note:
        st.caption(note)


def severity_badge(severity: str, text: str | None = None) -> str:
    """Severity pill; ``text`` overrides the label (for example "High · 12")."""
    tone = str(severity).lower()
    if tone not in {"critical", "high", "medium", "low", "normal", "info"}:
        tone = "info"
    return f'<span class="ath-badge {tone}">{escape(text if text is not None else str(severity))}</span>'


def chart(figure, *, key: str, height: int | None = None, alt: str | None = None, **options):
    """Render a Plotly figure with the shared template and toolbar settings."""
    if height is not None:
        figure.update_layout(height=height)
    figure.update_layout(uirevision=key)
    config = {**PLOTLY_CONFIG, **options.pop("config", {})}
    return st.plotly_chart(
        figure,
        width=options.pop("width", "stretch"),
        theme=None,
        key=key,
        config=config,
        **({"alt": alt} if alt else {}),
        **options,
    )


def chart_view(figure, *, key: str, width="stretch", **options):
    """Drop-in for st.plotly_chart(figure, width=..., key=...) using the shared theme."""
    return chart(figure, key=key, width=width, **options)
