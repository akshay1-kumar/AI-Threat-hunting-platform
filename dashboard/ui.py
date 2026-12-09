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

# Drawn in CSS (.ath-brand-mark): st.html sanitising drops inline SVG.
_BRAND_MARK = '<span class="ring"></span><span class="core"></span>'

# Route codes shown in the page eyebrow and the command strip.
PAGE_CODES = {page: f"{position:02d}" for position, page in enumerate(PAGE_LABELS, start=1)}


def inject_design_system() -> None:
    st.html(DESIGN_SYSTEM_PATH.read_text(encoding="utf-8"))


def render_brand() -> None:
    st.sidebar.html(
        f'<div class="ath-brand"><div class="ath-brand-mark">{_BRAND_MARK}</div>'
        '<div><div class="ath-brand-name">Threat Hunting</div>'
        '<div class="ath-brand-sub">Analyst workstation</div></div></div>'
    )


def topbar_html(page: str, dataset: dict | None, model: dict | None) -> str:
    """Command strip: route plus dataset and model state, from session facts only."""
    group = PAGE_GROUPS.get(page, "")
    label = PAGE_LABELS.get(page, page)
    if dataset:
        dataset_seg = (
            f'<div class="ath-seg" title="{escape(dataset["name"])}"><span class="ath-dot ok"></span>'
            f'<span class="k">Data</span><b>{escape(dataset["name"])}</b>{dataset["rows"]:,} rows</div>'
        )
    else:
        dataset_seg = '<div class="ath-seg"><span class="ath-dot"></span><span class="k">Data</span>none loaded</div>'
    if model:
        model_seg = (
            f'<div class="ath-seg"><span class="ath-dot active"></span><span class="k">Model</span>'
            f'<b>{escape(model["name"])}</b>{model["flagged"]:,} flagged</div>'
        )
    else:
        model_seg = '<div class="ath-seg"><span class="ath-dot"></span><span class="k">Model</span>not run</div>'
    return (
        '<div class="ath-topbar" role="banner"><nav class="ath-crumbs" aria-label="Breadcrumb">'
        f'<span>{escape(PAGE_CODES.get(page, ""))}</span><span class="sep">/</span><span>{escape(group)}</span>'
        f'<span class="sep">/</span><strong>{escape(label)}</strong></nav><div class="spacer"></div>'
        f'{dataset_seg}{model_seg}'
        '<div class="ath-seg"><span class="ath-dot warn"></span><span class="k">Mode</span>offline snapshot</div></div>'
    )


def page_header(title: str, description: str, *, eyebrow: str | None = None) -> None:
    """Page title (an h1 for accessibility and tests) with a one-line purpose."""
    eyebrow_html = (
        f'<div class="eyebrow"><b>{escape(eyebrow)}</b> &nbsp;·&nbsp; {escape(title)}</div>' if eyebrow else ""
    )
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


# ---------------------------------------------------------------------------
# Workstation components. All are plain HTML built from values passed in; none
# invents data. Values are escaped here, so callers pass raw strings.
# ---------------------------------------------------------------------------

SEVERITY_HEX = {
    "Critical": "#EF4D5A", "High": "#F08A3E", "Medium": "#E8B33E", "Low": "#3BB58A", "Normal": "#4A5160",
}


def pane_title(title: str, note: str | None = None) -> None:
    """Small mono heading at the top of a workspace pane."""
    note_html = f"<span>{escape(note)}</span>" if note else ""
    st.html(f'<div class="ath-pane-title">{escape(title)}{note_html}</div>')


def pane(key: str):
    """A bordered workspace surface (filters, queues, inspectors)."""
    return st.container(key=f"pane-{key}")


def kv_html(rows) -> str:
    """Inspector key/value list. ``rows`` holds (label, value[, kind]) with kind
    ``mono`` for technical metadata (IPs, ids, timestamps) or ``score``."""
    cells = []
    for row in rows:
        label, value = row[0], row[1]
        kind = row[2] if len(row) > 2 else ""
        cells.append(f'<div class="k">{escape(str(label))}</div><div class="v {kind}">{escape(str(value))}</div>')
    return f'<div class="ath-kv">{"".join(cells)}</div>'


def kv(rows) -> None:
    st.html(kv_html(rows))


def severity_strip_html(counts: dict, total: int, order=("Critical", "High", "Medium", "Low", "Normal")) -> str:
    """Stacked composition bar plus a numeric legend; widths are exact shares."""
    total = max(int(total), 1)
    segments, legend = [], []
    for name in order:
        value = int(counts.get(name, 0))
        colour = SEVERITY_HEX.get(name, "#4A5160")
        if value:
            segments.append(f'<i style="flex:{value} 0 0;background:{colour}" title="{escape(name)}: {value:,}"></i>')
        legend.append(
            f'<div><div class="n">{value:,}</div><div class="l"><i style="background:{colour}"></i>{escape(name)}</div>'
            f'<div class="p">{value / total * 100:.1f}%</div></div>'
        )
    return (
        f'<div class="ath-sevbar" role="img" aria-label="Records by severity">{"".join(segments)}</div>'
        f'<div class="ath-sevlegend">{"".join(legend)}</div>'
    )


def severity_strip(counts: dict, total: int, order=("Critical", "High", "Medium", "Low", "Normal")) -> None:
    st.html(severity_strip_html(counts, total, order))


def finding_rows_html(rows) -> str:
    """Dense findings list. ``rows`` holds dicts with severity, title, meta
    (list of (label, value)) and score (preformatted string or None)."""
    items = []
    for row in rows:
        meta = " &nbsp; ".join(
            f"{escape(str(label))} <b>{escape(str(value))}</b>" for label, value in row.get("meta", [])
        )
        score = row.get("score")
        items.append(
            f'<div class="ath-row">{severity_badge(row["severity"])}<div class="main">'
            f'<div class="title">{escape(str(row["title"]))}</div><div class="meta">{meta}</div></div>'
            f'<div class="score">{escape(score) if score else ""}</div></div>'
        )
    return f'<div class="ath-list">{"".join(items)}</div>'


def situation(lead_html: str, sub_html: str | None = None) -> None:
    """Headline statement for a page. Callers escape any data they interpolate."""
    sub = f'<div class="sub">{sub_html}</div>' if sub_html else ""
    st.html(f'<div class="ath-situation"><div class="lead">{lead_html}</div>{sub}</div>')


def empty_state(title: str, body: str) -> None:
    """Explains why a panel is empty (missing columns, nothing run yet)."""
    st.html(f'<div class="ath-empty"><b>{escape(title)}</b>{escape(body)}</div>')
