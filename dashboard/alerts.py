"""One alert layout system for every alert surface in the dashboard.

Before this module each alert type built its own layout: the priority dialog
stacked markdown labels over ``st.text`` values (preformatted, so long IPs and
hashes could not wrap and widened the modal), queue rows aligned a badge,
title and score with ``st.columns`` ratios (each cell a different element type
with its own margins and line height), the inspector and incident headers used
other ad-hoc combinations, and the React event board drew a second priority
pop-up with separate sizes. Spacing, widths, wrapping and button heights could
not agree because nothing was shared.

Now every alert is built from the same parts, styled only by the ``.ax-*``
rules in ``design_system.css``:

* ``alert_header_html``    severity icon · kicker + title · severity badge
* ``metadata_grid_html``   equal-width cells (two columns on desktop, one on
                           narrow screens), uniform padding and minimum height,
                           long technical values wrap anywhere
* ``alert_card_html``      header + description + metadata + footnote
* ``alert_footer``         one right-aligned row of equal-height buttons that
                           wraps predictably; an optional note sits left
* ``notification_item_html`` the compact list form (queues, findings, incidents)
* ``alert_modal``          ``st.dialog`` with the shared width rule; the dialog
                           body scrolls internally when content is long

All text is escaped here, so callers pass raw values. Missing values render as
"Not provided" in a muted style instead of being dropped, so the grid keeps its
shape whatever fields a dataset has.
"""

from __future__ import annotations

from html import escape
from typing import Iterable

import streamlit as st

SEVERITIES = ("critical", "high", "medium", "low", "normal", "info")
MISSING = "Not provided"


def _tone(severity) -> str:
    tone = str(severity).strip().lower()
    return tone if tone in SEVERITIES else "info"


def _is_missing(value) -> bool:
    if value is None:
        return True
    text = str(value).strip()
    return text == "" or text.lower() in {"nan", "nat", "none", "<na>", "not provided", "not provided by dataset"}


def severity_badge(severity, text: str | None = None) -> str:
    """Severity pill; ``text`` overrides the label (for example "High · 12")."""
    return (
        f'<span class="ax-badge {_tone(severity)}">'
        f'{escape(text if text is not None else str(severity))}</span>'
    )


def severity_icon(severity) -> str:
    return f'<span class="ax-icon {_tone(severity)}" aria-hidden="true">!</span>'


def alert_header_html(severity, title, *, kicker: str | None = None, badge_text: str | None = None) -> str:
    kicker_html = f'<div class="ax-kicker">{escape(kicker)}</div>' if kicker else ""
    return (
        f'<div class="ax-header">{severity_icon(severity)}'
        f'<div class="ax-heading">{kicker_html}<div class="ax-title">{escape(str(title))}</div></div>'
        f'{severity_badge(severity, badge_text)}</div>'
    )


def metadata_grid_html(items: Iterable, *, columns: int = 2) -> str:
    """``items`` holds (label, value) or (label, value, kind); kind ``mono``
    for technical values (IPs, hashes, ids, timestamps) or ``score``."""
    cells = []
    for item in items:
        label, value = item[0], item[1]
        kind = item[2] if len(item) > 2 else ""
        if _is_missing(value):
            value_html = f'<div class="ax-v missing">{MISSING}</div>'
        else:
            value_html = f'<div class="ax-v {escape(kind)}" title="{escape(str(value))}">{escape(str(value))}</div>'
        cells.append(f'<div class="ax-cell"><div class="ax-k">{escape(str(label))}</div>{value_html}</div>')
    if columns != 1 and len(cells) % 2:
        # Keep every row two equal cells; hidden again when the grid collapses to one column.
        cells.append('<div class="ax-cell ax-filler" aria-hidden="true"></div>')
    return f'<div class="ax-grid cols-{1 if columns == 1 else 2}">{"".join(cells)}</div>'


def alert_card_html(
    severity, title, *, description: str | None = None, metadata: Iterable = (), kicker: str | None = None,
    footnote: str | None = None, badge_text: str | None = None, columns: int = 2,
) -> str:
    parts = [alert_header_html(severity, title, kicker=kicker, badge_text=badge_text)]
    if description:
        parts.append(f'<p class="ax-desc">{escape(description)}</p>')
    metadata = list(metadata)
    if metadata:
        parts.append(metadata_grid_html(metadata, columns=columns))
    if footnote:
        parts.append(f'<div class="ax-foot-note">{escape(footnote)}</div>')
    return f'<div class="ax-card {_tone(severity)}">{"".join(parts)}</div>'


def alert_footer(actions: list[dict], *, key: str, note: str | None = None) -> dict:
    """Render the action row and return {action key: clicked}.

    Each action is a dict with ``label`` and ``key`` and optionally ``type``
    (primary / secondary), ``shortcut``, ``help``, ``disabled``, ``on_click``,
    ``args``. Buttons share one height and sit right-aligned; on narrow screens
    they wrap to full-width rows in the same order.
    """
    clicked = {}
    with st.container(key=f"axfoot-{key}"):
        if note:
            st.html(f'<div class="ax-foot-note">{escape(note)}</div>')
        with st.container(horizontal=True, horizontal_alignment="right", gap="small", key=f"axbtns-{key}"):
            for action in actions:
                options = {
                    name: action[name] for name in ("shortcut", "help", "disabled", "on_click", "args") if name in action
                }
                clicked[action["key"]] = st.button(
                    action["label"], key=action["key"], type=action.get("type", "secondary"), **options,
                )
    return clicked


def notification_item_html(severity, title, *, meta: Iterable = (), score: str | None = None,
                           status: str | None = None) -> str:
    """Compact alert row: icon · title over metadata · score · status/badge.

    ``meta`` holds (label, value) pairs shown in mono on one line; missing
    values show as "Not provided" so a row never collapses.
    """
    meta_html = "".join(
        (f'<span class="missing"><i>{escape(str(label))}</i> {MISSING}</span>' if _is_missing(value)
         else f'<span><i>{escape(str(label))}</i> {escape(str(value))}</span>')
        for label, value in meta
    )
    status_html = f'<span class="ax-status">{escape(status)}</span>' if status else ""
    score_html = f'<span class="ax-score">{escape(score)}</span>' if score else '<span class="ax-score"></span>'
    return (
        f'<div class="ax-item {_tone(severity)}">{severity_icon(severity)}'
        f'<div class="ax-item-main"><div class="ax-item-title" title="{escape(str(title))}">{escape(str(title))}</div>'
        f'<div class="ax-item-meta">{meta_html}</div></div>'
        f'<div class="ax-item-side">{score_html}{severity_badge(severity)}{status_html}</div></div>'
    )


def notification_list_html(items: list[str]) -> str:
    return f'<div class="ax-list">{"".join(items)}</div>'


def alert_modal(title: str, *, on_dismiss=None):
    """Decorator for every alert dialog: one width rule, internal scrolling."""
    return st.dialog(title, width="medium", on_dismiss=on_dismiss or "ignore")
