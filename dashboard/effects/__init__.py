"""Visual effects layer: ambient particles, glow and motion (v3.1).

Everything decorative lives here, separate from layout and components:

* ``effects.css``: motion tokens, the four glow levels, ambient background
  layers, glow states for cards, buttons, navigation, inputs and status
  indicators, chart entrance and glow, alert entrance, loading states.
* ``ambient.js``: one shared canvas particle engine (three depth layers),
  mounted once per page as a Streamlit Components v2 module.

The layer is purely presentational: it adds no data, never intercepts
pointer events and switches off under ``prefers-reduced-motion``.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st
import streamlit.components.v2 as components_v2

EFFECTS_DIR = Path(__file__).resolve().parent
EFFECTS_CSS_PATH = EFFECTS_DIR / "effects.css"
AMBIENT_JS_PATH = EFFECTS_DIR / "ambient.js"


def effects_css() -> str:
    return EFFECTS_CSS_PATH.read_text(encoding="utf-8")


@st.cache_resource(show_spinner=False)
def _ambient_component(js_mtime_ns: int):
    """Register the particle module; a new build of ambient.js registers a new name."""
    return components_v2.component(
        f"ath_ambient_fx_{js_mtime_ns}",
        html='<span class="ath-fx-anchor" hidden></span>',
        js=AMBIENT_JS_PATH.read_text(encoding="utf-8"),
        isolate_styles=False,
    )


def render_ambient_layer() -> None:
    """Mount (or refresh) the page's single particle canvas. Call once per run."""
    _ambient_component(AMBIENT_JS_PATH.stat().st_mtime_ns)(key="ath-ambient-fx", height="content")
