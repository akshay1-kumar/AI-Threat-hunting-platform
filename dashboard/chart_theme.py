"""One Plotly template for every chart, matching dashboard/design_system.css (v2).

Axis ticks, legends and tooltips use the mono face so values read as data.

Registered as the default template on import, so figures built anywhere in the
dashboard pick it up. Charts are rendered with ``theme=None`` (see
``dashboard/ui.py::chart``) so Streamlit's own chart theme does not override it.
"""

from __future__ import annotations

import plotly.graph_objects as go
import plotly.io as pio

FONT = "Inter, ui-sans-serif, system-ui, sans-serif"
MONO = "JetBrains Mono, ui-monospace, Consolas, monospace"
TEXT = "#A0A6B1"
TEXT_MUTED = "#6E7582"
GRID = "#15181E"
AXIS = "#262B34"
PANEL = "#14171D"
CATEGORICAL = ["#22D3EE", "#4C6FD6", "#8B7CF6", "#3BB58A", "#E8B33E", "#F08A3E", "#EF4D5A", "#6B8FD8"]

_axis = {
    "gridcolor": GRID,
    "linecolor": AXIS,
    "zeroline": False,
    "showline": True,
    "ticks": "",
    "tickfont": {"family": MONO, "size": 10.5, "color": TEXT_MUTED},
    "title": {"font": {"size": 11.5, "color": TEXT}, "standoff": 8},
    "automargin": True,
}

TEMPLATE = go.layout.Template(
    layout={
        "font": {"family": FONT, "size": 12, "color": TEXT},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "colorway": CATEGORICAL,
        "margin": {"l": 8, "r": 12, "t": 12, "b": 8},
        "xaxis": _axis,
        "yaxis": _axis,
        "legend": {
            "orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "left", "x": 0,
            "font": {"family": MONO, "size": 10.5, "color": TEXT}, "bgcolor": "rgba(0,0,0,0)", "title": {"text": ""},
        },
        "hoverlabel": {
            "bgcolor": PANEL, "bordercolor": "#343A45",
            "font": {"family": MONO, "size": 11, "color": "#E7E9EE"},
        },
        "hovermode": "closest",
        "bargap": 0.32,
        "coloraxis": {"colorbar": {"outlinewidth": 0, "tickfont": {"family": MONO, "size": 10.5, "color": TEXT_MUTED}}},
        "geo": {"bgcolor": "rgba(0,0,0,0)"},
    },
    data={
        "bar": [go.Bar(marker={"line": {"width": 0}})],
        "histogram": [go.Histogram(marker={"line": {"width": 0}})],
        "pie": [go.Pie(marker={"line": {"color": "#08090C", "width": 2}}, textfont={"color": "#E7E9EE"})],
        "scatter": [go.Scatter(marker={"line": {"width": 0}})],
    },
)

pio.templates["ath"] = TEMPLATE
pio.templates.default = "ath"

PLOTLY_CONFIG = {
    "displaylogo": False,
    "scrollZoom": False,  # page scrolling must not zoom a chart under the pointer
    "modeBarButtonsToRemove": ["lasso2d", "select2d", "autoScale2d", "toggleSpikelines"],
    "toImageButtonOptions": {"format": "png", "scale": 2},
}
