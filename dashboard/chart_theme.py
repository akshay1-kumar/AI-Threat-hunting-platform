"""One Plotly template for every chart, matching dashboard/design_system.css.

Registered as the default template on import, so figures built anywhere in the
dashboard pick it up. Charts are rendered with ``theme=None`` (see
``dashboard/ui.py::chart``) so Streamlit's own chart theme does not override it.
"""

from __future__ import annotations

import plotly.graph_objects as go
import plotly.io as pio

FONT = "Inter, ui-sans-serif, system-ui, sans-serif"
MONO = "JetBrains Mono, ui-monospace, Consolas, monospace"
TEXT = "#A7B3C6"
TEXT_MUTED = "#74839A"
GRID = "#1A2536"
AXIS = "#253247"
CATEGORICAL = ["#00D9FF", "#397BFF", "#9B6DFF", "#22D3A6", "#FACC15", "#FF9F43", "#FF405B", "#60A5FA"]

_axis = {
    "gridcolor": GRID,
    "linecolor": AXIS,
    "zeroline": False,
    "showline": True,
    "ticks": "",
    "tickfont": {"size": 11, "color": TEXT_MUTED},
    "title": {"font": {"size": 12, "color": TEXT}, "standoff": 8},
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
            "font": {"size": 11, "color": TEXT}, "bgcolor": "rgba(0,0,0,0)", "title": {"text": ""},
        },
        "hoverlabel": {
            "bgcolor": "#111827", "bordercolor": "#253247",
            "font": {"family": FONT, "size": 12, "color": "#E6EDF7"},
        },
        "hovermode": "closest",
        "bargap": 0.28,
        "coloraxis": {"colorbar": {"outlinewidth": 0, "tickfont": {"size": 11, "color": TEXT_MUTED}}},
        "geo": {"bgcolor": "rgba(0,0,0,0)"},
    },
    data={
        "bar": [go.Bar(marker={"line": {"width": 0}})],
        "histogram": [go.Histogram(marker={"line": {"width": 0}})],
        "pie": [go.Pie(marker={"line": {"color": "#080B12", "width": 2}}, textfont={"color": "#E6EDF7"})],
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
