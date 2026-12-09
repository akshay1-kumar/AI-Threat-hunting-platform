"""One Plotly template for every chart, matching dashboard/design_system.css (v3).

Axis ticks, legends and tooltips use the mono face so values read as data.
This is the Python half of the chart glow theme: cyan-edged tooltips, cyan
spike lines and dimmed unselected points. The CSS half (entrance, line glow,
hover light, network flow) is in dashboard/effects/effects.css.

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
GRID = "#14213A"
AXIS = "#263B54"
PANEL = "#132136"
GLOW_CYAN = "#00D9FF"
GLOW_BLUE = "#397BFF"
SELECTION_HALO = "rgba(0, 217, 255, 0.22)"
CATEGORICAL = ["#00D9FF", "#397BFF", "#9B6DFF", "#22D3A6", "#FACC15", "#FF9F43", "#FF405B", "#60A5FA"]

_axis = {
    "gridcolor": GRID,
    "linecolor": AXIS,
    "zeroline": False,
    "showline": True,
    "ticks": "",
    "tickfont": {"family": MONO, "size": 10.5, "color": TEXT_MUTED},
    "title": {"font": {"size": 11.5, "color": TEXT}, "standoff": 8},
    "automargin": True,
    "spikecolor": "rgba(0, 217, 255, 0.55)",
    "spikethickness": 1,
    "spikedash": "dot",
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
            "bgcolor": PANEL, "bordercolor": GLOW_CYAN,
            "font": {"family": MONO, "size": 11, "color": "#E6EDF7"},
        },
        "hovermode": "closest",
        "bargap": 0.32,
        "coloraxis": {"colorbar": {"outlinewidth": 0, "tickfont": {"family": MONO, "size": 10.5, "color": TEXT_MUTED}}},
        "geo": {"bgcolor": "rgba(0,0,0,0)"},
    },
    data={
        "bar": [go.Bar(marker={"line": {"width": 0}})],
        "histogram": [go.Histogram(marker={"line": {"width": 0}})],
        "pie": [go.Pie(marker={"line": {"color": "#070B13", "width": 2}}, textfont={"color": "#E6EDF7"})],
        "scatter": [go.Scatter(marker={"line": {"width": 0}}, unselected={"marker": {"opacity": 0.35}})],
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
