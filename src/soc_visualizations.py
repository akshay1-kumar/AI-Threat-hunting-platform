"""SOC-oriented, data-backed Plotly visualizations for the dashboard."""

from __future__ import annotations

import base64
from datetime import timedelta
from functools import lru_cache
from io import BytesIO
from pathlib import Path
import struct
import textwrap
import zipfile

import numpy as np
import pandas as pd
import plotly.graph_objects as go

from src.timestamps import infer_dayfirst, parse_timestamps


# Severity palette shared by every chart, badge and the React control room
# (dashboard/design_system.css, dashboard/components/soc_control_room/src/styles.css).
SEVERITY_COLORS = {
    "Low": "#3BB58A",
    "Medium": "#E8B33E",
    "High": "#F08A3E",
    "Critical": "#EF4D5A",
    "Normal": "#4A5160",
    "Informational": "#6B8FD8",
}

SEVERITY_OUTLINES = {
    "Low": "#2E9C75",
    "Medium": "#C99A2E",
    "High": "#D9762E",
    "Critical": "#D63B48",
    "Normal": "#3A404C",
    "Informational": "#5677C4",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Normal"]

SOURCE_LATITUDE_ALIASES = (
    "source latitude", "source_latitude", "src latitude", "src_latitude",
    "src_lat", "source lat", "src lat",
)
SOURCE_LONGITUDE_ALIASES = (
    "source longitude", "source_longitude", "src longitude", "src_longitude",
    "src_lon", "source lon", "src lon",
)
DESTINATION_LATITUDE_ALIASES = (
    "destination latitude", "destination_latitude", "dst latitude",
    "dst_latitude", "dst_lat", "destination lat", "dst lat",
)
DESTINATION_LONGITUDE_ALIASES = (
    "destination longitude", "destination_longitude", "dst longitude",
    "dst_longitude", "dst_lon", "destination lon", "dst lon",
)
GENERIC_LATITUDE_ALIASES = ("latitude", "lat")
GENERIC_LONGITUDE_ALIASES = ("longitude", "lon", "lng")
TIMESTAMP_ALIASES = (
    "timestamp", "time stamp", "datetime", "date time", "event time",
    "activity time", "stime", "starttime", "start timestamp",
    "flow start", "flow start time", "start time", "ltime", "endtime",
    "end timestamp", "ts",
)
SOURCE_IP_ALIASES = (
    "source ip", "source ip address", "src ip", "src_ip", "srcip",
    "source address", "src address", "src_addr",
)
DESTINATION_IP_ALIASES = (
    "destination ip", "destination ip address", "dst ip", "dst_ip", "dstip",
    "destination address", "dst address", "dst_addr",
)
SOURCE_COUNTRY_ALIASES = ("source country", "src country", "source_country", "srccountry")
DESTINATION_COUNTRY_ALIASES = (
    "destination country", "dst country", "destination_country", "dstcountry"
)

TIME_WINDOWS = {
    "Last 1 hour in file": timedelta(hours=1),
    "Last 24 hours in file": timedelta(hours=24),
    "Last 7 days in file": timedelta(days=7),
}

COUNTRY_BOUNDARIES_ARCHIVE = (
    Path(__file__).resolve().parents[1]
    / "assets"
    / "geodata"
    / "ne_110m_admin_0_countries.zip"
)
COUNTRY_BOUNDARIES_ARCHIVE_BASE64 = COUNTRY_BOUNDARIES_ARCHIVE.with_suffix(
    COUNTRY_BOUNDARIES_ARCHIVE.suffix + ".b64"
)


@lru_cache(maxsize=1)
def _country_boundary_coordinates() -> tuple[list[float | None], list[float | None]]:
    """Read Natural Earth polygon rings without a GIS or network dependency."""
    if COUNTRY_BOUNDARIES_ARCHIVE.is_file():
        archive_bytes = COUNTRY_BOUNDARIES_ARCHIVE.read_bytes()
    elif COUNTRY_BOUNDARIES_ARCHIVE_BASE64.is_file():
        archive_bytes = base64.b64decode(
            COUNTRY_BOUNDARIES_ARCHIVE_BASE64.read_text(encoding="ascii"),
            validate=True,
        )
    else:
        raise FileNotFoundError(
            "Natural Earth boundary data is missing. Keep the bundled ZIP or "
            "its .zip.b64 source file under assets/geodata/."
        )

    with zipfile.ZipFile(BytesIO(archive_bytes)) as archive:
        shape_name = next(
            name for name in archive.namelist() if name.lower().endswith(".shp")
        )
        shape_data = archive.read(shape_name)

    longitude: list[float | None] = []
    latitude: list[float | None] = []
    record_offset = 100
    while record_offset + 8 <= len(shape_data):
        _record_number, content_length_words = struct.unpack_from(">2i", shape_data, record_offset)
        content_offset = record_offset + 8
        content_length = content_length_words * 2
        if content_length <= 0 or content_offset + content_length > len(shape_data):
            break

        shape_type = struct.unpack_from("<i", shape_data, content_offset)[0]
        if shape_type in {5, 15, 25} and content_length >= 44:
            part_count, point_count = struct.unpack_from("<2i", shape_data, content_offset + 36)
            parts_offset = content_offset + 44
            points_offset = parts_offset + 4 * part_count
            if (
                part_count > 0
                and point_count > 0
                and points_offset + 16 * point_count <= content_offset + content_length
            ):
                part_starts = [
                    struct.unpack_from("<i", shape_data, parts_offset + 4 * index)[0]
                    for index in range(part_count)
                ]
                for part_index, start in enumerate(part_starts):
                    end = part_starts[part_index + 1] if part_index + 1 < part_count else point_count
                    for point_index in range(start, end):
                        lon, lat = struct.unpack_from(
                            "<2d", shape_data, points_offset + 16 * point_index
                        )
                        longitude.append(lon)
                        latitude.append(lat)
                    longitude.append(None)
                    latitude.append(None)

        record_offset = content_offset + content_length

    if not longitude:
        raise ValueError("The bundled Natural Earth archive contains no polygon boundaries.")
    return longitude, latitude


def _add_country_boundaries(fig: go.Figure) -> None:
    longitude, latitude = _country_boundary_coordinates()
    fig.add_trace(
        go.Scattergeo(
            lon=longitude,
            lat=latitude,
            mode="lines",
            name="Country boundaries · Natural Earth",
            line={"color": "#31506F", "width": 0.7},
            hoverinfo="skip",
            showlegend=False,
        )
    )


def assign_relative_severity(scores: pd.Series, flagged_mask: pd.Series) -> pd.Series:
    """Assign transparent relative triage tiers to anomalous scores.

    These ranks are useful for prioritization within one dataset run. They are
    not calibrated probabilities or a measure of confirmed incident impact.
    """
    severity = pd.Series("Normal", index=scores.index, dtype="object")
    flagged_mask = flagged_mask.reindex(scores.index).fillna(False).astype(bool)
    flagged_scores = pd.to_numeric(scores.loc[flagged_mask], errors="coerce").dropna()
    if flagged_scores.empty:
        return severity

    percentile = flagged_scores.rank(pct=True, method="average")
    severity.loc[flagged_scores.index] = np.select(
        [percentile >= 0.95, percentile >= 0.75, percentile >= 0.40],
        ["Critical", "High", "Medium"],
        default="Low",
    )
    return severity


def normalize_column_name(value: object) -> str:
    return " ".join(
        str(value).strip().lower().replace("_", " ").replace("-", " ").split()
    )


def find_traffic_column(frame: pd.DataFrame, aliases: tuple[str, ...]) -> str | None:
    columns = {normalize_column_name(column): column for column in frame.columns}
    for alias in aliases:
        found = columns.get(normalize_column_name(alias))
        if found is not None:
            return found
    return None


def build_geospatial_threats(
    dataset: pd.DataFrame,
    results: pd.DataFrame,
    *,
    severity_filter: str = "All severities",
    attack_type_column: str | None = None,
    attack_type_filter: str = "All attack types",
    time_range: str = "All records",
    max_events: int = 1200,
    columns: dict[str, str | None] | None = None,
) -> dict:
    """Build map points and routes only from coordinates present in telemetry.

    ``columns`` maps roles (timestamp, source_latitude, ..., destination_country)
    to columns already validated by ``src.dataset_profile``; without it the
    columns are found by name.

    The map deliberately does not geolocate IPs or invent sample locations.
    A generic latitude/longitude pair becomes a record marker; attack paths are
    emitted only when source and destination coordinate pairs both exist.
    """
    if not isinstance(dataset, pd.DataFrame) or dataset.empty:
        return {"available": False, "reason": "No uploaded traffic records are available."}
    if not isinstance(results, pd.DataFrame) or results.empty or "prediction" not in results:
        return {"available": False, "reason": "Run anomaly detection before opening the map."}

    flagged = results.loc[results["prediction"] == -1].copy()
    if flagged.empty:
        return {"available": False, "reason": "No suspicious records are available to map."}

    if "severity" not in flagged:
        flagged["severity"] = "Medium"
    if severity_filter != "All severities":
        flagged = flagged.loc[flagged["severity"] == severity_filter]
    if flagged.empty:
        return {"available": False, "reason": f"No flagged records match {severity_filter} severity."}

    shared_index = flagged.index.intersection(dataset.index)
    flagged = flagged.loc[shared_index]
    events = dataset.loc[shared_index].copy()
    events["_record_index"] = shared_index
    events["_severity"] = flagged["severity"].to_numpy()
    if "anomaly_score" in flagged:
        events["_anomaly_score"] = pd.to_numeric(
            flagged["anomaly_score"], errors="coerce"
        ).to_numpy()
    else:
        events["_anomaly_score"] = np.nan

    if attack_type_column and attack_type_column in events:
        # Strip like the dashboard's filter options do; otherwise labels with
        # padding (for example " DoS") never match the selected option.
        events["_event_type"] = (
            events[attack_type_column].astype("string").str.strip()
            .replace("", pd.NA).fillna("Not provided")
        )
        if attack_type_filter != "All attack types":
            events = events.loc[
                events["_event_type"].astype(str) == str(attack_type_filter).strip()
            ]
    else:
        events["_event_type"] = "Not provided"
    if events.empty:
        return {"available": False, "reason": "No flagged records match the selected filters."}

    def role_column(role: str, aliases: tuple[str, ...]) -> str | None:
        if columns is not None:
            found = columns.get(role)
            return found if found in dataset.columns else None
        return find_traffic_column(dataset, aliases)

    timestamp_column = role_column("timestamp", TIMESTAMP_ALIASES)
    if time_range in TIME_WINDOWS and timestamp_column:
        dayfirst = infer_dayfirst(dataset[timestamp_column])
        event_times = parse_timestamps(events[timestamp_column], dayfirst=dayfirst)
        newest_time = parse_timestamps(dataset[timestamp_column], dayfirst=dayfirst).max()
        if pd.notna(newest_time):
            events = events.loc[event_times >= newest_time - TIME_WINDOWS[time_range]].copy()
    if events.empty:
        return {"available": False, "reason": "No flagged records match the selected time range."}

    source_latitude = role_column("source_latitude", SOURCE_LATITUDE_ALIASES)
    source_longitude = role_column("source_longitude", SOURCE_LONGITUDE_ALIASES)
    destination_latitude = role_column("destination_latitude", DESTINATION_LATITUDE_ALIASES)
    destination_longitude = role_column("destination_longitude", DESTINATION_LONGITUDE_ALIASES)
    generic_latitude = role_column("latitude", GENERIC_LATITUDE_ALIASES)
    generic_longitude = role_column("longitude", GENERIC_LONGITUDE_ALIASES)

    has_source = bool(source_latitude and source_longitude)
    has_destination = bool(destination_latitude and destination_longitude)
    has_generic = bool(generic_latitude and generic_longitude)
    if not (has_source or has_destination or has_generic):
        return {
            "available": False,
            "reason": (
                "This CSV has no latitude/longitude columns, so threat locations "
                "cannot be plotted. Add src_lat/src_lon and dst_lat/dst_lon (or "
                "lat/lon) columns to map events; IP addresses are not geolocated automatically."
            ),
        }

    for output, column in (
        ("_source_latitude", source_latitude if has_source else None),
        ("_source_longitude", source_longitude if has_source else None),
        ("_destination_latitude", destination_latitude if has_destination else None),
        ("_destination_longitude", destination_longitude if has_destination else None),
        ("_latitude", generic_latitude if has_generic else None),
        ("_longitude", generic_longitude if has_generic else None),
    ):
        if column is not None:
            events[output] = pd.to_numeric(events[column], errors="coerce")
        else:
            events[output] = np.nan

    for prefix in ("_source", "_destination", ""):
        lat_col = f"{prefix}_latitude" if prefix else "_latitude"
        lon_col = f"{prefix}_longitude" if prefix else "_longitude"
        valid = events[lat_col].between(-90, 90) & events[lon_col].between(-180, 180)
        events.loc[~valid, [lat_col, lon_col]] = np.nan

    source_ip_column = role_column("source_ip", SOURCE_IP_ALIASES)
    destination_ip_column = role_column("destination_ip", DESTINATION_IP_ALIASES)
    source_country_column = role_column("source_country", SOURCE_COUNTRY_ALIASES)
    destination_country_column = role_column("destination_country", DESTINATION_COUNTRY_ALIASES)

    if "_anomaly_score" in events:
        events = events.sort_values("_anomaly_score", ascending=False, na_position="last")
    plotted_events = events.head(max_events).copy()

    points = []
    for _, row in plotted_events.iterrows():
        base = {
            "record_index": row["_record_index"],
            "severity": str(row["_severity"]),
            "anomaly_score": row["_anomaly_score"],
            "event_type": str(row["_event_type"]),
            "source_ip": row[source_ip_column] if source_ip_column else "Not provided",
            "destination_ip": row[destination_ip_column] if destination_ip_column else "Not provided",
            "source_country": row[source_country_column] if source_country_column else "Not provided",
            "destination_country": row[destination_country_column] if destination_country_column else "Not provided",
        }
        if has_source and pd.notna(row["_source_latitude"]) and pd.notna(row["_source_longitude"]):
            points.append({**base, "latitude": row["_source_latitude"], "longitude": row["_source_longitude"], "point_role": "Source"})
        if has_destination and pd.notna(row["_destination_latitude"]) and pd.notna(row["_destination_longitude"]):
            points.append({**base, "latitude": row["_destination_latitude"], "longitude": row["_destination_longitude"], "point_role": "Destination"})
        if has_generic and pd.notna(row["_latitude"]) and pd.notna(row["_longitude"]):
            points.append({**base, "latitude": row["_latitude"], "longitude": row["_longitude"], "point_role": "Record location"})

    routes = plotted_events.loc[
        plotted_events["_source_latitude"].notna()
        & plotted_events["_source_longitude"].notna()
        & plotted_events["_destination_latitude"].notna()
        & plotted_events["_destination_longitude"].notna(),
        [
            "_record_index", "_severity", "_anomaly_score", "_event_type",
            "_source_latitude", "_source_longitude",
            "_destination_latitude", "_destination_longitude",
        ],
    ].copy()
    if not points:
        return {
            "available": False,
            "reason": "Coordinate columns exist, but no valid coordinates were found for the filtered threats.",
        }

    return {
        "available": True,
        "events": plotted_events,
        "points": pd.DataFrame(points),
        "routes": routes,
        "filtered_event_count": len(events),
        "plotted_event_count": len(plotted_events),
        "has_source_coordinates": has_source,
        "has_destination_coordinates": has_destination,
        "has_generic_coordinates": has_generic,
        "timestamp_column": timestamp_column,
        "source_country_column": source_country_column,
        "destination_country_column": destination_country_column,
    }


def make_global_threat_map(map_data: dict) -> go.Figure:
    """Create a dark, interactive world view from verified coordinates."""
    if not map_data.get("available"):
        fig = go.Figure()
        _add_country_boundaries(fig)
        fig.update_geos(
            projection_type="natural earth",
            showland=False,
            showocean=True,
            oceancolor="#08111F",
            showcoastlines=False,
            showcountries=False,
            showframe=False,
            bgcolor="rgba(0,0,0,0)",
        )
        # Say on the map itself why nothing is plotted; an empty world map
        # with only "No mapped events yet" read as a broken map.
        reason = str(map_data.get("reason") or "").strip()
        annotation_text = "No mapped events yet"
        if reason:
            wrapped_reason = "<br>".join(textwrap.wrap(reason, width=70))
            annotation_text += f"<br><span style='font-size:11px'>{wrapped_reason}</span>"
        fig.add_annotation(
            text=annotation_text,
            x=0.5,
            y=0.5,
            xref="paper",
            yref="paper",
            showarrow=False,
            font={"color": "#A9BCD4", "size": 13},
            bgcolor="rgba(7,13,24,.72)",
            bordercolor="rgba(56,189,248,.25)",
            borderpad=10,
        )
        fig.update_layout(
            height=520,
            margin={"l": 0, "r": 0, "t": 16, "b": 4},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"color": "#D7E4F5", "family": "Inter, Segoe UI, sans-serif", "size": 12},
            hoverlabel={"bgcolor": "#14171D", "bordercolor": "#262B34", "font": {"color": "#E7E9EE"}},
        )
        return fig

    fig = go.Figure()
    _add_country_boundaries(fig)
    routes = map_data["routes"]
    for severity in SEVERITY_ORDER:
        group = routes.loc[routes["_severity"] == severity]
        if group.empty:
            continue
        lons: list[float | None] = []
        lats: list[float | None] = []
        for _, route in group.iterrows():
            lons.extend([route["_source_longitude"], route["_destination_longitude"], None])
            lats.extend([route["_source_latitude"], route["_destination_latitude"], None])
        fig.add_trace(
            go.Scattergeo(
                lon=lons,
                lat=lats,
                mode="lines",
                name=f"{severity} paths",
                line={"color": SEVERITY_COLORS[severity], "width": 1.25},
                opacity=0.55,
                hoverinfo="skip",
                showlegend=True,
            )
        )

    points = map_data["points"]
    concentrations = (
        points.groupby(["latitude", "longitude", "severity", "point_role"], dropna=False)
        .size().rename("co-located records").reset_index()
    )
    for severity in SEVERITY_ORDER:
        group = concentrations.loc[concentrations["severity"] == severity]
        if group.empty:
            continue
        fig.add_trace(
            go.Scattergeo(
                lon=group["longitude"],
                lat=group["latitude"],
                mode="markers",
                name=f"{severity} concentration",
                marker={
                    "size": np.clip(8 + 7 * np.log1p(group["co-located records"]), 9, 34),
                    "color": SEVERITY_COLORS[severity],
                    "opacity": 0.24,
                    "line": {"width": 0},
                },
                customdata=group[["severity", "point_role", "co-located records"]].to_numpy(),
                hovertemplate=(
                    "<b>%{customdata[0]} concentration</b><br>"
                    "Location role: %{customdata[1]}<br>"
                    "Records at exact supplied coordinate: %{customdata[2]}<extra></extra>"
                ),
                showlegend=False,
            )
        )

    fill_colors = [SEVERITY_COLORS.get(value, SEVERITY_COLORS["Normal"]) for value in points["severity"]]
    outline_colors = [SEVERITY_OUTLINES.get(value, SEVERITY_OUTLINES["Normal"]) for value in points["severity"]]
    hover_columns = [
        "point_role", "severity", "event_type", "record_index", "anomaly_score",
        "source_ip", "destination_ip", "source_country", "destination_country",
    ]
    customdata = points[hover_columns].astype(object).where(pd.notna(points[hover_columns]), "Not provided").to_numpy()
    fig.add_trace(
        go.Scattergeo(
            lon=points["longitude"],
            lat=points["latitude"],
            mode="markers",
            name="Flagged locations",
            customdata=customdata,
            marker={
                "size": [
                    {"Critical": 12, "High": 10, "Medium": 8, "Low": 7}.get(value, 6)
                    for value in points["severity"]
                ],
                "color": fill_colors,
                "line": {"color": outline_colors, "width": 1.4},
                "opacity": 0.9,
            },
            hovertemplate=(
                "<b>%{customdata[1]} · %{customdata[0]}</b><br>"
                "Event: %{customdata[2]}<br>Record: %{customdata[3]}<br>"
                "Anomaly score: %{customdata[4]}<br>"
                "Source: %{customdata[5]} (%{customdata[7]})<br>"
                "Destination: %{customdata[6]} (%{customdata[8]})<extra></extra>"
            ),
        )
    )
    fig.update_geos(
        projection_type="natural earth",
        showland=False,
        showocean=True,
        oceancolor="#08111F",
        showcoastlines=False,
        showcountries=False,
        showframe=False,
        bgcolor="rgba(0,0,0,0)",
    )
    fig.update_layout(
        height=520,
        margin={"l": 0, "r": 0, "t": 16, "b": 4},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#D7E4F5", "family": "Inter, Segoe UI, sans-serif", "size": 12},
        legend={"orientation": "h", "yanchor": "bottom", "y": 0.01, "x": 0.02},
        hoverlabel={"bgcolor": "#14171D", "bordercolor": "#262B34", "font": {"color": "#E7E9EE"}},
        clickmode="event+select",
        transition={"duration": 350},
    )
    return fig
