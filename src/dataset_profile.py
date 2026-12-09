"""Dataset capability profile: what an uploaded CSV can actually support.

Every dashboard feature asks this profile whether it may render, instead of
each view checking column names on its own. A column name only *proposes* a
field role (via ``config/column_aliases.json``); the role is accepted only when
the column's values pass a content check, for example:

* IP addresses must parse as IPv4/IPv6,
* latitude must lie in [-90, 90] and longitude in [-180, 180] (and not be all 0),
* timestamps must parse and span more than one instant,
* ports must be integers in 0-65535.

A role needs at least ``MIN_VALID_SHARE`` of its non-missing sampled values to
pass, and at least ``MIN_POPULATED_SHARE`` of rows to be filled. Nothing is
inferred or invented: a feature without supporting data is reported as
unsupported together with a one-line reason.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

from src.feature_selector import is_excluded_column
from src.timestamps import infer_dayfirst, parse_timestamps

ALIASES_PATH = Path(__file__).resolve().parents[1] / "config" / "column_aliases.json"
SAMPLE_SIZE = 5_000
MIN_VALID_SHARE = 0.9
MIN_POPULATED_SHARE = 0.5
MIN_ML_FEATURES = 2
MIN_ML_RECORDS = 10
EXCESSIVE_MISSING_SHARE = 0.4
MAX_CATEGORY_VALUES = 200

# Label values that say only benign/attack, not which attack.
BENIGN_VALUES = {
    "benign",
    "normal",
    "0",
    "0.0",
}

GENERIC_LABEL_VALUES = BENIGN_VALUES | {
    "normal traffic",
    "1",
    "1.0",
    "attack",
    "malicious",
    "anomaly",
    "abnormal",
    "suspicious",
    "threat",
}


def normalize_name(value: object) -> str:
    """Same normalisation as the dashboard: lower case, '_'/'-' as spaces."""
    return " ".join(str(value).strip().lower().replace("_", " ").replace("-", " ").split())


@lru_cache(maxsize=4)
def _load_aliases(path: str) -> dict[str, tuple[str, ...]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {
        role: tuple(dict.fromkeys(normalize_name(name) for name in names))
        for role, names in raw.items()
        if not role.startswith("_") and isinstance(names, list)
    }


def load_aliases(path: Path | str = ALIASES_PATH) -> dict[str, tuple[str, ...]]:
    return _load_aliases(str(path))


def _sample(series: pd.Series) -> pd.Series:
    values = series.dropna()
    if values.dtype == object or pd.api.types.is_string_dtype(values):
        values = values.astype("string").str.strip()
        values = values[values != ""]
    if len(values) > SAMPLE_SIZE:
        values = values.sample(SAMPLE_SIZE, random_state=0)
    return values


def _populated(series: pd.Series) -> float:
    if not len(series):
        return 0.0
    filled = series.notna()
    if series.dtype == object or pd.api.types.is_string_dtype(series):
        filled &= series.astype("string").str.strip().ne("").fillna(False)
    return float(filled.mean())


def _ip_share(values: pd.Series) -> float:
    def valid(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
            return True
        except ValueError:
            return False

    if values.empty:
        return 0.0
    return float(values.astype(str).map(valid).mean())


def _numeric(values: pd.Series) -> pd.Series:
    # Via object dtype so nullable string columns give NaN, not pd.NA, for text.
    numbers = pd.to_numeric(values.astype(object), errors="coerce").astype("float64")
    return numbers.replace([np.inf, -np.inf], np.nan)


def _range_share(values: pd.Series, low: float, high: float) -> float:
    numbers = _numeric(values)
    if values.empty:
        return 0.0
    return float(numbers.between(low, high).mean())


def _port_share(values: pd.Series) -> float:
    numbers = _numeric(values)
    if values.empty:
        return 0.0
    whole = numbers.notna() & (numbers == np.floor(numbers.fillna(0)))
    return float((whole & numbers.between(0, 65535)).mean())


def _non_negative_share(values: pd.Series) -> float:
    numbers = _numeric(values)
    if values.empty:
        return 0.0
    return float((numbers >= 0).mean())


def _timestamp_check(values: pd.Series) -> tuple[float, str | None]:
    if values.empty:
        return 0.0, "no values"
    if pd.api.types.is_numeric_dtype(values):
        # Bare numbers (counters, durations) are not accepted as times: their
        # unit and epoch cannot be confirmed from the data.
        return 0.0, "numeric values without a confirmable time unit"
    parsed = parse_timestamps(values, dayfirst=infer_dayfirst(values))
    share = float(parsed.notna().mean())
    if parsed.dropna().nunique() < 2:
        return 0.0, "all parsed times are identical"
    return share, None


_CATEGORY_TEXT = re.compile(r"[A-Za-z]")


def _category_check(values: pd.Series) -> tuple[float, str | None]:
    if values.empty:
        return 0.0, "no values"
    distinct = values.astype(str).nunique()
    if distinct < 2 and _CATEGORY_TEXT.search(str(values.iloc[0])) is None:
        return 0.0, "single non-text value"
    if distinct > MAX_CATEGORY_VALUES:
        return 0.0, f"{distinct:,} distinct values is too many for a category"
    return 1.0, None


def _protocol_check(values: pd.Series) -> tuple[float, str | None]:
    share, reason = _category_check(values)
    if reason:
        return share, reason
    numbers = _numeric(values)
    if numbers.notna().mean() >= MIN_VALID_SHARE:
        return _range_share(values, 0, 255), None
    return 1.0, None


_VALIDATORS = {
    "source_ip": lambda v: (_ip_share(v), None),
    "destination_ip": lambda v: (_ip_share(v), None),
    "source_port": lambda v: (_port_share(v), None),
    "destination_port": lambda v: (_port_share(v), None),
    "protocol": _protocol_check,
    "timestamp": _timestamp_check,
    "source_latitude": lambda v: (_range_share(v, -90, 90), None),
    "destination_latitude": lambda v: (_range_share(v, -90, 90), None),
    "latitude": lambda v: (_range_share(v, -90, 90), None),
    "source_longitude": lambda v: (_range_share(v, -180, 180), None),
    "destination_longitude": lambda v: (_range_share(v, -180, 180), None),
    "longitude": lambda v: (_range_share(v, -180, 180), None),
    "source_country": _category_check,
    "destination_country": _category_check,
    "attack_type": _category_check,
    "severity": _category_check,
    "bytes": lambda v: (_non_negative_share(v), None),
    "packets": lambda v: (_non_negative_share(v), None),
    "duration": lambda v: (_non_negative_share(v), None),
}

COORDINATE_PAIRS = (
    ("source_latitude", "source_longitude"),
    ("destination_latitude", "destination_longitude"),
    ("latitude", "longitude"),
)


@dataclass
class FieldCheck:
    role: str
    column: str | None
    valid: bool
    reason: str


@dataclass
class DatasetProfile:
    rows: int
    columns: int
    numeric_columns: list[str]
    categorical_columns: list[str]
    missing_cells: int
    columns_with_excessive_missing: list[str]
    duplicate_rows: int
    label_column: str | None
    ml_feature_columns: list[str]
    fields: dict[str, FieldCheck]
    capabilities: dict[str, bool] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def column(self, role: str) -> str | None:
        check = self.fields.get(role)
        return check.column if check and check.valid else None

    def supports(self, capability: str) -> bool:
        return bool(self.capabilities.get(capability))

    def reason(self, capability: str) -> str:
        return self.reasons.get(capability, "")

    @property
    def coordinate_pairs(self) -> list[tuple[str, str]]:
        return [
            (self.column(lat), self.column(lon))
            for lat, lon in COORDINATE_PAIRS
            if self.column(lat) and self.column(lon)
        ]


def _match_column(columns_by_name: dict[str, str], aliases: tuple[str, ...], taken: set[str]) -> str | None:
    for alias in aliases:
        column = columns_by_name.get(alias)
        if column is not None and column not in taken:
            return column
    return None


def _check_field(frame: pd.DataFrame, role: str, column: str | None) -> FieldCheck:
    if column is None:
        return FieldCheck(role, None, False, "no matching column")
    series = frame[column]
    populated = _populated(series)
    if populated < MIN_POPULATED_SHARE:
        return FieldCheck(role, column, False, f"'{column}' is only {populated:.0%} filled")
    share, problem = _VALIDATORS[role](_sample(series))
    if problem:
        return FieldCheck(role, column, False, f"'{column}': {problem}")
    if share < MIN_VALID_SHARE:
        return FieldCheck(role, column, False, f"only {share:.0%} of '{column}' values are valid")
    return FieldCheck(role, column, True, "ok")


def _ml_features(frame: pd.DataFrame, label_column: str | None) -> list[str]:
    """Columns the detector's feature selector would accept (same rules)."""
    features = []
    for column in frame.columns:
        if column == label_column or is_excluded_column(column):
            continue
        numbers = _numeric(frame[column])
        if numbers.notna().mean() < 1 - EXCESSIVE_MISSING_SHARE:
            continue
        if numbers.nunique(dropna=True) <= 1:
            continue
        features.append(column)
    return features


def build_profile(
    frame: pd.DataFrame,
    *,
    label_column: str | None = None,
    aliases: dict[str, tuple[str, ...]] | None = None,
) -> DatasetProfile:
    """Inspect ``frame`` and decide which dashboard features it supports."""
    aliases = aliases if aliases is not None else load_aliases()
    columns_by_name: dict[str, str] = {}
    for column in frame.columns:
        columns_by_name.setdefault(normalize_name(column), column)

    fields: dict[str, FieldCheck] = {}
    taken: set[str] = set()
    for role in _VALIDATORS:
        column = _match_column(columns_by_name, aliases.get(role, ()), taken)
        check = _check_field(frame, role, column)
        fields[role] = check
        if check.valid:
            taken.add(check.column)

    # Without an explicit category column, a label column that names attacks
    # (BENIGN/PortScan, not just BENIGN/ATTACK or 0/1) gives the attack type.
    if not fields["attack_type"].valid and label_column in frame.columns:
        distinct = {str(v).strip().lower() for v in frame[label_column].dropna().unique()[:1000]} - {""}
        if distinct and (len(distinct) > 2 or not distinct <= GENERIC_LABEL_VALUES):
            check = _check_field(frame, "attack_type", label_column)
            if check.valid:
                fields["attack_type"] = check

    # A coordinate is only useful with its partner, and an all-zero pair is a
    # placeholder rather than a location.
    for lat_role, lon_role in COORDINATE_PAIRS:
        lat, lon = fields[lat_role], fields[lon_role]
        if lat.valid != lon.valid:
            missing = lon_role if lat.valid else lat_role
            for role in (lat_role, lon_role):
                fields[role] = FieldCheck(role, fields[role].column, False, f"no valid partner column for {missing}")
        elif lat.valid and lon.valid:
            pair = frame[[lat.column, lon.column]].apply(pd.to_numeric, errors="coerce")
            usable = pair.notna().all(axis=1) & ~(pair == 0).all(axis=1)
            if usable.mean() < MIN_POPULATED_SHARE:
                for role in (lat_role, lon_role):
                    fields[role] = FieldCheck(
                        role, fields[role].column, False,
                        f"'{lat.column}'/'{lon.column}' are mostly empty or 0,0 placeholders",
                    )

    numeric_columns, categorical_columns = [], []
    for column in frame.columns:
        if pd.api.types.is_numeric_dtype(frame[column]):
            numeric_columns.append(column)
        else:
            categorical_columns.append(column)
    missing_share = frame.isna().mean() if len(frame) else pd.Series(dtype=float)
    excessive = [str(c) for c, share in missing_share.items() if share > EXCESSIVE_MISSING_SHARE]
    duplicate_rows = int(frame.duplicated().sum()) if len(frame) else 0
    ml_features = _ml_features(frame, label_column)

    profile = DatasetProfile(
        rows=len(frame),
        columns=len(frame.columns),
        numeric_columns=numeric_columns,
        categorical_columns=categorical_columns,
        missing_cells=int(frame.isna().sum().sum()),
        columns_with_excessive_missing=excessive,
        duplicate_rows=duplicate_rows,
        label_column=label_column,
        ml_feature_columns=ml_features,
        fields=fields,
    )
    _derive_capabilities(profile)
    return profile


def _derive_capabilities(profile: DatasetProfile) -> None:
    has = {role: profile.column(role) is not None for role in profile.fields}
    caps = {
        "has_timestamp": has["timestamp"],
        "has_source_ip": has["source_ip"],
        "has_destination_ip": has["destination_ip"],
        "has_destination_port": has["destination_port"],
        "has_protocol": has["protocol"],
        "has_coordinates": bool(profile.coordinate_pairs),
        "has_network_metrics": any(has[r] for r in ("bytes", "packets", "duration")),
        "has_attack_labels": bool(profile.label_column) or has["attack_type"],
        "has_attack_types": has["attack_type"],
        "has_severity": has["severity"],
    }
    caps["supports_anomaly_detection"] = (
        len(profile.ml_feature_columns) >= MIN_ML_FEATURES and profile.rows >= MIN_ML_RECORDS
    )
    caps["supports_geographical_analysis"] = caps["has_coordinates"]
    caps["supports_timeline_analysis"] = caps["has_timestamp"]
    caps["supports_source_destination_analysis"] = caps["has_source_ip"] or caps["has_destination_ip"]
    caps["supports_network_analysis"] = (
        caps["supports_source_destination_analysis"] or caps["has_destination_port"]
        or caps["has_protocol"] or caps["has_network_metrics"]
    )
    caps["supports_attack_distribution"] = caps["has_attack_types"]
    profile.capabilities = caps

    def field_reason(*roles: str) -> str:
        return "; ".join(profile.fields[r].reason for r in roles if profile.fields[r].column)

    reasons = {}
    if not caps["supports_geographical_analysis"]:
        detail = field_reason(*(r for pair in COORDINATE_PAIRS for r in pair))
        reasons["supports_geographical_analysis"] = (
            "Geographical analysis unavailable: valid latitude and longitude fields were not detected"
            + (f" ({detail})." if detail else ".")
        )
    if not caps["supports_timeline_analysis"]:
        detail = field_reason("timestamp")
        reasons["supports_timeline_analysis"] = (
            "Timeline unavailable: no valid timestamp field was detected" + (f" ({detail})." if detail else ".")
        )
    if not caps["supports_source_destination_analysis"]:
        detail = field_reason("source_ip", "destination_ip")
        reasons["supports_source_destination_analysis"] = (
            "Source/destination analysis unavailable: no valid IP address fields were detected"
            + (f" ({detail})." if detail else ".")
        )
    if not caps["supports_attack_distribution"]:
        reasons["supports_attack_distribution"] = (
            "Attack distribution unavailable: no attack category column was detected."
        )
    if not caps["supports_anomaly_detection"]:
        reasons["supports_anomaly_detection"] = (
            f"Anomaly detection needs at least {MIN_ML_FEATURES} usable numeric feature columns and "
            f"{MIN_ML_RECORDS} records; this file has {len(profile.ml_feature_columns)} and {profile.rows:,}."
        )
    profile.reasons = reasons

    warnings = []
    if profile.duplicate_rows:
        warnings.append(f"{profile.duplicate_rows:,} duplicate rows ({profile.duplicate_rows / max(profile.rows, 1):.1%}).")
    if profile.columns_with_excessive_missing:
        shown = ", ".join(profile.columns_with_excessive_missing[:5])
        more = len(profile.columns_with_excessive_missing) - 5
        warnings.append(
            f"Columns more than {EXCESSIVE_MISSING_SHARE:.0%} empty: {shown}" + (f" and {more} more." if more > 0 else ".")
        )
    profile.warnings = warnings
