
import re

import numpy as np
import pandas as pd



EXCLUDED_KEYWORDS = [
    "ip",
    "address",
    "flow id",
    "flow_id",
    "timestamp",
    "date",
    "time",
    "label",
    "attack",
    "class",
    "category",
    "target",
    "id",
]


# Two-letter keywords are too short for substring matching: "id" matched the
# CIC "Idle Mean/Std/Max/Min" timing features and "ip" matched UNSW-NB15's
# "is_sm_ips_ports". Match them as whole tokens, or as the suffix of compact
# identifier names such as "srcip", "dstip", or "flowid".
SHORT_KEYWORDS = {"id", "ip"}


def is_excluded_column(column_name):
    """Check whether a column is an identifier or target label."""

    name = str(column_name).strip().lower()

    for keyword in EXCLUDED_KEYWORDS:
        if keyword in SHORT_KEYWORDS:
            tokens = re.split(r"[^a-z0-9]+", name)
            if keyword in tokens or any(
                token.endswith(keyword) for token in tokens if token
            ):
                return True
        elif keyword in name:
            return True
    return False


def select_features(df, missing_threshold=0.40):
    """
    Automatically select suitable numerical features.

    Returns:
        selected_data: Numerical feature DataFrame
        report: Information about feature selection
    """

    selected_data = pd.DataFrame()
    report = {
        "selected_features": [],
        "excluded_features": {},
        "total_columns": len(df.columns),
    }

    for column in df.columns:

        if is_excluded_column(column):
            report["excluded_features"][column] = (
                "Identifier or target-related column"
            )
            continue

        
        numeric_column = pd.to_numeric(
            df[column],
            errors="coerce"
        )

        
        valid_ratio = numeric_column.notna().mean()

        if valid_ratio < (1 - missing_threshold):
            report["excluded_features"][column] = (
                "Not sufficiently numerical"
            )
            continue

        
        numeric_column = numeric_column.replace(
            [np.inf, -np.inf],
            np.nan
        )

        
        missing_ratio = numeric_column.isna().mean()

        if missing_ratio > missing_threshold:
            report["excluded_features"][column] = (
                "Too many missing or invalid values"
            )
            continue

        
        if numeric_column.nunique(dropna=True) <= 1:
            report["excluded_features"][column] = (
                "Constant or insufficient variation"
            )
            continue

        selected_data[column] = numeric_column

        report["selected_features"].append(column)

    if selected_data.empty:
        raise ValueError(
            "No suitable numerical features were found. "
            "Please upload a compatible cybersecurity dataset."
        )

    
    selected_data = selected_data.fillna(
        selected_data.median()
    )

    report["selected_count"] = len(selected_data.columns)
    report["excluded_count"] = len(report["excluded_features"])

    return selected_data, report
