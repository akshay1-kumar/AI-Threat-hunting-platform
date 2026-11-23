
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


LABEL_COLUMNS = {
    "label",
    "attack label",
    "attack_cat",
    "attack category",
    "class",
    "category",
    "target",
}

IDENTIFIER_COLUMNS = {
    "id",
    "flow id",
    "flow_id",
    "source ip",
    "destination ip",
    "src ip",
    "dst ip",
    "srcip",
    "dstip",
    "source address",
    "destination address",
    "timestamp",
    "date",
    "time",
}


def normalize_name(name):
    """Normalize column names for reliable matching."""
    return str(name).strip().lower()


def clean_input(df):
    """Clean column names and replace infinite values."""

    df = df.copy()

    df.columns = (
        df.columns.astype(str)
        .str.replace("\ufeff", "", regex=False)
        .str.strip()
    )

    if df.columns.duplicated().any():
        raise ValueError("Dataset contains duplicate column names.")

    df = df.replace([np.inf, -np.inf], np.nan)

    return df


def prepare_preprocessor(
    df,
    max_categories=30,
    min_frequency=0.005
):
    """
    Automatically identify numerical and categorical features.

    This function should receive TRAINING data only.

    Returns:
        preprocessor: Scikit-learn preprocessing pipeline
        report: Feature selection information
    """

    numeric_features = []
    categorical_features = []

    report = {
        "selected_numeric": [],
        "selected_categorical": [],
        "excluded": {},
    }

    for column in df.columns:

        name = normalize_name(column)
        series = df[column]

        # Exclude target labels
        if name in LABEL_COLUMNS:
            report["excluded"][column] = "Target or label column"
            continue

        # Exclude identifiers
        if name in IDENTIFIER_COLUMNS:
            report["excluded"][column] = "Identifier column"
            continue

        # Exclude completely empty or constant columns
        if series.nunique(dropna=True) <= 1:
            report["excluded"][column] = (
                "Empty or constant column"
            )
            continue

        # Check whether the column is numerical
        converted = pd.to_numeric(
            series,
            errors="coerce"
        )

        valid_ratio = converted.notna().mean()

        if valid_ratio >= 0.90:

            # Exclude columns that became entirely missing
            if converted.notna().sum() == 0:
                report["excluded"][column] = (
                    "No valid numerical values"
                )
                continue

            numeric_features.append(column)
            report["selected_numeric"].append(column)
            continue

        # Treat remaining suitable columns as categorical
        unique_count = series.nunique(dropna=True)

        # Avoid columns that are almost unique for every record
        unique_ratio = unique_count / max(len(series), 1)

        if unique_ratio >= 0.50:
            report["excluded"][column] = (
                "Likely high-cardinality identifier"
            )
            continue

        categorical_features.append(column)
        report["selected_categorical"].append(column)

    if not numeric_features and not categorical_features:
        raise ValueError("No suitable features were found.")

    transformers = []

    # Numerical preprocessing
    if numeric_features:

        numeric_pipeline = Pipeline([
            (
                "imputer",
                SimpleImputer(strategy="median")
            )
        ])

        transformers.append(
            ("numeric", numeric_pipeline, numeric_features)
        )

    # Categorical preprocessing
    if categorical_features:

        categorical_pipeline = Pipeline([
            (
                "imputer",
                SimpleImputer(strategy="most_frequent")
            ),
            (
                "encoder",
                OneHotEncoder(
                    handle_unknown="ignore",
                    min_frequency=min_frequency,
                    max_categories=max_categories
                )
            )
        ])

        transformers.append(
            ("categorical", categorical_pipeline, categorical_features)
        )

    preprocessor = ColumnTransformer(
        transformers=transformers,
        remainder="drop"
    )

    report["numeric_count"] = len(numeric_features)
    report["categorical_count"] = len(categorical_features)
    report["excluded_count"] = len(report["excluded"])

    report["selected_columns"] = (
        numeric_features + categorical_features
    )

    return preprocessor, report
