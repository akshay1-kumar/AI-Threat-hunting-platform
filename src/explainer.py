
import numpy as np
import pandas as pd


IDENTIFIER_COLUMNS = {
    "id", "flow id", "flow_id", "source ip", "destination ip",
    "src ip", "dst ip", "srcip", "dstip", "timestamp", "date", "time"
}

LABEL_COLUMNS = {
    "label", "attack label", "attack_cat", "attack category",
    "class", "category", "target"
}


def get_numeric_features(df):
    """Return usable numeric features, excluding identifiers and labels."""

    features = []

    for column in df.columns:
        name = str(column).strip().lower()

        if name in IDENTIFIER_COLUMNS or name in LABEL_COLUMNS:
            continue

        converted = pd.to_numeric(df[column], errors="coerce")

        if converted.notna().sum() > 0:
            features.append(column)

    return features


def calculate_feature_deviations(
    record,
    benign_training_data,
    top_n=10
):
    """
    Compare one record against benign training data.

    This measures statistical deviation, not exact Isolation Forest
    feature contributions or causal explanations.
    """

    if not isinstance(record, pd.Series):
        raise TypeError("record must be a pandas Series.")

    if not isinstance(benign_training_data, pd.DataFrame):
        raise TypeError("benign_training_data must be a DataFrame.")

    if benign_training_data.empty:
        raise ValueError("Benign training data is empty.")

    features = get_numeric_features(benign_training_data)

    explanations = []

    for feature in features:
        if feature not in record.index:
            continue

        training_values = pd.to_numeric(
            benign_training_data[feature],
            errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        current_value = pd.to_numeric(
            pd.Series([record[feature]]),
            errors="coerce"
        ).iloc[0]

        if pd.isna(current_value) or training_values.empty:
            continue

        median = training_values.median()
        q1 = training_values.quantile(0.25)
        q3 = training_values.quantile(0.75)
        iqr = q3 - q1

        if iqr > 0:
            deviation = abs(current_value - median) / iqr
        else:
            std = training_values.std()

            if std > 0:
                deviation = abs(current_value - median) / std
            else:
                deviation = (
                    0.0 if current_value == median else np.inf
                )

        explanations.append({
            "feature": feature,
            "observed_value": current_value,
            "benign_median": median,
            "benign_q1": q1,
            "benign_q3": q3,
            "robust_deviation": deviation,
            "direction": (
                "Higher than benign median"
                if current_value > median
                else "Lower than benign median"
                if current_value < median
                else "Equal to benign median"
            )
        })

    result = pd.DataFrame(explanations)

    if result.empty:
        return result

    result = result.sort_values(
        "robust_deviation",
        ascending=False
    )

    return result.head(top_n).reset_index(drop=True)


def identify_known_patterns(record):
    """
    Identify previously investigated traffic patterns.

    A match is a review warning, NOT an automatic whitelist.
    """

    warnings = []

    dst_port = pd.to_numeric(
        pd.Series([record.get("Dst Port")]),
        errors="coerce"
    ).iloc[0]

    protocol = pd.to_numeric(
        pd.Series([record.get("Protocol")]),
        errors="coerce"
    ).iloc[0]

    if (
        pd.notna(dst_port)
        and pd.notna(protocol)
        and dst_port == 0
        and protocol == 0
    ):
        warnings.append({
            "pattern": "Destination Port 0 + Protocol 0",
            "observation": (
                "This combination matched a group of benign records "
                "in the investigated CIC-IDS2018 sample."
            ),
            "recommendation": (
                "Review the traffic before classifying it. "
                "Do not automatically whitelist this record."
            )
        })

    return warnings


def explain_record(
    record,
    benign_training_data,
    top_n=10
):
    """Generate a combined statistical explanation and review warning."""

    deviations = calculate_feature_deviations(
        record,
        benign_training_data,
        top_n=top_n
    )

    warnings = identify_known_patterns(record)

    return {
        "feature_deviations": deviations,
        "known_patterns": warnings
    }

