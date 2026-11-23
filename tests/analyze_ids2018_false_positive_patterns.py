
import pandas as pd
import numpy as np

from pathlib import Path


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

OUTPUT_DIR = Path("results/CIC-IDS2018")

FP_PATH = OUTPUT_DIR / "false_positive_records.csv"
TN_PATH = OUTPUT_DIR / "true_negative_records.csv"


# --------------------------------------------------
# LOAD RECORDS
# --------------------------------------------------

def load_records():

    if not FP_PATH.exists() or not TN_PATH.exists():
        raise FileNotFoundError(
            "False-positive or true-negative CSV file not found. "
            "Run the false-positive analysis first."
        )

    fp = pd.read_csv(FP_PATH)
    tn = pd.read_csv(TN_PATH)

    fp["traffic_group"] = "False Positive"
    tn["traffic_group"] = "Correct Benign"

    print("\n========== RECORD SUMMARY ==========")
    print("False positives:", len(fp))
    print("Correct benign:", len(tn))

    return fp, tn


# --------------------------------------------------
# CATEGORICAL PROFILING
# --------------------------------------------------

def profile_category(fp, tn, column, output_name):

    if column not in fp.columns or column not in tn.columns:
        print(f"Skipping unavailable column: {column}")
        return

    frames = []

    for name, df in [
        ("False Positive", fp),
        ("Correct Benign", tn)
    ]:

        values = df[column].fillna("Missing").astype(str)

        summary = (
            values.value_counts()
            .rename_axis("category")
            .reset_index(name="records")
        )

        summary["traffic_group"] = name
        summary["percentage"] = (
            summary["records"] / len(df) * 100
        )

        frames.append(summary)

    result = pd.concat(frames, ignore_index=True)

    result.to_csv(
        OUTPUT_DIR / output_name,
        index=False
    )

    print(f"\n========== {column.upper()} DISTRIBUTION ==========")

    for group in ["False Positive", "Correct Benign"]:

        print(f"\n{group} — Top 10")

        display = result[
            result["traffic_group"] == group
        ].nlargest(10, "records")

        print(
            display[
                ["category", "records", "percentage"]
            ].to_string(
                index=False,
                formatters={
                    "percentage": "{:.2f}%".format
                }
            )
        )


# --------------------------------------------------
# NUMERICAL FEATURE PROFILING
# --------------------------------------------------

def profile_numeric_features(fp, tn):

    features = [
        "Flow Duration",
        "Tot Fwd Pkts",
        "Tot Bwd Pkts",
        "TotLen Fwd Pkts",
        "TotLen Bwd Pkts",
        "Fwd Pkt Len Mean",
        "Bwd Pkt Len Mean",
        "Flow Pkts/s",
        "Flow Byts/s"
    ]

    results = []

    for feature in features:

        if feature not in fp.columns or feature not in tn.columns:
            continue

        for group_name, df in [
            ("False Positive", fp),
            ("Correct Benign", tn)
        ]:

            values = pd.to_numeric(
                df[feature],
                errors="coerce"
            ).replace(
                [np.inf, -np.inf],
                np.nan
            ).dropna()

            if values.empty:
                continue

            results.append({
                "feature": feature,
                "traffic_group": group_name,
                "records": len(values),
                "mean": values.mean(),
                "median": values.median(),
                "minimum": values.min(),
                "maximum": values.max(),
                "zero_percentage": (
                    values.eq(0).mean() * 100
                )
            })

    result = pd.DataFrame(results)

    output_path = OUTPUT_DIR / (
        "false_positive_traffic_numeric_profile.csv"
    )

    result.to_csv(output_path, index=False)

    print("\n========== NUMERICAL TRAFFIC PROFILE ==========")

    print(
        result.to_string(
            index=False,
            formatters={
                "mean": "{:.2f}".format,
                "median": "{:.2f}".format,
                "zero_percentage": "{:.2f}%".format
            }
        )
    )


# --------------------------------------------------
# FLOW DURATION GROUPING
# --------------------------------------------------

def profile_flow_duration(fp, tn):

    column = "Flow Duration"

    if column not in fp.columns or column not in tn.columns:
        print("Flow Duration unavailable.")
        return

    fp_values = pd.to_numeric(
        fp[column],
        errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

    tn_values = pd.to_numeric(
        tn[column],
        errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

    combined = pd.concat(
        [fp_values, tn_values],
        ignore_index=True
    ).dropna()

    if combined.empty:
        print("No valid flow durations.")
        return

    # Shared quantile boundaries for both groups
    _, bins = pd.qcut(
        combined,
        q=5,
        retbins=True,
        duplicates="drop"
    )

    bins = np.unique(bins)

    if len(bins) < 2:
        print("Insufficient variation for duration groups.")
        return

    frames = []

    for group_name, values in [
        ("False Positive", fp_values),
        ("Correct Benign", tn_values)
    ]:

        grouped = pd.cut(
            values,
            bins=bins,
            include_lowest=True
        )

        counts = grouped.value_counts(
            sort=False,
            dropna=False
        )

        valid_counts = counts[counts.index.notna()]

        result = pd.DataFrame({
            "duration_range": [
                str(interval)
                for interval in valid_counts.index
            ],
            "records": valid_counts.values
        })

        result["traffic_group"] = group_name

        result["percentage"] = (
            result["records"] / len(values.dropna()) * 100
        )

        frames.append(result)

    duration_result = pd.concat(
        frames,
        ignore_index=True
    )

    duration_result.to_csv(
        OUTPUT_DIR / "false_positive_flow_duration_groups.csv",
        index=False
    )

    print("\n========== FLOW DURATION GROUPS ==========")

    print(
        duration_result.to_string(
            index=False,
            formatters={
                "percentage": "{:.2f}%".format
            }
        )
    )


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    print("\n========== FALSE-POSITIVE TRAFFIC PROFILING ==========")

    fp, tn = load_records()

    # Destination port distribution
    profile_category(
        fp,
        tn,
        "Dst Port",
        "false_positive_destination_ports.csv"
    )

    # Protocol distribution
    profile_category(
        fp,
        tn,
        "Protocol",
        "false_positive_protocols.csv"
    )

    # Numerical traffic characteristics
    profile_numeric_features(fp, tn)

    # Flow duration groups
    profile_flow_duration(fp, tn)

    print("\n========== ANALYSIS COMPLETED ==========")

    print("Generated reports:")
    print("1. false_positive_destination_ports.csv")
    print("2. false_positive_protocols.csv")
    print("3. false_positive_traffic_numeric_profile.csv")
    print("4. false_positive_flow_duration_groups.csv")


if __name__ == "__main__":
    main()
