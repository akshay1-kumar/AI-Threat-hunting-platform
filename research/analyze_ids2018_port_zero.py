
import pandas as pd
import numpy as np

from pathlib import Path

OUTPUT_DIR = Path("results/CIC-IDS2018")

FP_PATH = OUTPUT_DIR / "false_positive_records.csv"
TN_PATH = OUTPUT_DIR / "true_negative_records.csv"


def load_data():

    fp = pd.read_csv(FP_PATH)
    tn = pd.read_csv(TN_PATH)

    fp["traffic_group"] = "False Positive"
    tn["traffic_group"] = "Correct Benign"

    return fp, tn


def analyze_port_zero(fp, tn):

    combined = pd.concat(
        [fp, tn],
        ignore_index=True
    )

    combined["Dst Port"] = pd.to_numeric(
        combined["Dst Port"],
        errors="coerce"
    )

    combined["Protocol"] = pd.to_numeric(
        combined["Protocol"],
        errors="coerce"
    )

    port_zero = combined[
        combined["Dst Port"] == 0
    ].copy()

    print("\n========== PORT ZERO ANALYSIS ==========")

    print("Total port-zero records:", len(port_zero))

    print("\nTraffic group distribution:")

    print(
        port_zero["traffic_group"].value_counts()
    )

    print("\nProtocol distribution:")

    print(
        port_zero.groupby(
            ["traffic_group", "Protocol"]
        ).size()
    )

    print("\nProtocol 0 records:")

    print(
        port_zero[
            port_zero["Protocol"] == 0
        ]["traffic_group"].value_counts()
    )

    return port_zero


def analyze_features(port_zero):

    features = [
        "Flow Duration",
        "Tot Fwd Pkts",
        "Tot Bwd Pkts",
        "TotLen Fwd Pkts",
        "TotLen Bwd Pkts",
        "Flow Pkts/s",
        "Flow Byts/s"
    ]

    print("\n========== PORT ZERO FEATURE ANALYSIS ==========")

    for feature in features:

        if feature not in port_zero.columns:
            continue

        port_zero[feature] = pd.to_numeric(
            port_zero[feature],
            errors="coerce"
        )

        print(f"\nFeature: {feature}")

        print(
            port_zero.groupby(
                "traffic_group"
            )[feature].agg(
                ["count", "mean", "median", "min", "max"]
            )
        )


def save_results(port_zero):

    output_path = OUTPUT_DIR / (
        "port_zero_investigation.csv"
    )

    port_zero.to_csv(
        output_path,
        index=False
    )

    print("\nSaved:", output_path)


def main():

    print("\n========== PORT ZERO INVESTIGATION ==========")

    fp, tn = load_data()

    port_zero = analyze_port_zero(fp, tn)

    if port_zero.empty:
        print("No port-zero records found.")
        return

    analyze_features(port_zero)

    save_results(port_zero)

    print("\nPORT ZERO INVESTIGATION COMPLETED!")


if __name__ == "__main__":
    main()
