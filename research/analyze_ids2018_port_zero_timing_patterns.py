
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src.preprocessor import clean_input


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATA_FILE = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
    / "Wednesday-14-02_sample_100k.csv"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "results"
    / "CIC-IDS2018"
)

RANDOM_STATE = 42

TIMING_FEATURES = [
    "Flow Duration",
    "Flow IAT Mean",
    "Flow IAT Min",
    "Flow IAT Max",
    "Fwd IAT Tot",
    "Fwd IAT Mean",
    "Fwd IAT Min",
    "Fwd IAT Max",
    "Idle Mean",
    "Idle Min",
    "Idle Max",
]


def load_training_data():

    df = pd.read_csv(DATA_FILE, low_memory=False)

    df = clean_input(df)
    df = df.drop_duplicates().copy()

    df["Label"] = (
        df["Label"]
        .astype("string")
        .str.strip()
    )

    df = df[
        df["Label"].notna()
        & (df["Label"].str.lower() != "label")
        & (df["Label"] != "")
    ].copy()

    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    X_train, _, y_train, _ = train_test_split(
        X,
        y,
        test_size=0.40,
        random_state=RANDOM_STATE,
        stratify=y
    )

    return X_train.loc[y_train == 0].copy()


def analyze_group(group, group_name):

    print(f"\n========== {group_name} ==========")

    results = []

    for feature in TIMING_FEATURES:

        values = pd.to_numeric(
            group[feature],
            errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        if values.empty:
            continue

        print(f"\nFeature: {feature}")
        print("Count:", len(values))
        print("Unique values:", values.nunique())
        print("Minimum:", values.min())
        print("25%:", values.quantile(0.25))
        print("Median:", values.median())
        print("75%:", values.quantile(0.75))
        print("Maximum:", values.max())

        top_values = values.value_counts().head(5)

        print("\nMost frequent values:")
        print(top_values.to_string())

        results.append({
            "group": group_name,
            "feature": feature,
            "count": len(values),
            "unique_values": values.nunique(),
            "minimum": values.min(),
            "q25": values.quantile(0.25),
            "median": values.median(),
            "q75": values.quantile(0.75),
            "maximum": values.max(),
            "most_frequent_value": top_values.index[0],
            "most_frequent_count": top_values.iloc[0],
        })

    return results


def main():

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("\n========== LOADING TRAINING DATA ==========")

    benign_train = load_training_data()

    port_values = pd.to_numeric(
        benign_train["Dst Port"],
        errors="coerce"
    )

    port_zero = benign_train[port_values == 0]
    non_port_zero = benign_train[port_values != 0]

    print("Benign training:", len(benign_train))
    print("Port-zero:", len(port_zero))
    print("Non-port-zero:", len(non_port_zero))

    all_results = []

    all_results.extend(
        analyze_group(port_zero, "Port Zero")
    )

    all_results.extend(
        analyze_group(non_port_zero, "Non-Port Zero")
    )

    results = pd.DataFrame(all_results)

    output_file = (
        OUTPUT_DIR
        / "port_zero_timing_patterns.csv"
    )

    results.to_csv(output_file, index=False)

    print("\nSaved results:", output_file)

    print("\nTIMING PATTERN INVESTIGATION COMPLETED!")


if __name__ == "__main__":
    main()
