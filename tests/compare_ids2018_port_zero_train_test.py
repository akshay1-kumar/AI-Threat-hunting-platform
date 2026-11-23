
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

DATASET_PATH = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

OUTPUT_DIR = Path("results/CIC-IDS2018")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42

FEATURES = [
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Flow Byts/s",
    "Flow Pkts/s",
]

def load_and_split():
    df = pd.read_csv(DATASET_PATH, low_memory=False)

    df.columns = (
        df.columns.astype(str)
        .str.replace("\ufeff", "", regex=False)
        .str.strip()
    )

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=["Label"])
    df = df.drop_duplicates()

    # Remove repeated header rows, if present
    df = df[df["Label"].astype(str).str.strip().str.lower() != "label"]

    df["Label"] = df["Label"].astype(str).str.strip()
    df["traffic_type"] = np.where(
        df["Label"].str.lower() == "benign",
        "Benign",
        "Attack"
    )

    # Reproduce the original 60/20/20 stratified split
    train_df, temp_df = train_test_split(
        df,
        test_size=0.40,
        random_state=RANDOM_STATE,
        stratify=df["traffic_type"]
    )

    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        random_state=RANDOM_STATE,
        stratify=temp_df["traffic_type"]
    )

    return train_df, val_df, test_df


def profile_group(df, split_name):
    port_zero = df[
        pd.to_numeric(df["Dst Port"], errors="coerce") == 0
    ].copy()

    port_zero = port_zero[
        port_zero["traffic_type"] == "Benign"
    ]

    print(f"\n========== {split_name} ==========")
    print("Benign port-zero records:", len(port_zero))

    if port_zero.empty:
        print("No benign port-zero records found.")
        return None

    rows = []

    for feature in FEATURES:
        if feature not in port_zero.columns:
            print(f"Missing feature: {feature}")
            continue

        values = pd.to_numeric(
            port_zero[feature], errors="coerce"
        )

        rows.append({
            "split": split_name,
            "feature": feature,
            "count": int(values.notna().sum()),
            "missing_count": int(values.isna().sum()),
            "mean": values.mean(),
            "median": values.median(),
            "std": values.std(),
            "min": values.min(),
            "max": values.max(),
            "zero_percentage": values.eq(0).mean() * 100,
        })

        print(f"\nFeature: {feature}")
        print("Mean:", values.mean())
        print("Median:", values.median())
        print("Standard deviation:", values.std())
        print("Minimum:", values.min())
        print("Maximum:", values.max())
        print("Zero percentage:", values.eq(0).mean() * 100)
        print("Missing values:", values.isna().sum())

    return rows


def main():
    train_df, val_df, test_df = load_and_split()

    all_rows = []

    for name, split_df in [
        ("Training", train_df),
        ("Validation", val_df),
        ("Testing", test_df),
    ]:
        rows = profile_group(split_df, name)

        if rows:
            all_rows.extend(rows)

    results = pd.DataFrame(all_rows)

    output_file = OUTPUT_DIR / "port_zero_train_test_comparison.csv"
    results.to_csv(output_file, index=False)

    print("\n========== COMPARISON SUMMARY ==========")

    comparison = results.pivot(
        index="feature",
        columns="split",
        values="median"
    )

    print(comparison.to_string())

    print("\nSaved comparison to:", output_file)
    print("\nPORT ZERO TRAIN/TEST COMPARISON COMPLETED!")


if __name__ == "__main__":
    main()
