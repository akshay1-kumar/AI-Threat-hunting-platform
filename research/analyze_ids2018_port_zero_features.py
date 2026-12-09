
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split

from src.preprocessor import clean_input, prepare_preprocessor


# =====================================================
# CONFIGURATION
# =====================================================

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


# =====================================================
# LOAD AND CLEAN DATA
# =====================================================

def load_dataset():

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

    return df


# =====================================================
# REPRODUCE ORIGINAL TRAINING SPLIT
# =====================================================

def get_benign_training_data(df):

    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.40,
        random_state=RANDOM_STATE,
        stratify=y
    )

    X_train_benign = X_train.loc[y_train == 0].copy()

    return X_train_benign


# =====================================================
# FEATURE COMPARISON
# =====================================================

def compare_feature_groups(port_zero, non_port_zero, features):

    results = []

    for feature in features:

        group_a = pd.to_numeric(
            port_zero[feature],
            errors="coerce"
        )

        group_b = pd.to_numeric(
            non_port_zero[feature],
            errors="coerce"
        )

        a = group_a.dropna()
        b = group_b.dropna()

        if len(a) < 2 or len(b) < 2:
            continue

        mean_a = a.mean()
        mean_b = b.mean()

        std_a = a.std()
        std_b = b.std()

        # Pooled standard deviation
        pooled_std = np.sqrt(
            (
                (len(a) - 1) * std_a ** 2
                + (len(b) - 1) * std_b ** 2
            )
            / (len(a) + len(b) - 2)
        )

        effect_size = (
            (mean_a - mean_b) / pooled_std
            if pooled_std > 0
            else 0
        )

        results.append({
            "feature": feature,

            "port_zero_mean": mean_a,
            "non_port_zero_mean": mean_b,

            "port_zero_median": a.median(),
            "non_port_zero_median": b.median(),

            "port_zero_std": std_a,
            "non_port_zero_std": std_b,

            "port_zero_zero_percentage": (
                a.eq(0).mean() * 100
            ),

            "non_port_zero_zero_percentage": (
                b.eq(0).mean() * 100
            ),

            "port_zero_missing_percentage": (
                group_a.isna().mean() * 100
            ),

            "non_port_zero_missing_percentage": (
                group_b.isna().mean() * 100
            ),

            "standardized_mean_difference": effect_size,

            "absolute_effect_size": abs(effect_size)
        })

    return pd.DataFrame(results)


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("\n========== LOADING DATASET ==========")

    df = load_dataset()

    print("Cleaned dataset:", df.shape)

    # Reproduce original split
    benign_train = get_benign_training_data(df)

    print("\nBenign training records:", len(benign_train))

    # Separate port-zero and non-port-zero traffic
    destination_port = pd.to_numeric(
        benign_train["Dst Port"],
        errors="coerce"
    )

    port_zero = benign_train[
        destination_port == 0
    ].copy()

    non_port_zero = benign_train[
        destination_port != 0
    ].copy()

    print("\n========== TRAFFIC GROUPS ==========")

    print("Port-zero records:", len(port_zero))
    print("Non-port-zero records:", len(non_port_zero))

    # Use the same feature-selection rules as Experiment B
    _, report = prepare_preprocessor(benign_train)

    features = report["selected_numeric"]

    print("\nSelected numeric features:", len(features))

    # Compare groups
    results = compare_feature_groups(
        port_zero,
        non_port_zero,
        features
    )

    if results.empty:
        raise ValueError("No comparable numeric features found.")

    # Rank features by absolute effect size
    results = results.sort_values(
        "absolute_effect_size",
        ascending=False
    )

    # Save complete comparison
    output_file = (
        OUTPUT_DIR
        / "port_zero_feature_distribution_comparison.csv"
    )

    results.to_csv(output_file, index=False)

    # Display top 20 features
    print("\n========== TOP 20 DIFFERENT FEATURES ==========")

    display_columns = [
        "feature",
        "port_zero_median",
        "non_port_zero_median",
        "port_zero_zero_percentage",
        "non_port_zero_zero_percentage",
        "standardized_mean_difference"
    ]

    print(
        results[display_columns]
        .head(20)
        .to_string(index=False)
    )

    print("\nSaved complete comparison:")
    print(output_file)

    print("\nPORT ZERO FEATURE ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
