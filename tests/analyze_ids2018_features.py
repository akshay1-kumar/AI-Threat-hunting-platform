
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
# MAIN FUNCTION
# =====================================================

def main():

    print("\n========== FEATURE QUALITY ANALYSIS ==========")

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # -------------------------------------------------
    # STEP 1: LOAD AND CLEAN DATA
    # -------------------------------------------------

    df = pd.read_csv(
        DATA_FILE,
        low_memory=False
    )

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

    print("Cleaned dataset shape:", df.shape)

    # -------------------------------------------------
    # STEP 2: SEPARATE FEATURES AND LABELS
    # -------------------------------------------------

    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(
        columns=["Label"]
    )

    # -------------------------------------------------
    # STEP 3: SPLIT DATA
    # -------------------------------------------------

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.40,
        random_state=RANDOM_STATE,
        stratify=y
    )

    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.50,
        random_state=RANDOM_STATE,
        stratify=y_temp
    )

    # Use only benign training records for reference statistics
    X_train_benign = X_train.loc[
        y_train == 0
    ]

    print("\nTraining benign records:", len(X_train_benign))
    print("Testing records:", len(X_test))

    # -------------------------------------------------
    # STEP 4: IDENTIFY SUITABLE FEATURES
    # -------------------------------------------------

    _, report = prepare_preprocessor(
        X_train_benign
    )

    selected_columns = report["selected_columns"]

    print("\nSelected numeric features:", len(selected_columns))

    # Current CIC-IDS2018 sample has numeric selected features.
    # Convert safely and replace infinite values with NaN.

    train_features = X_train_benign[
        selected_columns
    ].apply(
        pd.to_numeric,
        errors="coerce"
    )

    test_features = X_test[
        selected_columns
    ].apply(
        pd.to_numeric,
        errors="coerce"
    )

    train_features = train_features.replace(
        [np.inf, -np.inf],
        np.nan
    )

    test_features = test_features.replace(
        [np.inf, -np.inf],
        np.nan
    )

    # -------------------------------------------------
    # STEP 5: ANALYZE SKEWNESS AND DISTRIBUTION
    # -------------------------------------------------

    print("\n========== SKEWNESS ANALYSIS ==========")

    skewness = train_features.skew()

    skew_df = pd.DataFrame({
        "feature": skewness.index,
        "skewness": skewness.values
    })

    skew_df["distribution"] = np.select(
        [
            skew_df["skewness"] > 1,
            skew_df["skewness"] < -1
        ],
        [
            "Highly right-skewed",
            "Highly left-skewed"
        ],
        default="Approximately symmetric"
    )

    skew_df = skew_df.sort_values(
        "skewness",
        key=lambda column: column.abs(),
        ascending=False
    )

    print(
        skew_df.head(20).to_string(index=False)
    )

    # -------------------------------------------------
    # STEP 6: FEATURE STATISTICS
    # -------------------------------------------------

    print("\n========== FEATURE STATISTICS ==========")

    statistics = pd.DataFrame({
        "missing_percentage": (
            train_features.isna().mean() * 100
        ),

        "zero_percentage": (
            train_features.eq(0).mean() * 100
        ),

        "minimum": train_features.min(),

        "maximum": train_features.max(),

        "mean": train_features.mean(),

        "median": train_features.median(),

        "standard_deviation": train_features.std(),

        "skewness": train_features.skew(),

        "q1": train_features.quantile(0.25),

        "q3": train_features.quantile(0.75)
    })

    statistics.index.name = "feature"

    print(
        statistics.sort_values(
            "skewness",
            key=lambda column: column.abs(),
            ascending=False
        ).head(20).to_string()
    )

    # -------------------------------------------------
    # STEP 7: DETECT EXTREME VALUES USING IQR
    # -------------------------------------------------

    print("\n========== EXTREME VALUE ANALYSIS ==========")

    q1 = train_features.quantile(0.25)

    q3 = train_features.quantile(0.75)

    iqr = q3 - q1

    lower_bounds = q1 - 1.5 * iqr

    upper_bounds = q3 + 1.5 * iqr

    train_outliers = (
        (train_features.lt(lower_bounds))
        | (train_features.gt(upper_bounds))
    )

    test_outliers = (
        (test_features.lt(lower_bounds))
        | (test_features.gt(upper_bounds))
    )

    outlier_report = pd.DataFrame({
        "training_outlier_percentage": (
            train_outliers.mean() * 100
        ),

        "testing_outlier_percentage": (
            test_outliers.mean() * 100
        )
    })

    outlier_report.index.name = "feature"

    outlier_report = outlier_report.sort_values(
        "testing_outlier_percentage",
        ascending=False
    )

    print(
        outlier_report.head(20).to_string()
    )

    # -------------------------------------------------
    # STEP 8: CORRELATION ANALYSIS
    # -------------------------------------------------

    print("\n========== CORRELATION ANALYSIS ==========")

    correlation = train_features.corr(
        method="pearson"
    )

    correlation_pairs = (
        correlation.where(
            np.triu(
                np.ones(correlation.shape),
                k=1
            ).astype(bool)
        )
        .stack()
        .reset_index()
    )

    correlation_pairs.columns = [
        "feature_1",
        "feature_2",
        "correlation"
    ]

    correlation_pairs["absolute_correlation"] = (
        correlation_pairs["correlation"].abs()
    )

    correlation_pairs = correlation_pairs.sort_values(
        "absolute_correlation",
        ascending=False
    )

    print("\nTop 20 correlated feature pairs:")

    print(
        correlation_pairs.head(20).to_string(
            index=False
        )
    )

    highly_correlated = correlation_pairs[
        correlation_pairs["absolute_correlation"] >= 0.90
    ]

    print(
        "\nFeature pairs with correlation >= 0.90:",
        len(highly_correlated)
    )

    # -------------------------------------------------
    # STEP 9: SAVE REPORTS
    # -------------------------------------------------

    skew_file = OUTPUT_DIR / "feature_skewness.csv"

    statistics_file = OUTPUT_DIR / "feature_statistics.csv"

    outlier_file = OUTPUT_DIR / "feature_outliers.csv"

    correlation_file = OUTPUT_DIR / "feature_correlations.csv"

    skew_df.to_csv(
        skew_file,
        index=False
    )

    statistics.to_csv(
        statistics_file
    )

    outlier_report.to_csv(
        outlier_file
    )

    correlation_pairs.to_csv(
        correlation_file,
        index=False
    )

    # -------------------------------------------------
    # STEP 10: FINAL SUMMARY
    # -------------------------------------------------

    print("\n========== ANALYSIS SUMMARY ==========")

    print("Total selected features:", len(selected_columns))

    print(
        "Highly right-skewed:",
        int((skew_df["skewness"] > 1).sum())
    )

    print(
        "Highly left-skewed:",
        int((skew_df["skewness"] < -1).sum())
    )

    print(
        "Highly correlated pairs:",
        len(highly_correlated)
    )

    print("\nGenerated reports:")

    print(skew_file)
    print(statistics_file)
    print(outlier_file)
    print(correlation_file)

    print("\nFEATURE QUALITY ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
