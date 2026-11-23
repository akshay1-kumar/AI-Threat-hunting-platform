
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

from src.preprocessor import clean_input, prepare_preprocessor


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATA_FILE = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
    / "Wednesday-14-02_sample_100k.csv"
)


def main():

    print("\n========== CIC-IDS2018 PREPROCESSING ==========")

    # 1. Load dataset
    df = pd.read_csv(DATA_FILE, low_memory=False)

    print("\nOriginal shape:", df.shape)

    # 2. Clean column names and infinite values
    df = clean_input(df)

    # 3. Remove exact duplicate records
    original_count = len(df)

    df = df.drop_duplicates().copy()

    duplicates_removed = original_count - len(df)

    print("\nDuplicates removed:", duplicates_removed)
    print("Shape after cleaning:", df.shape)

    # 4. Clean labels
    df["Label"] = df["Label"].astype("string").str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"].str.lower() != "label")
        & (df["Label"] != "")
    ].copy()

    # 5. Convert labels into binary values
    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    print("\n========== LABEL DISTRIBUTION ==========")
    print("Normal:", int((y == 0).sum()))
    print("Attack:", int((y == 1).sum()))

    # 6. Split data before fitting preprocessing
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.30,
        random_state=42,
        stratify=y
    )

    print("\n========== DATA SPLIT ==========")
    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))

    print("\nTraining labels:")
    print(y_train.value_counts())

    print("\nTesting labels:")
    print(y_test.value_counts())

    # 7. Select only benign training records
    X_train_benign = X_train.loc[y_train == 0]

    print(
        "\nBenign training records:",
        len(X_train_benign)
    )

    # 8. Automatically identify suitable features
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    print("\n========== FEATURE SELECTION ==========")

    print(
        "Numeric features:",
        report["numeric_count"]
    )

    print(
        "Categorical features:",
        report["categorical_count"]
    )

    print(
        "Excluded features:",
        report["excluded_count"]
    )

    print("\nSelected features:")
    for column in report["selected_columns"]:
        print("-", column)

    print("\nExcluded features:")
    for column, reason in report["excluded"].items():
        print(f"- {column}: {reason}")

    # 9. Fit only on benign training traffic
    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    # 10. Transform testing traffic
    X_test_processed = preprocessor.transform(
        X_test
    )

    print("\n========== PREPROCESSING RESULTS ==========")

    print(
        "Processed training shape:",
        X_train_processed.shape
    )

    print(
        "Processed testing shape:",
        X_test_processed.shape
    )

    print("\nPreprocessing completed successfully!")


if __name__ == "__main__":
    main()
