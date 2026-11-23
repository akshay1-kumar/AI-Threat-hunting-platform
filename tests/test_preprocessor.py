
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.preprocessor import clean_input, prepare_preprocessor


def check_processed_data(data, dataset_name):

    # Sparse matrices store actual values in .data.
    if sparse.issparse(data):
        values = data.data
    else:
        values = np.asarray(data)

    missing = np.isnan(values).sum()
    infinite = np.isinf(values).sum()

    print("\nMissing values remaining:", missing)
    print("Infinite values remaining:", infinite)

    if missing > 0 or infinite > 0:
        raise ValueError(
            f"{dataset_name}: Processed data contains invalid values."
        )


def test_dataset(train_path, test_path=None):

    print("\n" + "=" * 65)
    print("TESTING:", train_path.name)
    print("=" * 65)

    # Load training dataset
    train_df = clean_input(load_csv(train_path))

    # Load or create testing dataset
    if test_path is not None:

        test_df = clean_input(load_csv(test_path))

        print("\nUsing official training/testing split.")

    else:

        train_df, test_df = train_test_split(
            train_df,
            test_size=0.20,
            random_state=42
        )

        print("\nUsing an 80/20 split of the sample dataset.")

    print("\nTraining records:", f"{len(train_df):,}")
    print("Testing records:", f"{len(test_df):,}")

    # Prepare feature selection using training data only
    preprocessor, report = prepare_preprocessor(train_df)

    selected_columns = report["selected_columns"]

    print("\n========== AUTOMATIC FEATURE SELECTION ==========")

    print("\nNumerical features:")

    for column in report["selected_numeric"]:
        print("-", column)

    print("\nTotal numerical features:", report["numeric_count"])

    print("\nCategorical features:")

    for column in report["selected_categorical"]:
        print("-", column)

    print("\nTotal categorical features:", report["categorical_count"])

    print("\nExcluded features:")

    for column, reason in report["excluded"].items():
        print("-", column, ":", reason)

    # Ensure testing data has all selected training columns
    missing_columns = [
        column
        for column in selected_columns
        if column not in test_df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Testing dataset is missing columns: {missing_columns}"
        )

    X_train = train_df[selected_columns]
    X_test = test_df[selected_columns]

    # Fit only on training data
    processed_train = preprocessor.fit_transform(X_train)

    # Reuse the fitted preprocessor on testing data
    processed_test = preprocessor.transform(X_test)

    print("\n========== PREPROCESSING RESULTS ==========")

    print("Training input shape:", X_train.shape)
    print("Testing input shape:", X_test.shape)

    print("Processed training shape:", processed_train.shape)
    print("Processed testing shape:", processed_test.shape)

    print("Processed data type:", type(processed_train).__name__)

    # Training and testing must have the same feature dimensions
    if processed_train.shape[1] != processed_test.shape[1]:
        raise ValueError("Training and testing feature dimensions differ.")

    # Check both processed datasets
    print("\n========== TRAINING DATA VALIDATION ==========")
    check_processed_data(processed_train, "Training data")

    print("\n========== TESTING DATA VALIDATION ==========")
    check_processed_data(processed_test, "Testing data")

    print("\nTEST PASSED!")

    return True


def main():

    results = []

    # Sample dataset: automatically create an 80/20 split
    sample_path = (
        PROJECT_ROOT
        / "dataset"
        / "sample"
        / "test_network_traffic.csv"
    )

    # UNSW-NB15: preserve official train/test split
    unsw_train_path = (
        PROJECT_ROOT
        / "dataset"
        / "UNSW-NB15"
        / "UNSW_NB15_training-set.csv"
    )

    unsw_test_path = (
        PROJECT_ROOT
        / "dataset"
        / "UNSW-NB15"
        / "UNSW_NB15_testing-set.csv"
    )

    datasets = [
        (sample_path, None),
        (unsw_train_path, unsw_test_path),
    ]

    for train_path, test_path in datasets:

        try:
            result = test_dataset(train_path, test_path)
            results.append(result)

        except Exception as error:
            print("\nTEST FAILED!")
            print("Error:", error)
            results.append(False)

    print("\n" + "=" * 65)
    print("FINAL TEST SUMMARY")
    print("=" * 65)

    print("Datasets tested:", len(results))
    print("Passed:", results.count(True))
    print("Failed:", results.count(False))

    if results and all(results):
        print("\nALL PREPROCESSING TESTS PASSED!")
    else:
        print("\nSOME TESTS FAILED. Check the errors above.")


if __name__ == "__main__":
    main()
