
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.preprocessor import clean_input, prepare_preprocessor
from src.anomaly_detector import train_detector, predict_anomalies


def main():

    train_path = (
        PROJECT_ROOT
        / "dataset"
        / "UNSW-NB15"
        / "UNSW_NB15_training-set.csv"
    )

    test_path = (
        PROJECT_ROOT
        / "dataset"
        / "UNSW-NB15"
        / "UNSW_NB15_testing-set.csv"
    )

    print("\n========== LOADING DATASETS ==========")

    train_df = clean_input(load_csv(train_path))
    test_df = clean_input(load_csv(test_path))

    print("Training records:", len(train_df))
    print("Testing records:", len(test_df))

    print("\n========== PREPROCESSING ==========")

    preprocessor, report = prepare_preprocessor(train_df)

    selected_columns = report["selected_columns"]

    X_train = train_df[selected_columns]
    X_test = test_df[selected_columns]

    # Fit preprocessing only on training data
    X_train_processed = preprocessor.fit_transform(X_train)

    # Transform testing data using the fitted preprocessor
    X_test_processed = preprocessor.transform(X_test)

    print("Training features:", X_train_processed.shape)
    print("Testing features:", X_test_processed.shape)

    print("\n========== TRAINING ISOLATION FOREST ==========")

    model = train_detector(
        X_train_processed,
        contamination=0.10
    )

    print("Isolation Forest training completed!")

    print("\n========== TESTING ANOMALY DETECTION ==========")

    results = predict_anomalies(
        model,
        X_test_processed,
        index=test_df.index
    )

    normal_count = (results["prediction"] == 1).sum()
    suspicious_count = (results["prediction"] == -1).sum()

    print("\nTotal testing records:", len(results))
    print("Normal records:", normal_count)
    print("Suspicious records:", suspicious_count)

    print("\n========== SAMPLE PREDICTIONS ==========")
    print(results.head(10).to_string())

    print("\n========== FINAL SUMMARY ==========")
    print("Model:", type(model).__name__)
    print("Training records:", len(X_train_processed))
    print("Testing records:", len(X_test_processed))
    print("Selected original features:", len(selected_columns))
    print("Processed features:", X_train_processed.shape[1])

    print("\nMODEL PIPELINE TEST COMPLETED!")


if __name__ == "__main__":
    main()
