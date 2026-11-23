
from pathlib import Path
import sys

import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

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

    print("\n========== LOADING DATA ==========")

    train_df = clean_input(load_csv(train_path))
    test_df = clean_input(load_csv(test_path))

    # Ground-truth labels are reserved for evaluation
    y_true = test_df["label"].astype(int)

    print("Training records:", len(train_df))
    print("Testing records:", len(test_df))

    print("\n========== PREPROCESSING ==========")

    preprocessor, report = prepare_preprocessor(train_df)

    selected_columns = report["selected_columns"]

    X_train = train_df[selected_columns]
    X_test = test_df[selected_columns]

    X_train_processed = preprocessor.fit_transform(X_train)
    X_test_processed = preprocessor.transform(X_test)

    print("Training shape:", X_train_processed.shape)
    print("Testing shape:", X_test_processed.shape)

    print("\n========== TRAINING MODEL ==========")

    model = train_detector(
        X_train_processed,
        contamination=0.10
    )

    print("Isolation Forest training completed.")

    print("\n========== PREDICTIONS ==========")

    results = predict_anomalies(
        model,
        X_test_processed,
        index=test_df.index
    )

    # Convert model output:
    # Normal (+1) -> 0
    # Suspicious (-1) -> 1
    y_pred = (results["prediction"] == -1).astype(int)

    print("Predictions completed.")

    print("\n========== EVALUATION METRICS ==========")

    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(
        y_true, y_pred, zero_division=0
    )
    recall = recall_score(
        y_true, y_pred, zero_division=0
    )
    f1 = f1_score(
        y_true, y_pred, zero_division=0
    )

    print(f"\nAccuracy:  {accuracy:.4f} ({accuracy * 100:.2f}%)")
    print(f"Precision: {precision:.4f} ({precision * 100:.2f}%)")
    print(f"Recall:    {recall:.4f} ({recall * 100:.2f}%)")
    print(f"F1-score:  {f1:.4f} ({f1 * 100:.2f}%)")

    print("\n========== CONFUSION MATRIX ==========")

    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    )

    matrix_df = pd.DataFrame(
        matrix,
        index=["Actual Normal", "Actual Attack"],
        columns=["Predicted Normal", "Predicted Attack"]
    )

    print(matrix_df)

    print("\n========== CLASSIFICATION REPORT ==========")

    print(
        classification_report(
            y_true,
            y_pred,
            labels=[0, 1],
            target_names=["Normal", "Attack"],
            zero_division=0
        )
    )

    print("\n========== DETECTION SUMMARY ==========")

    print("Actual attacks:", (y_true == 1).sum())
    print("Actual normal records:", (y_true == 0).sum())
    print("Predicted attacks:", (y_pred == 1).sum())
    print("Predicted normal records:", (y_pred == 0).sum())

    print("\nEVALUATION COMPLETED!")


if __name__ == "__main__":
    main()
