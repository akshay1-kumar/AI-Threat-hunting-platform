
from pathlib import Path
import sys

import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    precision_recall_curve,
    roc_curve,
    balanced_accuracy_score
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.preprocessor import clean_input, prepare_preprocessor


def evaluate(y_true, scores, threshold, title):

    predictions = (scores >= threshold).astype(int)

    print(f"\n========== {title} ==========")

    print(f"Threshold: {threshold:.8f}")
    print(f"Accuracy: {accuracy_score(y_true, predictions) * 100:.2f}%")
    print(f"Precision: {precision_score(y_true, predictions, zero_division=0) * 100:.2f}%")
    print(f"Recall: {recall_score(y_true, predictions, zero_division=0) * 100:.2f}%")
    print(f"F1-score: {f1_score(y_true, predictions, zero_division=0) * 100:.2f}%")
    print(f"Balanced accuracy: {balanced_accuracy_score(y_true, predictions) * 100:.2f}%")

    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    )

    print("\nConfusion matrix:")
    print(pd.DataFrame(
        matrix,
        index=["Actual Normal", "Actual Attack"],
        columns=["Predicted Normal", "Predicted Attack"]
    ))

    return predictions


def main():

    train_path = (
        PROJECT_ROOT / "dataset" / "UNSW-NB15"
        / "UNSW_NB15_training-set.csv"
    )

    test_path = (
        PROJECT_ROOT / "dataset" / "UNSW-NB15"
        / "UNSW_NB15_testing-set.csv"
    )

    print("\n========== LOADING DATA ==========")

    train_df = clean_input(load_csv(train_path))
    test_df = clean_input(load_csv(test_path))

    train_df["label"] = train_df["label"].astype(int)
    test_df["label"] = test_df["label"].astype(int)

    # Keep the official test dataset untouched.
    model_data, validation_data = train_test_split(
        train_df,
        test_size=0.20,
        random_state=42,
        stratify=train_df["label"]
    )

    # Train only on normal traffic.
    normal_train = model_data[
        model_data["label"] == 0
    ].copy()

    y_validation = validation_data["label"].to_numpy()
    y_test = test_df["label"].to_numpy()

    print("Training portion:", len(model_data))
    print("Normal training records:", len(normal_train))
    print("Validation records:", len(validation_data))
    print("Official test records:", len(test_df))

    print("\nTraining attack percentage:",
          f"{train_df['label'].mean() * 100:.2f}%")

    print("Testing attack percentage:",
          f"{test_df['label'].mean() * 100:.2f}%")

    print("\n========== PREPROCESSING ==========")

    preprocessor, report = prepare_preprocessor(normal_train)

    columns = report["selected_columns"]

    X_train = normal_train[columns]
    X_validation = validation_data[columns]
    X_test = test_df[columns]

    X_train_processed = preprocessor.fit_transform(X_train)
    X_validation_processed = preprocessor.transform(X_validation)
    X_test_processed = preprocessor.transform(X_test)

    print("Training shape:", X_train_processed.shape)
    print("Validation shape:", X_validation_processed.shape)
    print("Testing shape:", X_test_processed.shape)

    print("\n========== MODEL TRAINING ==========")

    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train_processed)

    print("Isolation Forest training completed.")

    # Higher score means more anomalous.
    validation_scores = -model.decision_function(
        X_validation_processed
    )

    test_scores = -model.decision_function(
        X_test_processed
    )

    print("\n========== THRESHOLD SELECTION ==========")

    # Strategy 1: Maximize F1-score on validation data.
    precisions, recalls, f1_thresholds = precision_recall_curve(
        y_validation,
        validation_scores
    )

    f1_values = (
        2 * precisions[:-1] * recalls[:-1]
        / (precisions[:-1] + recalls[:-1] + 1e-10)
    )

    best_f1_index = np.argmax(f1_values)
    best_f1_threshold = f1_thresholds[best_f1_index]

    # Strategy 2: Maximize accuracy on validation data.
    fpr, tpr, accuracy_thresholds = roc_curve(
        y_validation,
        validation_scores,
        drop_intermediate=False
    )

    positives = np.sum(y_validation == 1)
    negatives = np.sum(y_validation == 0)
    total = len(y_validation)

    validation_accuracies = (
        (tpr * positives) + ((1 - fpr) * negatives)
    ) / total

    best_accuracy_index = np.argmax(validation_accuracies)
    best_accuracy_threshold = accuracy_thresholds[best_accuracy_index]

    print("Best F1 threshold:", best_f1_threshold)
    print("Best validation F1:", f"{f1_values[best_f1_index] * 100:.2f}%")

    print("\nBest accuracy threshold:", best_accuracy_threshold)
    print(
        "Best validation accuracy:",
        f"{validation_accuracies[best_accuracy_index] * 100:.2f}%"
    )

    # Compare both strategies on validation data.
    evaluate(
        y_validation,
        validation_scores,
        best_f1_threshold,
        "VALIDATION - F1 OPTIMIZED"
    )

    evaluate(
        y_validation,
        validation_scores,
        best_accuracy_threshold,
        "VALIDATION - ACCURACY OPTIMIZED"
    )

    # Final evaluation using the untouched official test set.
    print("\n========== OFFICIAL TEST EVALUATION ==========")

    evaluate(
        y_test,
        test_scores,
        best_f1_threshold,
        "TEST - F1 SELECTED THRESHOLD"
    )

    evaluate(
        y_test,
        test_scores,
        best_accuracy_threshold,
        "TEST - ACCURACY SELECTED THRESHOLD"
    )

    print("\nTHRESHOLD COMPARISON COMPLETED!")


if __name__ == "__main__":
    main()
