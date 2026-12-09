
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    confusion_matrix,
    roc_auc_score,
)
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

N_ESTIMATORS = 200

MAX_VALIDATION_FALSE_POSITIVE_RATE = 0.10


# =====================================================
# METRIC CALCULATION
# =====================================================

def calculate_metrics(y_true, y_pred):

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    ).ravel()

    return {
        "accuracy": accuracy_score(y_true, y_pred),

        "precision": precision_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "recall": recall_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "f1": f1_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "balanced_accuracy": balanced_accuracy_score(
            y_true,
            y_pred
        ),

        "false_positive_rate": (
            fp / (fp + tn)
            if (fp + tn) > 0
            else 0
        ),

        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp,
    }


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    print("\n========== THRESHOLD COMPARISON ==========")

    # -------------------------------------------------
    # STEP 1: LOAD DATASET
    # -------------------------------------------------

    if not DATA_FILE.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATA_FILE}"
        )

    df = pd.read_csv(
        DATA_FILE,
        low_memory=False
    )

    print("\nOriginal dataset shape:", df.shape)

    # -------------------------------------------------
    # STEP 2: CLEAN DATASET
    # -------------------------------------------------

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
    # STEP 3: SEPARATE FEATURES AND LABELS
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

    print("\nActual label distribution:")
    print(y.value_counts().rename({
        0: "Benign",
        1: "Attack"
    }))

    # -------------------------------------------------
    # STEP 4: TRAIN / VALIDATION / TEST SPLIT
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

    print("\n========== DATA SPLIT ==========")

    print("Training:", len(X_train))
    print("Validation:", len(X_val))
    print("Testing:", len(X_test))

    # -------------------------------------------------
    # STEP 5: SELECT BENIGN TRAINING DATA
    # -------------------------------------------------

    X_train_benign = X_train.loc[
        y_train == 0
    ]

    print(
        "\nBenign training records:",
        len(X_train_benign)
    )

    # -------------------------------------------------
    # STEP 6: AUTOMATIC PREPROCESSING
    # -------------------------------------------------

    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    X_val_processed = preprocessor.transform(
        X_val
    )

    X_test_processed = preprocessor.transform(
        X_test
    )

    print("\nSelected features:", len(report["selected_columns"]))

    print("Training shape:", X_train_processed.shape)
    print("Validation shape:", X_val_processed.shape)
    print("Testing shape:", X_test_processed.shape)

    # -------------------------------------------------
    # STEP 7: TRAIN ISOLATION FOREST
    # -------------------------------------------------

    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")

    model.fit(X_train_processed)

    print("Training completed!")

    # -------------------------------------------------
    # STEP 8: CALCULATE ANOMALY SCORES
    # -------------------------------------------------

    # Higher score = more anomalous

    val_scores = -model.decision_function(
        X_val_processed
    )

    test_scores = -model.decision_function(
        X_test_processed
    )

    # -------------------------------------------------
    # STEP 9: EVALUATE CANDIDATE THRESHOLDS
    # -------------------------------------------------

    print("\nSelecting thresholds using validation data...")

    candidate_thresholds = np.unique(
        val_scores
    )

    validation_results = []

    for threshold in candidate_thresholds:

        predictions = (
            val_scores >= threshold
        ).astype(int)

        metrics = calculate_metrics(
            y_val,
            predictions
        )

        validation_results.append({
            "threshold": threshold,
            **metrics
        })

    validation_df = pd.DataFrame(
        validation_results
    )

    # -------------------------------------------------
    # STRATEGY 1: HIGH DETECTION
    # -------------------------------------------------

    high_detection_candidates = validation_df[
        validation_df["recall"] >= 0.95
    ]

    if high_detection_candidates.empty:

        raise ValueError(
            "No threshold achieves 95% validation recall."
        )

    # Highest threshold that still achieves >=95% recall
    high_detection_row = high_detection_candidates.loc[
        high_detection_candidates["threshold"].idxmax()
    ]

    # -------------------------------------------------
    # STRATEGY 2: BALANCED F1
    # -------------------------------------------------

    balanced_row = validation_df.loc[
        validation_df["f1"].idxmax()
    ]

    # -------------------------------------------------
    # STRATEGY 3: LOW FALSE POSITIVES
    # -------------------------------------------------

    low_fp_candidates = validation_df[
        validation_df["false_positive_rate"]
        <= MAX_VALIDATION_FALSE_POSITIVE_RATE
    ]

    if low_fp_candidates.empty:

        raise ValueError(
            "No threshold achieves the requested "
            "validation false-positive rate."
        )

    # CORRECTED LOGIC:
    # Select the lowest threshold satisfying the
    # false-positive constraint. This maximizes recall
    # among thresholds meeting that constraint.

    low_fp_row = low_fp_candidates.loc[
        low_fp_candidates["threshold"].idxmin()
    ]

    # -------------------------------------------------
    # STEP 10: DISPLAY VALIDATION THRESHOLDS
    # -------------------------------------------------

    strategies = {
        "High Detection": high_detection_row,
        "Balanced F1": balanced_row,
        "Low False Positives": low_fp_row,
    }

    print("\n========== VALIDATION THRESHOLDS ==========")

    for name, row in strategies.items():

        print(f"\n{name}")

        print(
            "Threshold:",
            row["threshold"]
        )

        print(
            "Validation precision:",
            f"{row['precision'] * 100:.2f}%"
        )

        print(
            "Validation recall:",
            f"{row['recall'] * 100:.2f}%"
        )

        print(
            "Validation F1:",
            f"{row['f1'] * 100:.2f}%"
        )

        print(
            "Validation false-positive rate:",
            f"{row['false_positive_rate'] * 100:.2f}%"
        )

    # -------------------------------------------------
    # STEP 11: FINAL TEST EVALUATION
    # -------------------------------------------------

    print("\n========== FINAL TEST COMPARISON ==========")

    test_results = []

    for name, row in strategies.items():

        threshold = row["threshold"]

        predictions = (
            test_scores >= threshold
        ).astype(int)

        metrics = calculate_metrics(
            y_test,
            predictions
        )

        metrics["strategy"] = name
        metrics["threshold"] = threshold

        test_results.append(metrics)

        print(f"\n--- {name} ---")

        print("Threshold:", threshold)

        print(
            "Accuracy:",
            f"{metrics['accuracy'] * 100:.2f}%"
        )

        print(
            "Precision:",
            f"{metrics['precision'] * 100:.2f}%"
        )

        print(
            "Recall:",
            f"{metrics['recall'] * 100:.2f}%"
        )

        print(
            "F1:",
            f"{metrics['f1'] * 100:.2f}%"
        )

        print(
            "Balanced accuracy:",
            f"{metrics['balanced_accuracy'] * 100:.2f}%"
        )

        print(
            "False-positive rate:",
            f"{metrics['false_positive_rate'] * 100:.2f}%"
        )

        print("\nConfusion matrix:")

        print(
            confusion_matrix(
                y_test,
                predictions,
                labels=[0, 1]
            )
        )

    # -------------------------------------------------
    # STEP 12: SAVE RESULTS
    # -------------------------------------------------

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    results_df = pd.DataFrame(
        test_results
    )

    output_file = (
        OUTPUT_DIR
        / "threshold_comparison.csv"
    )

    results_df.to_csv(
        output_file,
        index=False
    )

    # -------------------------------------------------
    # STEP 13: SUMMARY
    # -------------------------------------------------

    print("\n========== COMPARISON SUMMARY ==========")

    summary_columns = [
        "strategy",
        "threshold",
        "accuracy",
        "precision",
        "recall",
        "f1",
        "balanced_accuracy",
        "false_positive_rate",
    ]

    print(
        results_df[summary_columns].to_string(
            index=False
        )
    )

    print("\nSaved results to:")
    print(output_file)

    print("\nTHRESHOLD COMPARISON COMPLETED!")


if __name__ == "__main__":
    main()
