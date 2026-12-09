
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
    precision_recall_curve,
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

CORRELATION_THRESHOLD = 0.95


# =====================================================
# DATA CONVERSION
# =====================================================

def to_dense(data):

    if hasattr(data, "toarray"):
        return data.toarray()

    return np.asarray(data)


# =====================================================
# LOG TRANSFORMATION
# =====================================================

def signed_log_transform(data):
    """
    Compress large positive and negative values.

    Formula:
        sign(x) * log(1 + abs(x))

    This also safely handles zero values.
    """

    return np.sign(data) * np.log1p(np.abs(data))


# =====================================================
# CORRELATED FEATURE REDUCTION
# =====================================================

def select_uncorrelated_features(
    training_data,
    threshold=0.95
):
    """
    Select features using benign training data only.

    If two features have absolute correlation >= threshold,
    retain the first feature and exclude the later one.

    Returns:
        selected_indices
        removed_indices
    """

    correlation = np.corrcoef(
        training_data,
        rowvar=False
    )

    correlation = np.nan_to_num(
        correlation,
        nan=0.0,
        posinf=0.0,
        neginf=0.0
    )

    selected_indices = []
    removed_indices = []

    for current_index in range(training_data.shape[1]):

        redundant = False

        for selected_index in selected_indices:

            value = abs(
                correlation[current_index, selected_index]
            )

            if value >= threshold:
                redundant = True
                break

        if redundant:
            removed_indices.append(current_index)
        else:
            selected_indices.append(current_index)

    return selected_indices, removed_indices


# =====================================================
# THRESHOLD SELECTION
# =====================================================

def select_best_threshold(y_true, anomaly_scores):

    precision, recall, thresholds = precision_recall_curve(
        y_true,
        anomaly_scores
    )

    if len(thresholds) == 0:
        raise ValueError(
            "Unable to calculate a validation threshold."
        )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / (
            precision[:-1]
            + recall[:-1]
            + 1e-12
        )
    )

    best_index = int(np.argmax(f1_values))

    return (
        thresholds[best_index],
        f1_values[best_index]
    )


# =====================================================
# MODEL EVALUATION
# =====================================================

def evaluate_model(
    experiment_name,
    X_train,
    X_val,
    X_test,
    y_val,
    y_test
):

    print(f"\n========== {experiment_name} ==========")

    print("Training shape:", X_train.shape)
    print("Validation shape:", X_val.shape)
    print("Testing shape:", X_test.shape)

    # Train using benign training traffic only
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")

    model.fit(X_train)

    print("Training completed!")

    # Validation anomaly scores
    val_scores = -model.decision_function(
        X_val
    )

    # Select threshold using validation labels
    threshold, validation_f1 = select_best_threshold(
        y_val,
        val_scores
    )

    print("\nSelected threshold:", threshold)

    print(
        "Validation F1:",
        f"{validation_f1 * 100:.2f}%"
    )

    # Final test predictions
    test_scores = -model.decision_function(
        X_test
    )

    y_pred = (
        test_scores >= threshold
    ).astype(int)

    # Calculate metrics
    tn, fp, fn, tp = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    ).ravel()

    metrics = {
        "experiment": experiment_name,

        "features": X_train.shape[1],

        "threshold": threshold,

        "accuracy": accuracy_score(
            y_test,
            y_pred
        ),

        "precision": precision_score(
            y_test,
            y_pred,
            zero_division=0
        ),

        "recall": recall_score(
            y_test,
            y_pred,
            zero_division=0
        ),

        "f1": f1_score(
            y_test,
            y_pred,
            zero_division=0
        ),

        "balanced_accuracy": balanced_accuracy_score(
            y_test,
            y_pred
        ),

        "false_positive_rate": (
            fp / (fp + tn)
            if (fp + tn) > 0
            else 0
        ),

        "roc_auc": roc_auc_score(
            y_test,
            test_scores
        ),

        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp,
    }

    print("\n========== TEST RESULTS ==========")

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

    print(
        "ROC-AUC:",
        f"{metrics['roc_auc']:.4f}"
    )

    print("\nConfusion matrix:")

    print(
        np.array([
            [tn, fp],
            [fn, tp]
        ])
    )

    return metrics


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    print("\n========== FEATURE IMPROVEMENT EXPERIMENT ==========")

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

    print("Cleaned dataset:", df.shape)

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
    # STEP 3: TRAIN / VALIDATION / TEST SPLIT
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
    # STEP 4: SELECT BENIGN TRAINING DATA
    # -------------------------------------------------

    X_train_benign = X_train.loc[
        y_train == 0
    ]

    print(
        "\nBenign training records:",
        len(X_train_benign)
    )

    # -------------------------------------------------
    # STEP 5: AUTOMATIC PREPROCESSING
    # -------------------------------------------------

    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = to_dense(
        preprocessor.fit_transform(
            X_train_benign
        )
    )

    X_val_processed = to_dense(
        preprocessor.transform(X_val)
    )

    X_test_processed = to_dense(
        preprocessor.transform(X_test)
    )

    print("\nSelected original features:", X_train_processed.shape[1])

    # -------------------------------------------------
    # EXPERIMENT A: BASELINE
    # -------------------------------------------------

    baseline_result = evaluate_model(
        "EXPERIMENT A - BASELINE",
        X_train_processed,
        X_val_processed,
        X_test_processed,
        y_val,
        y_test
    )

    # -------------------------------------------------
    # EXPERIMENT B: LOG TRANSFORMATION
    # -------------------------------------------------

    X_train_log = signed_log_transform(
        X_train_processed
    )

    X_val_log = signed_log_transform(
        X_val_processed
    )

    X_test_log = signed_log_transform(
        X_test_processed
    )

    log_result = evaluate_model(
        "EXPERIMENT B - LOG TRANSFORMATION",
        X_train_log,
        X_val_log,
        X_test_log,
        y_val,
        y_test
    )

    # -------------------------------------------------
    # EXPERIMENT C: LOG + CORRELATION REDUCTION
    # -------------------------------------------------

    selected_indices, removed_indices = (
        select_uncorrelated_features(
            X_train_log,
            threshold=CORRELATION_THRESHOLD
        )
    )

    print("\n========== CORRELATION REDUCTION ==========")

    print("Original features:", X_train_log.shape[1])

    print("Retained features:", len(selected_indices))

    print("Removed features:", len(removed_indices))

    X_train_reduced = X_train_log[:, selected_indices]

    X_val_reduced = X_val_log[:, selected_indices]

    X_test_reduced = X_test_log[:, selected_indices]

    reduced_result = evaluate_model(
        "EXPERIMENT C - LOG + CORRELATION REDUCTION",
        X_train_reduced,
        X_val_reduced,
        X_test_reduced,
        y_val,
        y_test
    )

    # -------------------------------------------------
    # STEP 6: COMPARE ALL EXPERIMENTS
    # -------------------------------------------------

    results = pd.DataFrame([
        baseline_result,
        log_result,
        reduced_result
    ])

    print("\n========== FINAL EXPERIMENT COMPARISON ==========")

    columns = [
        "experiment",
        "features",
        "accuracy",
        "precision",
        "recall",
        "f1",
        "balanced_accuracy",
        "false_positive_rate",
        "roc_auc"
    ]

    print(
        results[columns].to_string(
            index=False
        )
    )

    # -------------------------------------------------
    # STEP 7: SAVE RESULTS
    # -------------------------------------------------

    output_file = (
        OUTPUT_DIR
        / "feature_improvement_comparison.csv"
    )

    results.to_csv(
        output_file,
        index=False
    )

    print("\nSaved comparison to:")
    print(output_file)

    print("\nFEATURE IMPROVEMENT EXPERIMENT COMPLETED!")


if __name__ == "__main__":
    main()
