
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    precision_recall_curve,
    balanced_accuracy_score,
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

EXPERIMENTS = {
    "A - Baseline": [],
    "B - Remove Dst Port": ["Dst Port"],
    "C - Remove Protocol": ["Protocol"],
    "D - Remove Both": ["Dst Port", "Protocol"],
}


# =====================================================
# DATA CONVERSION
# =====================================================

def to_dense(data):

    if hasattr(data, "toarray"):
        return data.toarray()

    return np.asarray(data)


# =====================================================
# SIGNED LOG TRANSFORMATION
# =====================================================

def signed_log_transform(data):

    return np.sign(data) * np.log1p(np.abs(data))


# =====================================================
# THRESHOLD SELECTION
# =====================================================

def select_best_threshold(y_true, anomaly_scores):

    precision, recall, thresholds = precision_recall_curve(
        y_true,
        anomaly_scores
    )

    if len(thresholds) == 0:
        raise ValueError("Unable to calculate validation threshold.")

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
# LOAD AND CLEAN DATASET
# =====================================================

def load_dataset():

    print("\n========== LOADING DATASET ==========")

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

    return df


# =====================================================
# CREATE ORIGINAL DATA SPLIT
# =====================================================

def create_data_split(df):

    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(
        columns=["Label"]
    )

    # Original 60/20/20 split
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

    print(
        "Benign training:",
        int((y_train == 0).sum())
    )

    return (
        X_train,
        X_val,
        X_test,
        y_train,
        y_val,
        y_test
    )


# =====================================================
# RUN ONE ABLATION EXPERIMENT
# =====================================================

def run_experiment(
    experiment_name,
    removed_features,
    X_train,
    X_val,
    X_test,
    y_train,
    y_val,
    y_test
):

    print("\n" + "=" * 65)
    print(experiment_name)
    print("=" * 65)

    print("Removed features:", removed_features or "None")

    # Preserve original test data for subgroup analysis
    original_test = X_test.copy()

    # Remove selected columns from model inputs only
    X_train_exp = X_train.drop(
        columns=removed_features,
        errors="raise"
    )

    X_val_exp = X_val.drop(
        columns=removed_features,
        errors="raise"
    )

    X_test_exp = X_test.drop(
        columns=removed_features,
        errors="raise"
    )

    # Train using benign records only
    X_train_benign = X_train_exp.loc[
        y_train == 0
    ]

    # Fit preprocessing on benign training data only
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = to_dense(
        preprocessor.fit_transform(
            X_train_benign
        )
    )

    X_val_processed = to_dense(
        preprocessor.transform(X_val_exp)
    )

    X_test_processed = to_dense(
        preprocessor.transform(X_test_exp)
    )

    # Signed log transformation
    X_train_log = signed_log_transform(
        X_train_processed
    )

    X_val_log = signed_log_transform(
        X_val_processed
    )

    X_test_log = signed_log_transform(
        X_test_processed
    )

    print("Model feature count:", X_train_log.shape[1])

    # Original Isolation Forest configuration
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    model.fit(X_train_log)

    # Validation scores and threshold
    val_scores = -model.decision_function(
        X_val_log
    )

    threshold, validation_f1 = select_best_threshold(
        y_val,
        val_scores
    )

    # Test scores and predictions
    test_scores = -model.decision_function(
        X_test_log
    )

    y_pred = (
        test_scores >= threshold
    ).astype(int)

    # Overall test metrics
    tn, fp, fn, tp = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y_test, y_pred)

    precision = precision_score(
        y_test,
        y_pred,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        y_pred,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        y_pred,
        zero_division=0
    )

    balanced_accuracy = balanced_accuracy_score(
        y_test,
        y_pred
    )

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    roc_auc = roc_auc_score(
        y_test,
        test_scores
    )

    # =================================================
    # PORT ZERO SUBGROUP ANALYSIS
    # =================================================

    benign_test_mask = (
        np.asarray(y_test) == 0
    )

    port_zero_mask = (
        pd.to_numeric(
            original_test["Dst Port"],
            errors="coerce"
        ).to_numpy() == 0
    )

    benign_port_zero_mask = (
        benign_test_mask & port_zero_mask
    )

    benign_non_port_zero_mask = (
        benign_test_mask & ~port_zero_mask
    )

    port_zero_count = int(
        benign_port_zero_mask.sum()
    )

    port_zero_fp = int(
        y_pred[benign_port_zero_mask].sum()
    )

    non_port_zero_count = int(
        benign_non_port_zero_mask.sum()
    )

    non_port_zero_fp = int(
        y_pred[benign_non_port_zero_mask].sum()
    )

    port_zero_fpr = (
        port_zero_fp / port_zero_count
        if port_zero_count > 0
        else 0
    )

    non_port_zero_fpr = (
        non_port_zero_fp / non_port_zero_count
        if non_port_zero_count > 0
        else 0
    )

    # Print results
    print("\nSelected threshold:", threshold)

    print(
        "Validation F1:",
        f"{validation_f1 * 100:.2f}%"
    )

    print("\n========== OVERALL TEST RESULTS ==========")

    print(f"Accuracy: {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall: {recall * 100:.2f}%")
    print(f"F1: {f1 * 100:.2f}%")
    print(f"Balanced accuracy: {balanced_accuracy * 100:.2f}%")
    print(f"False-positive rate: {false_positive_rate * 100:.2f}%")
    print(f"ROC-AUC: {roc_auc:.4f}")

    print("\nConfusion matrix:")
    print([[tn, fp], [fn, tp]])

    print("\n========== BENIGN SUBGROUP RESULTS ==========")

    print("Port-zero records:", port_zero_count)
    print("Port-zero false positives:", port_zero_fp)
    print(f"Port-zero FPR: {port_zero_fpr * 100:.2f}%")

    print("\nNon-port-zero records:", non_port_zero_count)
    print("Non-port-zero false positives:", non_port_zero_fp)
    print(f"Non-port-zero FPR: {non_port_zero_fpr * 100:.2f}%")

    return {
        "experiment": experiment_name,
        "removed_features": ", ".join(removed_features) or "None",
        "features": X_train_log.shape[1],
        "threshold": threshold,
        "validation_f1": validation_f1,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "balanced_accuracy": balanced_accuracy,
        "false_positive_rate": false_positive_rate,
        "roc_auc": roc_auc,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp,
        "port_zero_records": port_zero_count,
        "port_zero_false_positives": port_zero_fp,
        "port_zero_fpr": port_zero_fpr,
        "non_port_zero_records": non_port_zero_count,
        "non_port_zero_false_positives": non_port_zero_fp,
        "non_port_zero_fpr": non_port_zero_fpr,
    }


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Load dataset
    df = load_dataset()

    # Create one common split for all experiments
    (
        X_train,
        X_val,
        X_test,
        y_train,
        y_val,
        y_test
    ) = create_data_split(df)

    results = []

    # Run all four experiments
    for experiment_name, removed_features in EXPERIMENTS.items():

        result = run_experiment(
            experiment_name,
            removed_features,
            X_train,
            X_val,
            X_test,
            y_train,
            y_val,
            y_test
        )

        results.append(result)

    # Create comparison table
    results_df = pd.DataFrame(results)

    print("\n" + "=" * 80)
    print("FINAL FEATURE ABLATION COMPARISON")
    print("=" * 80)

    comparison_columns = [
        "experiment",
        "features",
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "roc_auc",
        "port_zero_fpr",
        "non_port_zero_fpr",
    ]

    print(
        results_df[comparison_columns].to_string(
            index=False
        )
    )

    # Save results
    output_file = (
        OUTPUT_DIR
        / "port_protocol_ablation_comparison.csv"
    )

    results_df.to_csv(
        output_file,
        index=False
    )

    print("\nResults saved to:")
    print(output_file)

    print("\nPORT AND PROTOCOL ABLATION COMPLETED!")


if __name__ == "__main__":
    main()
