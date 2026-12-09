
import numpy as np
import pandas as pd

from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    precision_recall_curve,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    roc_auc_score,
    confusion_matrix
)

from src.preprocessor import (
    clean_input,
    prepare_preprocessor
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

DATASET_PATH = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

OUTPUT_DIR = Path("results/CIC-IDS2018")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42
N_ESTIMATORS = 200


# --------------------------------------------------
# FEATURE GROUPS
# --------------------------------------------------

def get_feature_groups(columns):

    columns = list(columns)

    flow_timing = [
        col for col in columns
        if col == "Flow Duration"
        or col.startswith("Flow IAT ")
    ]

    forward_timing = [
        col for col in columns
        if col.startswith("Fwd IAT ")
    ]

    idle_timing = [
        col for col in columns
        if col.startswith("Idle ")
    ]

    return {
        "A - Baseline": [],

        "B - Remove Flow Timing": flow_timing,

        "C - Remove Forward Timing": forward_timing,

        "D - Remove Idle Timing": idle_timing
    }


# --------------------------------------------------
# LOAD DATA
# --------------------------------------------------

def load_data():

    print("\n========== LOADING DATA ==========")

    df = pd.read_csv(
        DATASET_PATH,
        low_memory=False
    )

    df = clean_input(df)

    df = df.drop_duplicates()

    if "Label" not in df.columns:
        raise ValueError("Label column not found.")

    df["Label"] = df["Label"].astype(str).str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"] != "")
        & (df["Label"].str.lower() != "label")
    ].copy()

    y = (
        df["Label"].str.lower() != "benign"
    ).astype(int)

    X = df.drop(columns=["Label"])

    print("Dataset shape:", df.shape)
    print("Features:", len(X.columns))

    return X, y


# --------------------------------------------------
# TRANSFORMATION
# --------------------------------------------------

def signed_log_transform(data):

    return np.sign(data) * np.log1p(np.abs(data))


# --------------------------------------------------
# THRESHOLD SELECTION
# --------------------------------------------------

def find_best_threshold(model, X_validation, y_validation):

    scores = -model.decision_function(
        X_validation
    )

    precision, recall, thresholds = precision_recall_curve(
        y_validation,
        scores
    )

    f1_scores = (
        2 * precision[:-1] * recall[:-1]
        / (
            precision[:-1]
            + recall[:-1]
            + 1e-10
        )
    )

    best_index = np.argmax(f1_scores)

    return thresholds[best_index], f1_scores[best_index]


# --------------------------------------------------
# RUN ONE EXPERIMENT
# --------------------------------------------------

def run_experiment(
    experiment_name,
    excluded_features,
    X_train,
    X_validation,
    X_test,
    y_train,
    y_validation,
    y_test
):

    print(f"\n========== {experiment_name} ==========")

    # Remove selected features
    if excluded_features:

        X_train_exp = X_train.drop(
            columns=excluded_features
        )

        X_validation_exp = X_validation.drop(
            columns=excluded_features
        )

        X_test_exp = X_test.drop(
            columns=excluded_features
        )

    else:

        X_train_exp = X_train.copy()
        X_validation_exp = X_validation.copy()
        X_test_exp = X_test.copy()

    print("Excluded features:", len(excluded_features))
    print("Remaining raw features:", len(X_train_exp.columns))

    # Train only on benign traffic
    X_train_benign = X_train_exp[
        y_train == 0
    ]

    # Prepare preprocessing independently for each experiment
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    X_validation_processed = preprocessor.transform(
        X_validation_exp
    )

    X_test_processed = preprocessor.transform(
        X_test_exp
    )

    # Convert to dense numerical arrays
    X_train_processed = np.asarray(
        X_train_processed,
        dtype=np.float64
    )

    X_validation_processed = np.asarray(
        X_validation_processed,
        dtype=np.float64
    )

    X_test_processed = np.asarray(
        X_test_processed,
        dtype=np.float64
    )

    # Apply signed log transformation
    X_train_log = signed_log_transform(
        X_train_processed
    )

    X_validation_log = signed_log_transform(
        X_validation_processed
    )

    X_test_log = signed_log_transform(
        X_test_processed
    )

    print("Processed features:", X_train_log.shape[1])
    print("Training benign records:", len(X_train_log))

    # Train Isolation Forest
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("Training Isolation Forest...")

    model.fit(X_train_log)

    print("Training completed!")

    # Select threshold using validation only
    threshold, validation_f1 = find_best_threshold(
        model,
        X_validation_log,
        y_validation
    )

    print(f"Threshold: {threshold:.8f}")
    print(f"Validation F1: {validation_f1 * 100:.2f}%")

    # Test predictions
    anomaly_scores = -model.decision_function(
        X_test_log
    )

    predictions = (
        anomaly_scores >= threshold
    ).astype(int)

    # Metrics
    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    metrics = {
        "experiment": experiment_name,
        "raw_features_removed": len(excluded_features),
        "processed_features": X_train_log.shape[1],
        "threshold": threshold,
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(
            y_test, predictions, zero_division=0
        ),
        "recall": recall_score(
            y_test, predictions, zero_division=0
        ),
        "f1": f1_score(
            y_test, predictions, zero_division=0
        ),
        "balanced_accuracy": balanced_accuracy_score(
            y_test, predictions
        ),
        "false_positive_rate": false_positive_rate,
        "roc_auc": roc_auc_score(
            y_test, anomaly_scores
        ),
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp
    }

    print("\nTEST RESULTS")

    for key, value in metrics.items():

        if isinstance(value, (float, np.floating)):
            print(f"{key}: {value:.4f}")

        else:
            print(f"{key}: {value}")

    return metrics


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    X, y = load_data()

    # Same 60/20/20 split
    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.40,
        stratify=y,
        random_state=RANDOM_STATE
    )

    X_validation, X_test, y_validation, y_test = (
        train_test_split(
            X_temp,
            y_temp,
            test_size=0.50,
            stratify=y_temp,
            random_state=RANDOM_STATE
        )
    )

    print("\n========== DATA SPLIT ==========")

    print("Training:", len(X_train))
    print("Validation:", len(X_validation))
    print("Testing:", len(X_test))

    print(
        "Benign training records:",
        (y_train == 0).sum()
    )

    # Identify feature groups
    feature_groups = get_feature_groups(
        X_train.columns
    )

    results = []

    feature_audit = []

    for experiment_name, excluded_features in feature_groups.items():

        print("\n----------------------------------------")
        print(experiment_name)

        for feature in excluded_features:
            feature_audit.append({
                "experiment": experiment_name,
                "excluded_feature": feature
            })

        metrics = run_experiment(
            experiment_name=experiment_name,
            excluded_features=excluded_features,
            X_train=X_train,
            X_validation=X_validation,
            X_test=X_test,
            y_train=y_train,
            y_validation=y_validation,
            y_test=y_test
        )

        results.append(metrics)

    # Save comparison
    comparison = pd.DataFrame(results)

    comparison_path = OUTPUT_DIR / (
        "feature_ablation_comparison.csv"
    )

    comparison.to_csv(
        comparison_path,
        index=False
    )

    # Save feature exclusion audit
    audit_path = OUTPUT_DIR / (
        "feature_ablation_audit.csv"
    )

    pd.DataFrame(feature_audit).to_csv(
        audit_path,
        index=False
    )

    print("\n========== FINAL COMPARISON ==========")

    display_columns = [
        "experiment",
        "processed_features",
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "roc_auc"
    ]

    print(
        comparison[display_columns].to_string(
            index=False,
            float_format=lambda value: f"{value:.4f}"
        )
    )

    print("\nSaved comparison:", comparison_path)
    print("Saved feature audit:", audit_path)

    print("\nFEATURE ABLATION EXPERIMENT COMPLETED!")


if __name__ == "__main__":
    main()
