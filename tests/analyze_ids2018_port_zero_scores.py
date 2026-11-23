
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_curve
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
# LOAD AND CLEAN DATA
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

    print("Cleaned dataset shape:", df.shape)

    return df


# =====================================================
# REPRODUCE ORIGINAL EXPERIMENT B
# =====================================================

def reproduce_experiment_b(df):

    print("\n========== REPRODUCING EXPERIMENT B ==========")

    # Separate features and labels
    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(
        columns=["Label"]
    )

    # Original 60/20/20 stratified split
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

    print("Training records:", len(X_train))
    print("Validation records:", len(X_val))
    print("Testing records:", len(X_test))

    # Select benign training traffic only
    X_train_benign = X_train.loc[
        y_train == 0
    ]

    print(
        "Benign training records:",
        len(X_train_benign)
    )

    # Original preprocessing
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

    print(
        "Selected features:",
        X_train_processed.shape[1]
    )

    # Original Experiment B signed log transformation
    X_train_log = signed_log_transform(
        X_train_processed
    )

    X_val_log = signed_log_transform(
        X_val_processed
    )

    X_test_log = signed_log_transform(
        X_test_processed
    )

    # Original Isolation Forest configuration
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")

    model.fit(X_train_log)

    print("Training completed!")

    # Calculate anomaly scores
    train_scores = -model.decision_function(
        X_train_log
    )

    val_scores = -model.decision_function(
        X_val_log
    )

    test_scores = -model.decision_function(
        X_test_log
    )

    # Select threshold using validation data only
    threshold, validation_f1 = select_best_threshold(
        y_val,
        val_scores
    )

    print("\nSelected threshold:", threshold)

    print(
        "Validation F1:",
        f"{validation_f1 * 100:.2f}%"
    )

    return {
        "model": model,
        "threshold": threshold,
        "X_train_benign": X_train_benign,
        "X_val": X_val,
        "X_test": X_test,
        "y_val": y_val,
        "y_test": y_test,
        "train_scores": train_scores,
        "val_scores": val_scores,
        "test_scores": test_scores,
    }


# =====================================================
# PORT ZERO SCORE ANALYSIS
# =====================================================

def analyze_port_zero(
    split_name,
    split_X,
    scores,
    threshold
):

    print(f"\n========== {split_name} ==========")

    # Find records with destination port zero
    port_zero_mask = (
        pd.to_numeric(
            split_X["Dst Port"],
            errors="coerce"
        ) == 0
    )

    port_zero_data = split_X.loc[
        port_zero_mask
    ].copy()

    selected_scores = np.asarray(scores)[
        port_zero_mask.to_numpy()
    ]

    record_count = len(port_zero_data)

    print("Port-zero records:", record_count)

    if record_count == 0:
        print("No port-zero records found.")
        return None

    # Predict using the existing threshold
    predictions = (
        selected_scores >= threshold
    ).astype(int)

    normal_count = int(
        (predictions == 0).sum()
    )

    suspicious_count = int(
        (predictions == 1).sum()
    )

    false_positive_percentage = (
        suspicious_count / record_count
    ) * 100

    print("Classified Normal:", normal_count)

    print("Classified Suspicious:", suspicious_count)

    print(
        "Suspicious percentage:",
        f"{false_positive_percentage:.2f}%"
    )

    print(
        "Mean anomaly score:",
        np.mean(selected_scores)
    )

    print(
        "Median anomaly score:",
        np.median(selected_scores)
    )

    print(
        "Minimum anomaly score:",
        np.min(selected_scores)
    )

    print(
        "Maximum anomaly score:",
        np.max(selected_scores)
    )

    # Save individual record results
    results = pd.DataFrame({
        "split": split_name,
        "original_index": port_zero_data.index,
        "anomaly_score": selected_scores,
        "prediction": predictions,
        "status": np.where(
            predictions == 1,
            "Suspicious",
            "Normal"
        ),
        "threshold": threshold
    })

    return results


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Step 1: Load dataset
    df = load_dataset()

    # Step 2: Reproduce Experiment B
    experiment = reproduce_experiment_b(df)

    threshold = experiment["threshold"]

    # Step 3: Analyze each split
    all_results = []

    # Training: use only the benign records used for fitting
    train_result = analyze_port_zero(
        "Training",
        experiment["X_train_benign"],
        experiment["train_scores"],
        threshold
    )

    if train_result is not None:
        all_results.append(train_result)

    # Validation: all records, including benign port-zero records
    validation_result = analyze_port_zero(
        "Validation",
        experiment["X_val"],
        experiment["val_scores"],
        threshold
    )

    if validation_result is not None:
        all_results.append(validation_result)

    # Testing: all records, including benign port-zero records
    testing_result = analyze_port_zero(
        "Testing",
        experiment["X_test"],
        experiment["test_scores"],
        threshold
    )

    if testing_result is not None:
        all_results.append(testing_result)

    # Step 4: Save results
    if all_results:

        final_results = pd.concat(
            all_results,
            ignore_index=True
        )

        output_file = (
            OUTPUT_DIR
            / "port_zero_anomaly_scores.csv"
        )

        final_results.to_csv(
            output_file,
            index=False
        )

        print("\nSaved detailed results:")
        print(output_file)

    print(
        "\nPORT ZERO ANOMALY SCORE ANALYSIS COMPLETED!"
    )


if __name__ == "__main__":
    main()
