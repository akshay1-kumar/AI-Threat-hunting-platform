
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
# REPRODUCE EXPERIMENT B
# =====================================================

def train_experiment_b(df):

    print("\n========== REPRODUCING EXPERIMENT B ==========")

    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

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

    print("Training records:", len(X_train))
    print("Validation records:", len(X_val))
    print("Testing records:", len(X_test))

    # Train only on benign training records
    X_train_benign = X_train.loc[y_train == 0]

    print("Benign training records:", len(X_train_benign))

    # Original preprocessing
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = to_dense(
        preprocessor.fit_transform(X_train_benign)
    )

    X_val_processed = to_dense(
        preprocessor.transform(X_val)
    )

    X_test_processed = to_dense(
        preprocessor.transform(X_test)
    )

    # Original signed log transformation
    X_train_log = signed_log_transform(X_train_processed)
    X_val_log = signed_log_transform(X_val_processed)
    X_test_log = signed_log_transform(X_test_processed)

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

    # Anomaly scores
    train_scores = -model.decision_function(X_train_log)
    val_scores = -model.decision_function(X_val_log)
    test_scores = -model.decision_function(X_test_log)

    # Threshold selected only from validation data
    threshold, validation_f1 = select_best_threshold(
        y_val,
        val_scores
    )

    print("\nSelected threshold:", threshold)
    print("Validation F1:", f"{validation_f1 * 100:.2f}%")

    return {
        "threshold": threshold,
        "X_train": X_train_benign,
        "X_val": X_val,
        "X_test": X_test,
        "y_val": y_val,
        "y_test": y_test,
        "train_scores": train_scores,
        "val_scores": val_scores,
        "test_scores": test_scores
    }


# =====================================================
# COMPARE BENIGN TRAFFIC GROUPS
# =====================================================

def analyze_benign_groups(
    split_name,
    split_X,
    split_y,
    scores,
    threshold
):

    # Keep only benign records
    benign_mask = np.asarray(split_y == 0)

    benign_X = split_X.loc[benign_mask].copy()

    benign_scores = np.asarray(scores)[benign_mask]

    if benign_X.empty:
        print(f"No benign records found in {split_name}.")
        return None, None

    # Identify destination port zero
    port_zero_mask = (
        pd.to_numeric(
            benign_X["Dst Port"],
            errors="coerce"
        ).fillna(-1).to_numpy() == 0
    )

    # Group 1: Port-zero benign traffic
    # Group 2: Non-port-zero benign traffic
    groups = {
        "Port Zero": port_zero_mask,
        "Non-Port Zero": ~port_zero_mask
    }

    print(f"\n========== {split_name} ==========")

    summary_rows = []
    detail_frames = []

    for group_name, mask in groups.items():

        group_scores = benign_scores[mask]

        count = len(group_scores)

        if count == 0:
            continue

        predictions = (
            group_scores >= threshold
        ).astype(int)

        suspicious_count = int(predictions.sum())
        normal_count = count - suspicious_count

        suspicious_rate = (
            suspicious_count / count
        ) * 100

        print(f"\n--- {group_name} ---")
        print("Records:", count)
        print("Classified Normal:", normal_count)
        print("Classified Suspicious:", suspicious_count)

        print(
            "Suspicious rate:",
            f"{suspicious_rate:.2f}%"
        )

        print("Mean score:", group_scores.mean())
        print("Median score:", np.median(group_scores))
        print("Standard deviation:", np.std(group_scores))
        print("Minimum score:", group_scores.min())
        print("Maximum score:", group_scores.max())

        summary_rows.append({
            "split": split_name,
            "group": group_name,
            "records": count,
            "normal": normal_count,
            "suspicious": suspicious_count,
            "suspicious_percentage": suspicious_rate,
            "mean_score": group_scores.mean(),
            "median_score": np.median(group_scores),
            "std_score": np.std(group_scores),
            "min_score": group_scores.min(),
            "max_score": group_scores.max(),
            "threshold": threshold
        })

        group_indices = benign_X.index[mask]

        detail_frames.append(
            pd.DataFrame({
                "split": split_name,
                "group": group_name,
                "original_index": group_indices,
                "anomaly_score": group_scores,
                "prediction": predictions,
                "status": np.where(
                    predictions == 1,
                    "Suspicious",
                    "Normal"
                )
            })
        )

    return summary_rows, detail_frames


# =====================================================
# MAIN FUNCTION
# =====================================================

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Load data
    df = load_dataset()

    # Train original Experiment B
    experiment = train_experiment_b(df)

    threshold = experiment["threshold"]

    all_summary = []
    all_details = []

    # Analyze training, validation and testing
    split_data = [
        (
            "Training",
            experiment["X_train"],
            pd.Series(
                0,
                index=experiment["X_train"].index
            ),
            experiment["train_scores"]
        ),
        (
            "Validation",
            experiment["X_val"],
            experiment["y_val"],
            experiment["val_scores"]
        ),
        (
            "Testing",
            experiment["X_test"],
            experiment["y_test"],
            experiment["test_scores"]
        )
    ]

    for split_name, split_X, split_y, scores in split_data:

        summary, details = analyze_benign_groups(
            split_name,
            split_X,
            split_y,
            scores,
            threshold
        )

        if summary:
            all_summary.extend(summary)

        if details:
            all_details.extend(details)

    # Save summary
    if all_summary:

        summary_df = pd.DataFrame(all_summary)

        summary_file = (
            OUTPUT_DIR
            / "benign_port_zero_score_comparison.csv"
        )

        summary_df.to_csv(
            summary_file,
            index=False
        )

        print("\n========== FINAL COMPARISON ==========")
        print(
            summary_df[
                [
                    "split",
                    "group",
                    "records",
                    "suspicious_percentage",
                    "mean_score",
                    "median_score"
                ]
            ].to_string(index=False)
        )

        print("\nSummary saved:", summary_file)

    # Save individual record scores
    if all_details:

        details_df = pd.concat(
            all_details,
            ignore_index=True
        )

        details_file = (
            OUTPUT_DIR
            / "benign_port_zero_score_details.csv"
        )

        details_df.to_csv(
            details_file,
            index=False
        )

        print("Detailed records saved:", details_file)

    print("\nBENIGN SCORE GROUP COMPARISON COMPLETED!")


if __name__ == "__main__":
    main()
