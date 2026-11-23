
import numpy as np
import pandas as pd

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_curve

from src.preprocessor import clean_input, prepare_preprocessor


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
CORRELATION_THRESHOLD = 0.95


# --------------------------------------------------
# DATA PREPARATION
# --------------------------------------------------

def load_and_prepare_data():

    print("\n========== LOADING DATA ==========")

    df = pd.read_csv(DATASET_PATH, low_memory=False)
    df = clean_input(df)

    df = df.drop_duplicates()

    label_column = "Label"

    if label_column not in df.columns:
        raise ValueError("Label column not found.")

    df[label_column] = df[label_column].astype(str).str.strip()

    df = df[
        df[label_column].notna()
        & (df[label_column] != "")
        & (df[label_column].str.lower() != "label")
    ].copy()

    # Binary labels: Benign = 0, Attack = 1
    y = (
        df[label_column].str.lower() != "benign"
    ).astype(int)

    attack_names = df[label_column].copy()

    X = df.drop(columns=[label_column])

    print("Dataset shape:", df.shape)
    print("\nLabel distribution:")
    print(attack_names.value_counts())

    return X, y, attack_names


# --------------------------------------------------
# FEATURE TRANSFORMATION
# --------------------------------------------------

def signed_log_transform(data):

    return np.sign(data) * np.log1p(np.abs(data))


def select_uncorrelated_features(training_data):

    correlation_matrix = np.corrcoef(
        training_data,
        rowvar=False
    )

    correlation_matrix = np.nan_to_num(
        correlation_matrix,
        nan=0.0,
        posinf=0.0,
        neginf=0.0
    )

    selected_indices = []

    for current_index in range(training_data.shape[1]):

        keep_feature = True

        for selected_index in selected_indices:

            correlation = abs(
                correlation_matrix[
                    current_index,
                    selected_index
                ]
            )

            if correlation >= CORRELATION_THRESHOLD:
                keep_feature = False
                break

        if keep_feature:
            selected_indices.append(current_index)

    return selected_indices


# --------------------------------------------------
# THRESHOLD SELECTION
# --------------------------------------------------

def find_best_threshold(model, validation_data, validation_labels):

    scores = -model.decision_function(validation_data)

    precision, recall, thresholds = precision_recall_curve(
        validation_labels,
        scores
    )

    if len(thresholds) == 0:
        raise ValueError("Unable to calculate thresholds.")

    f1_scores = (
        2 * precision[:-1] * recall[:-1]
        / (precision[:-1] + recall[:-1] + 1e-10)
    )

    best_index = np.argmax(f1_scores)

    return thresholds[best_index], f1_scores[best_index]


# --------------------------------------------------
# MODEL EXPERIMENT
# --------------------------------------------------

def run_experiment(
    experiment_name,
    X_train,
    X_validation,
    X_test,
    y_validation,
    y_test,
    attack_names_test,
    feature_indices=None
):

    print(f"\n========== {experiment_name} ==========")

    if feature_indices is not None:

        X_train = X_train[:, feature_indices]
        X_validation = X_validation[:, feature_indices]
        X_test = X_test[:, feature_indices]

    print("Training features:", X_train.shape)
    print("Validation features:", X_validation.shape)
    print("Testing features:", X_test.shape)

    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")
    model.fit(X_train)
    print("Training completed!")

    threshold, validation_f1 = find_best_threshold(
        model,
        X_validation,
        y_validation
    )

    print(f"\nSelected threshold: {threshold:.8f}")
    print(f"Validation F1: {validation_f1 * 100:.2f}%")

    test_scores = -model.decision_function(X_test)

    predictions = (
        test_scores >= threshold
    ).astype(int)

    results = pd.DataFrame({
        "actual": y_test.to_numpy(),
        "predicted": predictions,
        "anomaly_score": test_scores,
        "attack_type": attack_names_test.to_numpy()
    })

    results["status"] = np.where(
        results["predicted"] == 1,
        "Suspicious",
        "Normal"
    )

    # Save detailed predictions
    safe_name = experiment_name.lower().replace(" ", "_").replace("+", "plus")

    prediction_path = OUTPUT_DIR / (
        f"{safe_name}_attack_predictions.csv"
    )

    results.to_csv(prediction_path, index=False)

    # --------------------------------------------------
    # ATTACK-WISE ANALYSIS
    # --------------------------------------------------

    attack_results = []

    for attack_name, group in results.groupby("attack_type"):

        total = len(group)

        detected = (
            group["predicted"] == 1
        ).sum()

        missed = (
            group["predicted"] == 0
        ).sum()

        detection_rate = (
            detected / total * 100
        )

        if attack_name.lower() == "benign":

            false_positive_rate = detection_rate

        else:

            false_positive_rate = np.nan

        attack_results.append({
            "experiment": experiment_name,
            "attack_type": attack_name,
            "total_records": total,
            "detected": detected,
            "missed": missed,
            "detection_rate_percent": detection_rate,
            "false_positive_rate_percent": false_positive_rate
        })

    attack_df = pd.DataFrame(attack_results)

    print("\n========== ATTACK-WISE RESULTS ==========")
    print(
        attack_df.to_string(
            index=False,
            formatters={
                "detection_rate_percent": "{:.2f}%".format,
                "false_positive_rate_percent": (
                    lambda x: (
                        f"{x:.2f}%"
                        if pd.notna(x)
                        else "-"
                    )
                )
            }
        )
    )

    attack_path = OUTPUT_DIR / (
        f"{safe_name}_attack_wise_summary.csv"
    )

    attack_df.to_csv(attack_path, index=False)

    return attack_df


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    X, y, attack_names = load_and_prepare_data()

    # Same 60/20/20 stratified split
    X_train, X_temp, y_train, y_temp, names_train, names_temp = (
        train_test_split(
            X,
            y,
            attack_names,
            test_size=0.40,
            stratify=y,
            random_state=RANDOM_STATE
        )
    )

    X_validation, X_test, y_validation, y_test, names_validation, names_test = (
        train_test_split(
            X_temp,
            y_temp,
            names_temp,
            test_size=0.50,
            stratify=y_temp,
            random_state=RANDOM_STATE
        )
    )

    print("\n========== DATA SPLIT ==========")
    print("Training:", len(X_train))
    print("Validation:", len(X_validation))
    print("Testing:", len(X_test))

    # Train only on benign traffic
    benign_training_mask = y_train == 0

    X_train_benign = X_train.loc[benign_training_mask]

    print("\nBenign training records:", len(X_train_benign))

    # Fit preprocessing using benign training data only
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    X_validation_processed = preprocessor.transform(
        X_validation
    )

    X_test_processed = preprocessor.transform(
        X_test
    )

    # Convert to dense arrays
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

    # Apply log transformation
    X_train_log = signed_log_transform(X_train_processed)
    X_validation_log = signed_log_transform(X_validation_processed)
    X_test_log = signed_log_transform(X_test_processed)

    # Experiment B: Log transformation
    results_b = run_experiment(
        experiment_name="Experiment B - Log Transformation",
        X_train=X_train_log,
        X_validation=X_validation_log,
        X_test=X_test_log,
        y_validation=y_validation,
        y_test=y_test,
        attack_names_test=names_test
    )

    # Experiment C: Log + correlation reduction
    selected_indices = select_uncorrelated_features(
        X_train_log
    )

    print("\n========== CORRELATION REDUCTION ==========")
    print("Original features:", X_train_log.shape[1])
    print("Retained features:", len(selected_indices))
    print("Removed features:", (
        X_train_log.shape[1] - len(selected_indices)
    ))

    results_c = run_experiment(
        experiment_name="Experiment C - Log + Correlation Reduction",
        X_train=X_train_log,
        X_validation=X_validation_log,
        X_test=X_test_log,
        y_validation=y_validation,
        y_test=y_test,
        attack_names_test=names_test,
        feature_indices=selected_indices
    )

    # Combine results
    comparison = pd.concat(
        [results_b, results_c],
        ignore_index=True
    )

    comparison_path = OUTPUT_DIR / (
        "improved_attack_wise_comparison.csv"
    )

    comparison.to_csv(comparison_path, index=False)

    print("\n========== FINAL COMPARISON ==========")
    print(comparison.to_string(index=False))

    print("\nSaved files:")
    print(OUTPUT_DIR / "experiment_b_-_log_transformation_attack_predictions.csv")
    print(OUTPUT_DIR / "experiment_b_-_log_transformation_attack_wise_summary.csv")
    print(OUTPUT_DIR / "experiment_c_-_log_plus_correlation_reduction_attack_predictions.csv")
    print(OUTPUT_DIR / "experiment_c_-_log_plus_correlation_reduction_attack_wise_summary.csv")
    print(comparison_path)

    print("\nATTACK-WISE ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
