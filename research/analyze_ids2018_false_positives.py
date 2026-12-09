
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


# --------------------------------------------------
# LOAD DATA
# --------------------------------------------------

def load_data():

    df = pd.read_csv(DATASET_PATH, low_memory=False)
    df = clean_input(df)

    df = df.drop_duplicates()

    df["Label"] = df["Label"].astype(str).str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"] != "")
        & (df["Label"].str.lower() != "label")
    ].copy()

    attack_names = df["Label"].copy()

    y = (
        attack_names.str.lower() != "benign"
    ).astype(int)

    X = df.drop(columns=["Label"])

    return X, y, attack_names


# --------------------------------------------------
# TRANSFORMATION
# --------------------------------------------------

def signed_log_transform(data):

    return np.sign(data) * np.log1p(np.abs(data))


# --------------------------------------------------
# THRESHOLD SELECTION
# --------------------------------------------------

def find_best_threshold(model, X_validation, y_validation):

    scores = -model.decision_function(X_validation)

    precision, recall, thresholds = precision_recall_curve(
        y_validation,
        scores
    )

    f1_scores = (
        2 * precision[:-1] * recall[:-1]
        / (precision[:-1] + recall[:-1] + 1e-10)
    )

    best_index = np.argmax(f1_scores)

    return thresholds[best_index]


# --------------------------------------------------
# FEATURE COMPARISON
# --------------------------------------------------

def compare_features(false_positives, true_negatives):

    numeric_columns = false_positives.select_dtypes(
        include=np.number
    ).columns

    comparison = []

    for column in numeric_columns:

        fp_values = false_positives[column].replace(
            [np.inf, -np.inf], np.nan
        ).dropna()

        tn_values = true_negatives[column].replace(
            [np.inf, -np.inf], np.nan
        ).dropna()

        if len(fp_values) == 0 or len(tn_values) == 0:
            continue

        fp_median = fp_values.median()
        tn_median = tn_values.median()

        fp_mean = fp_values.mean()
        tn_mean = tn_values.mean()

        fp_std = fp_values.std()
        tn_std = tn_values.std()

        pooled_std = np.sqrt(
            (fp_std ** 2 + tn_std ** 2) / 2
        )

        effect_size = (
            (fp_mean - tn_mean) / pooled_std
            if pooled_std > 0
            else 0
        )

        comparison.append({
            "feature": column,
            "false_positive_median": fp_median,
            "true_negative_median": tn_median,
            "false_positive_mean": fp_mean,
            "true_negative_mean": tn_mean,
            "false_positive_zero_percent": (
                fp_values.eq(0).mean() * 100
            ),
            "true_negative_zero_percent": (
                tn_values.eq(0).mean() * 100
            ),
            "mean_difference_effect_size": effect_size
        })

    result = pd.DataFrame(comparison)

    result["absolute_effect_size"] = (
        result["mean_difference_effect_size"].abs()
    )

    result = result.sort_values(
        "absolute_effect_size",
        ascending=False
    )

    return result


# --------------------------------------------------
# MAIN ANALYSIS
# --------------------------------------------------

def main():

    print("\n========== FALSE-POSITIVE ANALYSIS ==========")

    X, y, attack_names = load_data()

    print("Dataset shape:", X.shape)

    # Preserve original row indexes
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

    print("\nTraining:", len(X_train))
    print("Validation:", len(X_validation))
    print("Testing:", len(X_test))

    # Train only on benign traffic
    X_train_benign = X_train[y_train == 0]

    # Prepare and fit preprocessing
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

    # Log transformation
    X_train_log = signed_log_transform(X_train_processed)

    X_validation_log = signed_log_transform(
        X_validation_processed
    )

    X_test_log = signed_log_transform(
        X_test_processed
    )

    # Train model
    print("\nTraining Isolation Forest...")

    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    model.fit(X_train_log)

    print("Training completed!")

    # Select threshold using validation data
    threshold = find_best_threshold(
        model,
        X_validation_log,
        y_validation
    )

    print(f"\nSelected threshold: {threshold:.8f}")

    # Predict test data
    anomaly_scores = -model.decision_function(
        X_test_log
    )

    predictions = (
        anomaly_scores >= threshold
    ).astype(int)

    # --------------------------------------------------
    # BUILD PREDICTION TABLE
    # --------------------------------------------------

    prediction_results = pd.DataFrame(
        {
            "actual": y_test.to_numpy(),
            "predicted": predictions,
            "anomaly_score": anomaly_scores,
            "attack_type": names_test.to_numpy()
        },
        index=X_test.index
    )

    # False positive: actual benign, predicted suspicious
    false_positive_indices = prediction_results.index[
        (prediction_results["actual"] == 0)
        & (prediction_results["predicted"] == 1)
    ]

    # True negative: actual benign, predicted normal
    true_negative_indices = prediction_results.index[
        (prediction_results["actual"] == 0)
        & (prediction_results["predicted"] == 0)
    ]

    false_positives = X_test.loc[
        false_positive_indices
    ].copy()

    true_negatives = X_test.loc[
        true_negative_indices
    ].copy()

    false_positives["anomaly_score"] = (
        prediction_results.loc[
            false_positive_indices,
            "anomaly_score"
        ]
    )

    true_negatives["anomaly_score"] = (
        prediction_results.loc[
            true_negative_indices,
            "anomaly_score"
        ]
    )

    # --------------------------------------------------
    # RESULTS
    # --------------------------------------------------

    print("\n========== FALSE-POSITIVE SUMMARY ==========")

    print("False positives:", len(false_positives))
    print("Correctly identified benign:", len(true_negatives))

    print("\nFalse-positive anomaly score statistics:")

    print(
        false_positives["anomaly_score"].describe()
    )

    print("\nCorrect benign anomaly score statistics:")

    print(
        true_negatives["anomaly_score"].describe()
    )

    # Save false-positive records
    fp_path = OUTPUT_DIR / "false_positive_records.csv"

    false_positives.to_csv(fp_path, index=True)

    # Save correctly identified benign records
    tn_path = OUTPUT_DIR / "true_negative_records.csv"

    true_negatives.to_csv(tn_path, index=True)

    # --------------------------------------------------
    # FEATURE ANALYSIS
    # --------------------------------------------------

    print("\n========== FEATURE COMPARISON ==========")

    comparison = compare_features(
        false_positives,
        true_negatives
    )

    print("\nTop 15 features with the largest mean differences:")

    print(
        comparison.head(15).to_string(
            index=False
        )
    )

    comparison_path = OUTPUT_DIR / (
        "false_positive_feature_comparison.csv"
    )

    comparison.to_csv(
        comparison_path,
        index=False
    )

    print("\n========== FILES SAVED ==========")

    print(fp_path)
    print(tn_path)
    print(comparison_path)

    print("\nFALSE-POSITIVE ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
