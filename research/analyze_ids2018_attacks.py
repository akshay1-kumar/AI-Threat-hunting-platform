
from pathlib import Path

import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    precision_recall_curve,
)
from sklearn.model_selection import train_test_split

from src.preprocessor import clean_input, prepare_preprocessor


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATA_FILE = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
    / "Wednesday-14-02_sample_100k.csv"
)

RANDOM_STATE = 42


def main():

    print("\n========== ATTACK-WISE ANALYSIS ==========")

    # 1. Load and clean dataset
    df = pd.read_csv(DATA_FILE, low_memory=False)

    df = clean_input(df)
    df = df.drop_duplicates().copy()

    df["Label"] = df["Label"].astype("string").str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"].str.lower() != "label")
        & (df["Label"] != "")
    ].copy()

    # Preserve original attack names for analysis
    original_labels = df["Label"].copy()

    # Binary labels: benign = 0, attack = 1
    y = (
        original_labels
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    # 2. Split into training, validation and testing
    X_train, X_temp, y_train, y_temp, labels_train, labels_temp = (
        train_test_split(
            X,
            y,
            original_labels,
            test_size=0.40,
            random_state=RANDOM_STATE,
            stratify=y
        )
    )

    X_val, X_test, y_val, y_test, labels_val, labels_test = (
        train_test_split(
            X_temp,
            y_temp,
            labels_temp,
            test_size=0.50,
            random_state=RANDOM_STATE,
            stratify=y_temp
        )
    )

    print("\n========== DATA SPLIT ==========")
    print("Training:", len(X_train))
    print("Validation:", len(X_val))
    print("Testing:", len(X_test))

    # 3. Train only on benign training traffic
    X_train_benign = X_train.loc[y_train == 0]

    print("\nBenign training records:", len(X_train_benign))

    # 4. Automatic preprocessing
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    X_val_processed = preprocessor.transform(X_val)
    X_test_processed = preprocessor.transform(X_test)

    # 5. Train Isolation Forest
    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")
    model.fit(X_train_processed)

    # 6. Select threshold using validation data
    val_scores = -model.decision_function(
        X_val_processed
    )

    precision, recall, thresholds = precision_recall_curve(
        y_val,
        val_scores
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / (precision[:-1] + recall[:-1] + 1e-12)
    )

    best_index = f1_values.argmax()
    best_threshold = thresholds[best_index]

    print("\nSelected threshold:", best_threshold)
    print("Validation F1:", f"{f1_values[best_index] * 100:.2f}%")

    # 7. Predict test records
    test_scores = -model.decision_function(
        X_test_processed
    )

    y_pred = (test_scores >= best_threshold).astype(int)

    results = pd.DataFrame({
        "actual_label": labels_test.to_numpy(),
        "actual_binary": y_test.to_numpy(),
        "predicted_binary": y_pred,
        "anomaly_score": test_scores,
    })

    results["prediction"] = results[
        "predicted_binary"
    ].map({
        0: "Normal",
        1: "Suspicious"
    })

    # 8. Overall evaluation
    print("\n========== OVERALL PERFORMANCE ==========")

    print(
        "Accuracy:",
        f"{accuracy_score(y_test, y_pred) * 100:.2f}%"
    )

    print(
        "Precision:",
        f"{precision_score(y_test, y_pred, zero_division=0) * 100:.2f}%"
    )

    print(
        "Recall:",
        f"{recall_score(y_test, y_pred, zero_division=0) * 100:.2f}%"
    )

    print(
        "F1:",
        f"{f1_score(y_test, y_pred, zero_division=0) * 100:.2f}%"
    )

    print("\nOverall confusion matrix:")
    print(confusion_matrix(y_test, y_pred))

    # 9. Attack-wise detection
    print("\n========== ATTACK-WISE DETECTION ==========")

    attack_names = sorted(
        results.loc[
            results["actual_binary"] == 1,
            "actual_label"
        ].unique()
    )

    for attack in attack_names:

        attack_rows = results[
            results["actual_label"] == attack
        ]

        detected = (
            attack_rows["predicted_binary"] == 1
        ).sum()

        missed = (
            attack_rows["predicted_binary"] == 0
        ).sum()

        total = len(attack_rows)

        attack_recall = detected / total if total else 0

        print(f"\nAttack: {attack}")
        print("Total records:", total)
        print("Detected:", int(detected))
        print("Missed:", int(missed))
        print("Detection rate:", f"{attack_recall * 100:.2f}%")

    # 10. Benign false-positive analysis
    print("\n========== BENIGN FALSE POSITIVES ==========")

    benign_rows = results[
        results["actual_label"].str.lower() == "benign"
    ]

    false_positives = benign_rows[
        benign_rows["predicted_binary"] == 1
    ]

    true_negatives = benign_rows[
        benign_rows["predicted_binary"] == 0
    ]

    print("Total benign records:", len(benign_rows))
    print("False positives:", len(false_positives))
    print("Correctly classified benign:", len(true_negatives))

    false_positive_rate = (
        len(false_positives) / len(benign_rows)
        if len(benign_rows) else 0
    )

    print(
        "False-positive rate:",
        f"{false_positive_rate * 100:.2f}%"
    )

    # 11. Save detailed predictions
    output_dir = PROJECT_ROOT / "results" / "CIC-IDS2018"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "attack_wise_predictions.csv"

    results.to_csv(output_file, index=False)

    print("\nSaved predictions to:")
    print(output_file)

    print("\nATTACK-WISE ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
