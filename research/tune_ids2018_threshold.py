
from pathlib import Path

import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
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

    print("\n========== CIC-IDS2018 THRESHOLD TUNING ==========")

    # 1. Load and clean data
    df = pd.read_csv(DATA_FILE, low_memory=False)

    df = clean_input(df)
    df = df.drop_duplicates().copy()

    df["Label"] = df["Label"].astype("string").str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"].str.lower() != "label")
        & (df["Label"] != "")
    ].copy()

    # 2. Separate features and labels
    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    # 3. Split into training (60%) and temporary (40%)
    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.40,
        random_state=RANDOM_STATE,
        stratify=y
    )

    # 4. Split temporary data into validation (20%) and test (20%)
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

    # 5. Train using benign training traffic only
    X_train_benign = X_train.loc[y_train == 0]

    print(
        "\nBenign training records:",
        len(X_train_benign)
    )

    # 6. Prepare automatic preprocessing
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    # Fit only on benign training data
    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    X_val_processed = preprocessor.transform(X_val)
    X_test_processed = preprocessor.transform(X_test)

    print("\nSelected features:", len(report["selected_columns"]))
    print("Training shape:", X_train_processed.shape)
    print("Validation shape:", X_val_processed.shape)
    print("Testing shape:", X_test_processed.shape)

    # 7. Train Isolation Forest
    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")

    model.fit(X_train_processed)

    print("Training completed!")

    # 8. Calculate validation anomaly scores
    # Higher score means more anomalous
    val_scores = -model.decision_function(
        X_val_processed
    )

    # 9. Select threshold using validation data only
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
    best_val_f1 = f1_values[best_index]

    print("\n========== VALIDATION THRESHOLD ==========")

    print("Selected threshold:", best_threshold)
    print("Validation F1:", f"{best_val_f1 * 100:.2f}%")

    # 10. Evaluate on untouched test data
    test_scores = -model.decision_function(
        X_test_processed
    )

    y_pred = (
        test_scores >= best_threshold
    ).astype(int)

    print("\n========== FINAL TEST RESULTS ==========")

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
        "F1 Score:",
        f"{f1_score(y_test, y_pred, zero_division=0) * 100:.2f}%"
    )

    print(
        "Balanced Accuracy:",
        f"{balanced_accuracy_score(y_test, y_pred) * 100:.2f}%"
    )

    print(
        "ROC-AUC:",
        f"{roc_auc_score(y_test, test_scores):.4f}"
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            y_pred,
            target_names=["Benign", "Attack"],
            zero_division=0
        )
    )

    print("\n========== PREDICTION DISTRIBUTION ==========")

    print("Predicted normal:", int((y_pred == 0).sum()))
    print("Predicted suspicious:", int((y_pred == 1).sum()))

    print("Actual benign:", int((y_test == 0).sum()))
    print("Actual attacks:", int((y_test == 1).sum()))

    print("\nTHRESHOLD TUNING COMPLETED!")


if __name__ == "__main__":
    main()
