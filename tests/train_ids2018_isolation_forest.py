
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

CONTAMINATION = 0.01
RANDOM_STATE = 42


def main():

    print("\n========== CIC-IDS2018 ISOLATION FOREST ==========")

    # 1. Load dataset
    df = pd.read_csv(DATA_FILE, low_memory=False)

    print("\nOriginal dataset:", df.shape)

    # 2. Clean dataset
    df = clean_input(df)
    df = df.drop_duplicates().copy()

    df["Label"] = df["Label"].astype("string").str.strip()

    df = df[
        df["Label"].notna()
        & (df["Label"].str.lower() != "label")
        & (df["Label"] != "")
    ].copy()

    # 3. Separate features and labels
    y = (
        df["Label"]
        .str.lower()
        .ne("benign")
        .astype(int)
    )

    X = df.drop(columns=["Label"])

    # 4. Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.30,
        random_state=RANDOM_STATE,
        stratify=y
    )

    # 5. Use only benign training records
    X_train_benign = X_train.loc[y_train == 0]

    print("\nTraining benign records:", len(X_train_benign))
    print("Testing records:", len(X_test))

    # 6. Prepare automatic preprocessing
    preprocessor, report = prepare_preprocessor(
        X_train_benign
    )

    # 7. Fit preprocessing on benign training data only
    X_train_processed = preprocessor.fit_transform(
        X_train_benign
    )

    # 8. Transform testing data
    X_test_processed = preprocessor.transform(X_test)

    print("\nProcessed training:", X_train_processed.shape)
    print("Processed testing:", X_test_processed.shape)

    # 9. Create Isolation Forest
    model = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    # 10. Train using benign traffic only
    print("\nTraining Isolation Forest...")

    model.fit(X_train_processed)

    print("Model training completed!")

    # 11. Predict testing traffic
    predictions = model.predict(X_test_processed)

    # Isolation Forest: 1 = normal, -1 = anomaly
    y_pred = (predictions == -1).astype(int)

    # Higher score means more anomalous
    anomaly_scores = -model.decision_function(
        X_test_processed
    )

    # 12. Evaluate model
    print("\n========== MODEL EVALUATION ==========")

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
        f"{roc_auc_score(y_test, anomaly_scores):.4f}"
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

    # 13. Prediction distribution
    print("\n========== PREDICTION DISTRIBUTION ==========")

    print("Predicted normal:", int((y_pred == 0).sum()))
    print("Predicted suspicious:", int((y_pred == 1).sum()))

    print("\nActual benign:", int((y_test == 0).sum()))
    print("Actual attacks:", int((y_test == 1).sum()))

    print("\nISOLATION FOREST TEST COMPLETED!")


if __name__ == "__main__":
    main()
