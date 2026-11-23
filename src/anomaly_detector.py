
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest


def train_detector(
    X_train,
    contamination=0.10,
    random_state=42,
    n_estimators=200,
):
    """
    Train Isolation Forest using preprocessed training data.
    """

    if X_train.shape[0] < 2:
        raise ValueError("At least two training records are required.")

    if X_train.shape[1] < 1:
        raise ValueError("No features available for training.")

    if not 0 < contamination <= 0.5:
        raise ValueError("Contamination must be between 0 and 0.5.")
    if n_estimators < 1:
        raise ValueError("n_estimators must be a positive integer.")

    model = IsolationForest(
        n_estimators=int(n_estimators),
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1
    )

    model.fit(X_train)

    return model


def predict_anomalies(
    model,
    X,
    index=None,
    *,
    batch_size=50_000,
    progress_callback=None,
):
    """
    Predict anomalies using an already trained Isolation Forest.

    Returns a DataFrame containing predictions and anomaly scores.
    """

    if X.shape[0] < 1:
        raise ValueError("No records available for prediction.")

    return predict_anomalies_batched(
        model,
        X,
        index=index,
        batch_size=batch_size,
        progress_callback=progress_callback,
    )


def predict_anomalies_batched(
    model,
    X,
    index=None,
    *,
    batch_size=50_000,
    progress_callback=None,
):
    """Score an Isolation Forest in bounded batches using one model pass.

    ``decision_function`` already contains the offset used by ``predict``:
    negative values are outliers. Negating it yields the app's existing
    higher-is-more-anomalous score, so predictions can be derived from that
    same pass instead of calling ``predict`` and scoring every row twice.
    """
    if X.shape[0] < 1:
        raise ValueError("No records available for prediction.")
    if batch_size < 1:
        raise ValueError("batch_size must be a positive integer.")

    row_count = X.shape[0]
    scores = np.empty(row_count, dtype=np.float64)
    step = int(batch_size)
    for start in range(0, row_count, step):
        end = min(start + step, row_count)
        batch = X.iloc[start:end] if hasattr(X, "iloc") else X[start:end]
        scores[start:end] = -model.decision_function(batch)
        if progress_callback is not None:
            progress_callback(end / row_count)

    predictions = np.where(scores > 0.0, -1, 1).astype(np.int8)
    result_index = index if index is not None else getattr(X, "index", None)

    results = pd.DataFrame({
        "prediction": predictions,
        "status": pd.Categorical(
            np.where(predictions == 1, "Normal", "Suspicious"),
            categories=["Normal", "Suspicious"],
        ),
        "anomaly_score": scores,
    }, index=result_index)

    return results


def detect_anomalies(
    X,
    contamination=0.10,
    random_state=42,
    n_estimators=200,
):
    """Train Isolation Forest and return predictions plus the fitted model.

    This compatibility wrapper keeps the original one-call API available
    alongside the separate train/predict functions used by the dashboard.
    """
    model = train_detector(
        X,
        contamination=contamination,
        random_state=random_state,
        n_estimators=n_estimators,
    )
    results = predict_anomalies(model, X, index=getattr(X, "index", None))
    return results, model
