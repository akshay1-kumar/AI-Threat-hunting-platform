
import numpy as np
import pandas as pd
from time import perf_counter

from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from src.feature_selector import select_features


# Held-out metrics from a handful of rows are not meaningful: a 10-row CSV
# produced "100% accuracy" from two test records. Both the validation fold
# (threshold/model selection) and the test fold (reported metrics) must hold
# at least this many records of each class.
MIN_HELDOUT_RECORDS_PER_CLASS = 5


def heldout_size_problem(y_validation, y_test, minimum=MIN_HELDOUT_RECORDS_PER_CLASS):
    """Return a user-facing reason when a held-out fold is too small, else None."""
    for fold_name, values in (("validation", y_validation), ("test", y_test)):
        values = np.asarray(values)
        normal = int(np.sum(values == 0))
        attack = int(np.sum(values == 1))
        if normal < minimum or attack < minimum:
            return (
                f"The {fold_name} partition has {normal:,} normal and {attack:,} attack "
                f"records; at least {minimum} of each are needed for meaningful held-out "
                "metrics. Upload more labelled records (both classes) or use unsupervised "
                "anomaly detection."
            )
    return None


LABEL_COLUMNS = {
    "label", "class", "category", "target",
    "attack_cat", "attack category",
    "attack label", "traffic type", "type",
}

LABEL_PRIORITY = (
    "label",
    "class",
    "target",
    "attack label",
    "attack_cat",
    "attack category",
    "category",
    "traffic type",
    "type",
)

IDENTIFIER_COLUMNS = {
    "id",
    "flow id",
    "flow_id",
    "timestamp",
    "date",
    "time",
    "source ip",
    "destination ip",
    "src ip",
    "dst ip",
    "srcip",
    "dstip",
    "source address",
    "destination address",
}

UNSW_NB15_COLUMNS = {
    "attack_cat",
    "label",
    "proto",
    "service",
    "state",
    "spkts",
    "dpkts",
}

UNSW_NB15_ATTACK_CATEGORIES = {
    "normal",
    "generic",
    "exploits",
    "fuzzers",
    "dos",
    "reconnaissance",
    "analysis",
    "backdoor",
    "shellcode",
    "worms",
}

BENIGN_LABELS = {
    "benign", "normal", "normal traffic",
    "0", "0.0",
}

ATTACK_LABELS = {
    "attack", "malicious", "anomaly", "abnormal",
    "suspicious", "threat",
    "ddos", "dos", "bot", "infiltration", "infilteration",
    "portscan", "port scan", "bruteforce",
    "brute force", "ftp-bruteforce",
    "ssh-bruteforce", "ftp-patator", "ssh-patator",
    "dos hulk", "dos goldeneye", "dos slowloris",
    "dos slowhttptest", "dos attacks-hulk",
    "dos attacks-goldeneye", "dos attacks-slowloris",
    "dos attacks-slowhttptest", "ddos attacks-loic-http",
    "ddos attacks-loic-udp", "ddos attack-hoic",
    "ddos attack-loic-udp", "web attack - brute force",
    "web attack - xss", "web attack - sql injection",
    "web attacks-brute force", "web attacks-xss",
    # CIC-IDS2017's CSV contains U+FFFD in these three labels where the
    # original punctuation was lost during text conversion. Keep these exact
    # observed classes in the attack allow-list; never treat them as benign.
    "web attack \ufffd brute force", "web attack \ufffd xss",
    "web attack \ufffd sql injection",
    "web attacks-sql injection", "brute force -web",
    "brute force -xss", "sql injection", "heartbleed",
}


def normalize_label_values(series):
    """Normalize label typography while preserving strict allow-list mapping."""
    normalized = (
        series.astype("string")
        .str.normalize("NFKC")
        .str.strip()
        .str.lower()
        .str.replace(r"[\u2010-\u2015\u2212]", "-", regex=True)
        .str.replace(r"\s+", " ", regex=True)
        .str.replace(r"\s*-\s*", "-", regex=True)
    )
    return normalized


_NORMALIZED_BENIGN_LABELS = set(
    normalize_label_values(pd.Series(list(BENIGN_LABELS), dtype="string"))
)
_NORMALIZED_ATTACK_LABELS = set(
    normalize_label_values(pd.Series(list(ATTACK_LABELS), dtype="string"))
)


def detect_label_column(df):
    columns_by_name = {
        str(column).strip().lower(): column
        for column in df.columns
    }
    for normalized_name in LABEL_PRIORITY:
        if normalized_name in columns_by_name:
            return columns_by_name[normalized_name]
    return None


def normalize_labels(series):
    """
    Map recognised labels:
    0 = Normal
    1 = Attack

    Unknown labels are not guessed.
    """
    normalized = normalize_label_values(series)

    benign = normalized.isin(_NORMALIZED_BENIGN_LABELS)
    attack = normalized.isin(_NORMALIZED_ATTACK_LABELS)

    if not (benign | attack).all():
        return None

    return attack.astype(int)


def get_unmapped_label_counts(series):
    """Return counts for labels not covered by the explicit safe allow-list."""
    normalized = normalize_label_values(series)
    recognized = normalized.isin(
        _NORMALIZED_BENIGN_LABELS | _NORMALIZED_ATTACK_LABELS
    )
    unmapped = normalized.loc[~recognized].fillna("<missing>")
    unmapped = unmapped.mask(unmapped.eq(""), "<blank>")
    return unmapped.value_counts(dropna=False).sort_values(ascending=False)


def normalize_dataset_labels(df, label_column):
    """Normalize known dataset schemas without guessing numeric semantics."""
    normalized_columns = {
        str(column).strip().lower(): column
        for column in df.columns
    }

    if (
        UNSW_NB15_COLUMNS.issubset(normalized_columns)
        and str(label_column).strip().lower() == "label"
    ):
        numeric_labels = pd.to_numeric(
            df[label_column],
            errors="coerce",
        )
        attack_categories = normalize_label_values(
            df[normalized_columns["attack_cat"]]
        )

        if (
            numeric_labels.isna().any()
            or not numeric_labels.isin([0, 1]).all()
            or attack_categories.isna().any()
            or not attack_categories.isin(UNSW_NB15_ATTACK_CATEGORIES).all()
            or not (
                numeric_labels.eq(0) == attack_categories.eq("normal")
            ).all()
        ):
            return None

        return numeric_labels.astype(int)

    return normalize_labels(df[label_column])


def drop_label_like_columns(df):
    """Remove every recognised label/category column before feature selection.

    Only the detected label column used to be dropped, so a second label-like
    column (for example a numeric ``Traffic Type`` copy of ``Label``) could be
    selected as a model feature and leak the answer into held-out metrics.
    """
    label_like = [
        column
        for column in df.columns
        if str(column).strip().lower() in LABEL_COLUMNS
    ]
    return df.drop(columns=label_like)


def group_feature_frame(df):
    """Return traffic fields for split grouping, excluding labels and IDs."""
    excluded_columns = LABEL_COLUMNS | IDENTIFIER_COLUMNS
    group_columns = [
        column
        for column in df.columns
        if str(column).strip().lower() not in excluded_columns
    ]
    if not group_columns:
        raise ValueError("No traffic feature columns remain for grouping.")
    return df[group_columns]


def prepare_features(raw_df, selected_columns, medians):
    """Apply training-selected features and training medians."""
    data = raw_df[selected_columns].copy()

    for column in selected_columns:
        data[column] = pd.to_numeric(
            data[column], errors="coerce"
        )

    data = data.replace([np.inf, -np.inf], np.nan)
    data = data.fillna(medians)

    return data


def calculate_metrics(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(
            y_true, y_pred, zero_division=0
        ),
        "recall": recall_score(
            y_true, y_pred, zero_division=0
        ),
        "detection_rate": recall_score(
            y_true, y_pred, zero_division=0
        ),
        "f1_score": f1_score(
            y_true, y_pred, zero_division=0
        ),
        "false_positive_rate": (
            fp / (fp + tn) if (fp + tn) else 0.0
        ),
        "prediction_rate": float(np.mean(y_pred)),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
    }


def tune_threshold(y_true, anomaly_scores):
    """
    Select the threshold with the best validation F1-score.
    A score at or above the threshold is classified as suspicious.
    """
    unique_scores = np.unique(anomaly_scores)

    # Include thresholds that classify all records as normal
    # and all records as suspicious.
    candidates = np.concatenate([
        [np.nextafter(unique_scores.max(), np.inf)],
        unique_scores,
        [np.nextafter(unique_scores.min(), -np.inf)],
    ])

    best_threshold = candidates[0]
    best_f1 = -1.0

    for threshold in candidates:
        predictions = (
            anomaly_scores >= threshold
        ).astype(int)

        score = f1_score(
            y_true, predictions, zero_division=0
        )

        if score > best_f1:
            best_f1 = score
            best_threshold = threshold

    return float(best_threshold), float(best_f1)


def evaluate_model(
    df,
    features=None,
    train_detector=None,
    predict_anomalies=None,
    test_size=0.20,
    random_state=42,
):
    """
    60/20/20 evaluation:
      60% training
      20% validation
      20% testing

    Feature selection and imputation use training data only.
    Isolation Forest trains only on benign training records.
    Validation labels tune the anomaly threshold.
    Test labels are used only for final evaluation.
    """

    if train_detector is None or predict_anomalies is None:
        raise ValueError("Model training and prediction functions are required.")

    if not 0 < test_size < 0.5:
        raise ValueError("test_size must be between 0 and 0.5.")

    label_column = detect_label_column(df)

    if label_column is None:
        return {
            "available": False,
            "reason": "No recognised ground-truth label column found.",
        }

    labels = normalize_dataset_labels(df, label_column)

    if labels is None:
        return {
            "available": False,
            "reason": (
                "Some label values are not recognised. "
                "Ground-truth evaluation was not performed."
            ),
        }

    if labels.nunique() != 2:
        return {
            "available": False,
            "reason": "Both normal and attack records are required.",
        }

    # First split: 60% training, 40% remaining.
    train_indices, remaining_indices = train_test_split(
        df.index,
        test_size=0.40,
        random_state=random_state,
        stratify=labels,
    )

    # Second split: divide remaining 40% into 20% validation
    # and 20% testing.
    validation_indices, test_indices = train_test_split(
        remaining_indices,
        test_size=0.50,
        random_state=random_state,
        stratify=labels.loc[remaining_indices],
    )

    y_train = labels.loc[train_indices]
    y_validation = labels.loc[validation_indices]
    y_test = labels.loc[test_indices]

    # Feature selection uses only the training partition.
    raw_train = drop_label_like_columns(
        df.loc[train_indices].drop(columns=[label_column])
    )

    train_features, feature_report = select_features(raw_train)

    selected_columns = list(train_features.columns)

    if not selected_columns:
        return {
            "available": False,
            "reason": "No usable training features were found.",
        }

    # Learn imputation values from training data only.
    medians = train_features.median()

    X_train = train_features
    X_validation = prepare_features(
        df.loc[validation_indices],
        selected_columns,
        medians,
    )
    X_test = prepare_features(
        df.loc[test_indices],
        selected_columns,
        medians,
    )

    # Fit only on benign training records.
    benign_train = X_train.loc[y_train == 0]

    if len(benign_train) < 2:
        return {
            "available": False,
            "reason": "Not enough benign training records.",
        }

    model = train_detector(
        benign_train,
        contamination=0.10,
        random_state=random_state,
    )

    # Validation: select threshold using validation labels.
    validation_results = predict_anomalies(
        model, X_validation, index=X_validation.index
    )

    validation_scores = validation_results[
        "anomaly_score"
    ].to_numpy()

    threshold, validation_f1 = tune_threshold(
        y_validation.to_numpy(),
        validation_scores,
    )

    # Final evaluation on the untouched test partition.
    test_results = predict_anomalies(
        model, X_test, index=X_test.index
    )

    test_scores = test_results["anomaly_score"].to_numpy()

    test_predictions = (
        test_scores >= threshold
    ).astype(int)

    metrics = calculate_metrics(
        y_test.to_numpy(),
        test_predictions,
    )

    test_results["actual"] = y_test
    test_results["predicted"] = test_predictions
    test_results["status"] = np.where(
        test_predictions == 1, "Suspicious", "Normal"
    )

    return {
        "available": True,
        "label_column": label_column,
        "training_records": len(train_indices),
        "validation_records": len(validation_indices),
        "testing_records": len(test_indices),
        "benign_training_records": len(benign_train),
        "selected_features": selected_columns,
        "feature_report": feature_report,
        "threshold": threshold,
        "validation_f1": validation_f1,
        "validation_scores": validation_scores.copy(),
        "validation_labels": y_validation.to_numpy(copy=True),
        "metrics": metrics,
        "predictions": test_results,
        "model": model,
        "medians": medians,
    }


def evaluate_torch_autoencoder(
    df,
    *,
    random_state=42,
    max_epochs=100,
    batch_size=256,
    patience=10,
    max_validation_fpr=0.05,
    hidden_dims=None,
    latent_dim=None,
    device="cpu",
):
    """Evaluate a deep autoencoder with duplicate-isolated 60/20/20 splits.

    The network and scaler are fitted on benign training rows only. Benign
    validation rows control early stopping; all validation labels may tune the
    anomaly threshold. The held-out test labels are used only for final metrics.
    """
    from src.torch_autoencoder import (
        reconstruction_errors,
        select_validation_threshold,
        train_autoencoder,
    )

    if not 0 <= max_validation_fpr <= 1:
        raise ValueError("max_validation_fpr must be between 0 and 1.")

    label_column = detect_label_column(df)
    if label_column is None:
        return {
            "available": False,
            "reason": "No recognised ground-truth label column found.",
        }

    labels = normalize_dataset_labels(df, label_column)
    if labels is None:
        return {
            "available": False,
            "reason": (
                "Some label values are not recognised. "
                "Ground-truth evaluation was not performed."
            ),
        }
    if labels.nunique() != 2:
        return {
            "available": False,
            "reason": "Both normal and attack records are required.",
        }

    feature_frame = group_feature_frame(df)
    groups = pd.util.hash_pandas_object(feature_frame, index=False).to_numpy()
    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=random_state,
    )
    folds = list(
        splitter.split(
            np.zeros(len(df)),
            labels.to_numpy(),
            groups=groups,
        )
    )
    test_indices = folds[0][1]
    validation_indices = folds[1][1]
    train_indices = np.concatenate([folds[index][1] for index in (2, 3, 4)])

    y_train = labels.iloc[train_indices].to_numpy()
    y_validation = labels.iloc[validation_indices].to_numpy()
    y_test = labels.iloc[test_indices].to_numpy()
    size_problem = heldout_size_problem(y_validation, y_test)
    if size_problem:
        return {"available": False, "reason": size_problem}

    # Fit selection and imputation on benign training records only so attack
    # distributions do not influence the one-class model's preprocessing.
    raw_train = drop_label_like_columns(
        df.iloc[train_indices].drop(columns=[label_column])
    )
    benign_raw_train = raw_train.iloc[y_train == 0]
    if len(benign_raw_train) < 2:
        return {
            "available": False,
            "reason": "Not enough benign training records for autoencoder fitting.",
        }
    train_features, feature_report = select_features(benign_raw_train)
    selected_columns = list(train_features.columns)
    if not selected_columns:
        return {
            "available": False,
            "reason": "No usable numeric training features were found.",
        }

    medians = train_features.median()
    X_validation = prepare_features(
        df.iloc[validation_indices],
        selected_columns,
        medians,
    )
    X_test = prepare_features(
        df.iloc[test_indices],
        selected_columns,
        medians,
    )
    benign_validation = X_validation.iloc[y_validation == 0]
    if len(benign_validation) < 1:
        return {
            "available": False,
            "reason": "No benign validation records are available for early stopping.",
        }

    model = train_autoencoder(
        train_features,
        benign_validation,
        hidden_dims=hidden_dims,
        latent_dim=latent_dim,
        batch_size=batch_size,
        max_epochs=max_epochs,
        patience=patience,
        random_state=random_state,
        device=device,
    )

    validation_started = perf_counter()
    validation_errors = reconstruction_errors(model, X_validation)
    validation_scores = validation_errors.mean(axis=1).to_numpy(dtype=np.float64)
    validation_inference_seconds = perf_counter() - validation_started
    threshold, validation_f1 = select_validation_threshold(
        y_validation,
        validation_scores,
        max_false_positive_rate=max_validation_fpr,
    )
    model.threshold = threshold

    validation_predictions = (validation_scores >= threshold).astype(int)
    validation_metrics = calculate_metrics(y_validation, validation_predictions)
    validation_metrics["balanced_accuracy"] = float(
        balanced_accuracy_score(y_validation, validation_predictions)
    )
    validation_metrics["roc_auc"] = float(roc_auc_score(y_validation, validation_scores))
    validation_metrics["pr_auc"] = float(
        average_precision_score(y_validation, validation_scores)
    )

    test_started = perf_counter()
    test_errors = reconstruction_errors(model, X_test)
    test_scores = test_errors.mean(axis=1).to_numpy(dtype=np.float64)
    test_inference_seconds = perf_counter() - test_started
    test_predictions = (test_scores >= threshold).astype(int)
    metrics = calculate_metrics(y_test, test_predictions)
    metrics["balanced_accuracy"] = float(
        balanced_accuracy_score(y_test, test_predictions)
    )
    metrics["roc_auc"] = float(roc_auc_score(y_test, test_scores))
    metrics["pr_auc"] = float(average_precision_score(y_test, test_scores))
    metrics["training_time_seconds"] = float(model.training_seconds)
    metrics["inference_time_seconds"] = float(test_inference_seconds)
    metrics["inference_ms_per_record"] = float(
        test_inference_seconds * 1000 / max(len(X_test), 1)
    )

    predictions = pd.DataFrame(
        {
            "actual": y_test,
            "predicted": test_predictions,
            "status": np.where(test_predictions == 1, "Suspicious", "Normal"),
            "anomaly_score": test_scores,
        },
        index=X_test.index,
    )

    return {
        "available": True,
        "evaluation_method": "PyTorch Deep Autoencoder (unsupervised fit)",
        "split_strategy": (
            "Stratified 5-fold grouping by traffic features; labels and IDs excluded"
        ),
        "label_column": label_column,
        "training_records": len(train_indices),
        "benign_training_records": len(train_features),
        "validation_records": len(validation_indices),
        "testing_records": len(test_indices),
        "selected_features": selected_columns,
        "feature_report": feature_report,
        "threshold": threshold,
        "max_validation_fpr": max_validation_fpr,
        "validation_f1": validation_f1,
        "validation_metrics": validation_metrics,
        "validation_scores": validation_scores.copy(),
        "validation_labels": y_validation.copy(),
        "validation_inference_seconds": float(validation_inference_seconds),
        "metrics": metrics,
        "predictions": predictions,
        "training_history": model.history,
        "model": model,
        "medians": medians,
    }


def evaluate_supervised_model(df, random_state=42, n_estimators=300):
    """Evaluate a supervised classifier with duplicate-isolated 60/20/20 splits.

    This evaluation requires ground-truth labels. Exact duplicate feature rows
    are kept in one fold so repeated flows cannot cross train, validation, and
    test partitions. Feature selection and imputation are fitted on training
    rows only. The validation fold is reported for model selection; the test
    fold is evaluated once at the classifier's default decision threshold.
    """
    label_column = detect_label_column(df)
    if label_column is None:
        return {
            "available": False,
            "reason": "No recognised ground-truth label column found.",
        }

    labels = normalize_dataset_labels(df, label_column)
    if labels is None:
        return {
            "available": False,
            "reason": (
                "Some label values are not recognised. "
                "Ground-truth evaluation was not performed."
            ),
        }
    if labels.nunique() != 2:
        return {
            "available": False,
            "reason": "Both normal and attack records are required.",
        }

    feature_frame = group_feature_frame(df)
    groups = pd.util.hash_pandas_object(
        feature_frame,
        index=False,
    ).to_numpy()
    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=random_state,
    )
    folds = list(
        splitter.split(
            np.zeros(len(df)),
            labels.to_numpy(),
            groups=groups,
        )
    )

    # Keep three folds for training, one for validation, and one untouched
    # until final reporting. Grouped folds prevent exact flow duplicates from
    # appearing in more than one partition.
    test_indices = folds[0][1]
    validation_indices = folds[1][1]
    train_indices = np.concatenate([folds[index][1] for index in (2, 3, 4)])

    y_train = labels.iloc[train_indices].to_numpy()
    y_validation = labels.iloc[validation_indices].to_numpy()
    y_test = labels.iloc[test_indices].to_numpy()
    size_problem = heldout_size_problem(y_validation, y_test)
    if size_problem:
        return {"available": False, "reason": size_problem}

    raw_train = drop_label_like_columns(
        df.iloc[train_indices].drop(columns=[label_column])
    )
    train_features, feature_report = select_features(raw_train)
    selected_columns = list(train_features.columns)
    if not selected_columns:
        return {
            "available": False,
            "reason": "No usable training features were found.",
        }

    medians = train_features.median()
    X_train = train_features
    X_validation = prepare_features(
        df.iloc[validation_indices],
        selected_columns,
        medians,
    )
    X_test = prepare_features(
        df.iloc[test_indices],
        selected_columns,
        medians,
    )

    model = ExtraTreesClassifier(
        n_estimators=n_estimators,
        max_features="sqrt",
        min_samples_leaf=1,
        class_weight=None,
        n_jobs=-1,
        random_state=random_state,
    )
    model.fit(X_train, y_train)

    validation_predictions = model.predict(X_validation)
    validation_metrics = calculate_metrics(
        y_validation,
        validation_predictions,
    )

    test_predictions = model.predict(X_test)
    test_probabilities = model.predict_proba(X_test)[:, 1]
    metrics = calculate_metrics(y_test, test_predictions)

    predictions = pd.DataFrame(
        {
            "actual": y_test,
            "predicted": test_predictions,
            "status": np.where(
                test_predictions == 1,
                "Suspicious",
                "Normal",
            ),
            "attack_probability": test_probabilities,
        },
        index=X_test.index,
    )

    return {
        "available": True,
        "evaluation_method": "ExtraTreesClassifier (supervised)",
        "split_strategy": (
            "Stratified 5-fold grouping by traffic features; labels and IDs excluded"
        ),
        "label_column": label_column,
        "training_records": len(train_indices),
        "validation_records": len(validation_indices),
        "testing_records": len(test_indices),
        "selected_features": selected_columns,
        "feature_report": feature_report,
        "validation_metrics": validation_metrics,
        "metrics": metrics,
        "predictions": predictions,
        "model": model,
        "medians": medians,
    }
