"""Compare thresholds using validation data only."""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.anomaly_detector import predict_anomalies, train_detector
from src.data_loader import load_csv
from src.evaluator import evaluate_model


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
    / "Wednesday-14-02_sample_100k.csv"
)
OUTPUT_PATH = PROJECT_ROOT / "results" / "threshold_comparison_validation.csv"
FPR_BUDGET_OUTPUT_PATH = (
    PROJECT_ROOT / "results" / "threshold_fpr_budget_validation.csv"
)
THRESHOLD_OFFSETS = (-0.10, -0.05, -0.02, 0.0, 0.02, 0.05, 0.10)
MAX_VALIDATION_FPR_TARGETS = (0.25, 0.20, 0.15)


def _validated_arrays(labels, scores):
    labels = np.asarray(labels)
    scores = np.asarray(scores, dtype=float)

    if labels.ndim != 1 or scores.ndim != 1 or len(labels) != len(scores):
        raise ValueError("Validation labels and scores must be aligned 1D arrays.")

    if len(labels) == 0 or not np.isin(labels, [0, 1]).all():
        raise ValueError("Validation labels must be non-empty and binary (0/1).")

    if not np.isfinite(scores).all():
        raise ValueError("Validation scores must be finite.")

    return labels.astype(int, copy=False), scores


def calculate_threshold_metrics(labels, scores, threshold):
    """Calculate binary metrics for one threshold on validation data."""
    labels, scores = _validated_arrays(labels, scores)

    if not np.isfinite(threshold):
        raise ValueError("Threshold must be finite.")

    predictions = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        labels,
        predictions,
        labels=[0, 1],
    ).ravel()

    return {
        "threshold": float(threshold),
        "accuracy": accuracy_score(labels, predictions) * 100,
        "precision": precision_score(
            labels, predictions, zero_division=0
        ) * 100,
        "recall": recall_score(
            labels, predictions, zero_division=0
        ) * 100,
        "f1_score": f1_score(
            labels, predictions, zero_division=0
        ) * 100,
        "false_positive_rate": (
            fp / (fp + tn) * 100 if (fp + tn) else 0.0
        ),
        "prediction_rate": predictions.mean() * 100,
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
    }


def select_threshold_for_max_fpr(labels, scores, max_fpr):
    """Maximize validation recall subject to a maximum validation FPR."""
    labels, scores = _validated_arrays(labels, scores)

    if not np.isfinite(max_fpr) or not 0 <= max_fpr <= 1:
        raise ValueError("max_fpr must be a finite value between 0 and 1.")

    positives = int(np.count_nonzero(labels == 1))
    negatives = int(np.count_nonzero(labels == 0))
    if positives == 0 or negatives == 0:
        raise ValueError(
            "FPR-constrained selection requires both validation classes."
        )

    # Group equal scores so each candidate is evaluated once. For a threshold
    # equal to a score, all records at that score are classified as suspicious.
    descending_order = np.argsort(-scores, kind="mergesort")
    sorted_scores = scores[descending_order]
    group_ends = np.r_[
        np.flatnonzero(sorted_scores[:-1] != sorted_scores[1:]),
        len(sorted_scores) - 1,
    ]
    thresholds = sorted_scores[group_ends]
    true_positives = np.cumsum(labels[descending_order] == 1)[group_ends]
    false_positives = np.cumsum(labels[descending_order] == 0)[group_ends]

    # Include an all-normal prediction point, which always satisfies an FPR
    # budget and handles targets below the smallest achievable nonzero FPR.
    all_normal_threshold = np.nextafter(scores.max(), np.inf)
    if not np.isfinite(all_normal_threshold):
        raise ValueError("Could not form a finite all-normal threshold.")
    thresholds = np.r_[all_normal_threshold, thresholds]
    true_positives = np.r_[0, true_positives]
    false_positives = np.r_[0, false_positives]

    false_positive_rates = false_positives / negatives
    eligible = np.flatnonzero(false_positive_rates <= max_fpr + 1e-12)
    best_index = max(
        eligible,
        key=lambda index: (
            true_positives[index],
            -false_positives[index],
            thresholds[index],
        ),
    )

    return calculate_threshold_metrics(
        labels,
        scores,
        thresholds[best_index],
    )


def main():
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    print("Loading CIC-IDS2018 dataset...")
    df = load_csv(DATASET_PATH)

    print("Running 60/20/20 evaluation...")
    evaluation = evaluate_model(
        df=df,
        train_detector=train_detector,
        predict_anomalies=predict_anomalies,
        random_state=42,
    )

    if not evaluation["available"]:
        raise RuntimeError(evaluation["reason"])

    # Both experiments use validation arrays only. The held-out test partition
    # remains reserved for the evaluator's final report at its selected cutoff.
    validation_scores = evaluation["validation_scores"]
    validation_labels = evaluation["validation_labels"]
    selected_threshold = float(evaluation["threshold"])

    thresholds = sorted(
        {selected_threshold + offset for offset in THRESHOLD_OFFSETS}
    )
    nearby_rows = [
        calculate_threshold_metrics(
            validation_labels,
            validation_scores,
            threshold,
        )
        for threshold in thresholds
    ]
    nearby_results = pd.DataFrame(nearby_rows)
    nearby_results.insert(
        1,
        "offset_from_selected",
        nearby_results["threshold"] - selected_threshold,
    )
    nearby_results["is_selected_threshold"] = np.isclose(
        nearby_results["threshold"],
        selected_threshold,
        rtol=0.0,
        atol=1e-12,
    )

    display_columns = [
        "threshold",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "prediction_rate",
    ]

    print("\n========== VALIDATION THRESHOLD COMPARISON ==========")
    print(f"Validation records: {len(validation_labels):,}")
    print(f"Selected threshold: {selected_threshold:.12f}")
    print(
        "Selected-threshold validation F1: "
        f"{evaluation['validation_f1'] * 100:.2f}%"
    )
    print(nearby_results[display_columns].round(2).to_string(index=False))

    fpr_budget_rows = []
    for max_fpr in MAX_VALIDATION_FPR_TARGETS:
        metrics = select_threshold_for_max_fpr(
            validation_labels,
            validation_scores,
            max_fpr,
        )
        if metrics["false_positive_rate"] > max_fpr * 100 + 1e-9:
            raise AssertionError("Selected threshold exceeds its validation FPR budget.")
        fpr_budget_rows.append(
            {
                "max_validation_fpr_target": max_fpr * 100,
                "selection_objective": "maximize recall within FPR budget",
                **metrics,
            }
        )

    fpr_budget_results = pd.DataFrame(fpr_budget_rows)
    budget_display_columns = [
        "max_validation_fpr_target",
        "threshold",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "prediction_rate",
    ]

    print("\n========== VALIDATION FPR-CONSTRAINED OPERATING POINTS ==========")
    print("Selection rule: maximize recall while meeting each FPR budget.")
    print(
        fpr_budget_results[budget_display_columns]
        .round(2)
        .to_string(index=False)
    )

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    nearby_results.to_csv(OUTPUT_PATH, index=False)
    fpr_budget_results.to_csv(FPR_BUDGET_OUTPUT_PATH, index=False)
    print(f"\nValidation comparison saved to: {OUTPUT_PATH}")
    print(f"FPR-budget comparison saved to: {FPR_BUDGET_OUTPUT_PATH}")


if __name__ == "__main__":
    main()
