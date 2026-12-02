"""Comparing Isolation Forest and the PyTorch autoencoder without labels.

Without labels no accuracy can be measured, so the comparison reports how
much the two detectors agree on the same uploaded data: overlap of flagged
records, Jaccard index, Spearman rank correlation of scores, and top-k
overlap. It also provides the reference-percentile confidence indicator used
by the dashboard.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.model_selection import GroupShuffleSplit

from src.anomaly_detector import predict_anomalies, train_detector
from src.torch_autoencoder import reconstruction_errors, train_autoencoder


MODEL_NAMES = ("Isolation Forest", "PyTorch Deep Autoencoder")


def compare_detectors_agreement(
    features: pd.DataFrame,
    reference_features: pd.DataFrame,
    *,
    contamination: float = 0.10,
    isolation_forest_estimators: int = 100,
    autoencoder_percentile: float = 99.0,
    autoencoder_max_epochs: int = 12,
    random_state: int = 42,
    top_k: int = 100,
    progress_callback=None,
) -> dict:
    """Agreement between detectors on unlabelled data (no accuracy is implied).

    Both detectors are trained on the same reference rows with the same
    settings the dashboard uses, then score every uploaded record.
    """

    def progress(fraction, message):
        if progress_callback is not None:
            progress_callback(fraction, message)

    progress(0.05, "Training Isolation Forest on the reference rows")
    forest = train_detector(
        reference_features, contamination=contamination, random_state=random_state,
        n_estimators=isolation_forest_estimators,
    )
    forest_scores = predict_anomalies(forest, features)["anomaly_score"].to_numpy()
    forest_flags = forest_scores > 0.0

    groups = pd.util.hash_pandas_object(reference_features, index=False).to_numpy()
    train_positions, validation_positions = next(
        GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=random_state)
        .split(reference_features, groups=groups)
    )
    if len(train_positions) < 2 or len(validation_positions) < 1:
        return {
            "available": False,
            "reason": "The reference data needs more distinct rows to train the autoencoder.",
        }
    progress(0.25, "Training PyTorch autoencoder on the reference rows")
    autoencoder = train_autoencoder(
        reference_features.iloc[train_positions], reference_features.iloc[validation_positions],
        max_epochs=autoencoder_max_epochs, patience=8, random_state=random_state, device="cpu",
        progress_callback=lambda fraction: progress(0.25 + 0.6 * fraction, "Training PyTorch autoencoder"),
    )
    reference_scores = reconstruction_errors(
        autoencoder, reference_features.iloc[validation_positions]
    ).mean(axis=1).to_numpy()
    threshold = float(np.quantile(reference_scores, autoencoder_percentile / 100.0))
    autoencoder_scores = reconstruction_errors(autoencoder, features).mean(axis=1).to_numpy()
    autoencoder_flags = autoencoder_scores >= threshold

    both = int(np.sum(forest_flags & autoencoder_flags))
    either = int(np.sum(forest_flags | autoencoder_flags))
    correlation = spearmanr(forest_scores, autoencoder_scores).statistic
    k = min(int(top_k), len(features))
    top_forest = set(np.argsort(-forest_scores, kind="stable")[:k])
    top_autoencoder = set(np.argsort(-autoencoder_scores, kind="stable")[:k])
    progress(1.0, "Agreement analysis complete")
    return {
        "available": True,
        "records": int(len(features)),
        "reference_records": int(len(reference_features)),
        "flagged": {
            MODEL_NAMES[0]: int(forest_flags.sum()),
            MODEL_NAMES[1]: int(autoencoder_flags.sum()),
        },
        "both_flagged": both,
        "only_isolation_forest": int(np.sum(forest_flags & ~autoencoder_flags)),
        "only_autoencoder": int(np.sum(autoencoder_flags & ~forest_flags)),
        "jaccard": float(both / either) if either else float("nan"),
        "spearman_rank_correlation": float(correlation) if np.isfinite(correlation) else float("nan"),
        "top_k": int(k),
        "top_k_overlap": int(len(top_forest & top_autoencoder)),
        "autoencoder_threshold": threshold,
        "settings": {
            "contamination": float(contamination),
            "isolation_forest_estimators": int(isolation_forest_estimators),
            "autoencoder_percentile": float(autoencoder_percentile),
            "autoencoder_max_epochs": int(autoencoder_max_epochs),
            "random_state": int(random_state),
        },
    }


def reference_percentiles(scores, reference_scores) -> np.ndarray:
    """Share (%) of reference scores at or below each score.

    A detection-confidence indicator: "more unusual than X% of the reference
    traffic". It is not a probability that the record is an attack.
    """
    reference = np.sort(np.asarray(reference_scores, dtype=float))
    reference = reference[np.isfinite(reference)]
    values = np.asarray(scores, dtype=float)
    if reference.size == 0:
        return np.full(values.shape, np.nan)
    return np.searchsorted(reference, values, side="right") / reference.size * 100.0


SIGNAL_BANDS = ((99.9, "Very strong"), (99.0, "Strong"), (95.0, "Moderate"))


def signal_strength(reference_percentile) -> str:
    """Categorical confidence indicator derived from the reference percentile."""
    if reference_percentile is None or not np.isfinite(reference_percentile):
        return "Not available"
    for cutoff, label in SIGNAL_BANDS:
        if reference_percentile >= cutoff:
            return label
    return "Weak"
