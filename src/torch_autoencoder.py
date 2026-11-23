from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter
from typing import Sequence

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score
from sklearn.preprocessing import StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset


@dataclass
class AutoencoderModel:
    """Trained deep autoencoder plus the training-only feature scaler."""

    network: nn.Module
    scaler: StandardScaler
    feature_names: tuple[str, ...]
    hidden_dims: tuple[int, ...]
    latent_dim: int
    device: torch.device
    history: dict[str, list[float]] = field(default_factory=dict)
    threshold: float | None = None
    training_seconds: float = 0.0
    best_validation_loss: float = float("nan")


class _DeepAutoencoder(nn.Module):
    def __init__(
        self,
        input_dim: int,
        hidden_dims: Sequence[int],
        latent_dim: int,
    ) -> None:
        super().__init__()
        encoder_layers: list[nn.Module] = []
        previous_dim = input_dim
        for width in hidden_dims:
            encoder_layers.extend((nn.Linear(previous_dim, width), nn.ReLU()))
            previous_dim = width
        encoder_layers.append(nn.Linear(previous_dim, latent_dim))

        decoder_layers: list[nn.Module] = []
        previous_dim = latent_dim
        for width in reversed(hidden_dims):
            decoder_layers.extend((nn.Linear(previous_dim, width), nn.ReLU()))
            previous_dim = width
        decoder_layers.append(nn.Linear(previous_dim, input_dim))

        self.encoder = nn.Sequential(*encoder_layers)
        self.decoder = nn.Sequential(*decoder_layers)

    def forward(self, values: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(values))


def _to_frame(
    data,
    feature_names: Sequence[str] | None = None,
    *,
    validate_values: bool = True,
) -> pd.DataFrame:
    if isinstance(data, pd.DataFrame):
        frame = data.copy(deep=False)
        normalized_columns = [str(column).strip() for column in frame.columns]
        if normalized_columns != list(frame.columns):
            frame = frame.copy(deep=False)
            frame.columns = normalized_columns
    else:
        values = np.asarray(data)
        if values.ndim == 1:
            values = values.reshape(1, -1)
        if values.ndim != 2:
            raise ValueError("Features must be a two-dimensional array or DataFrame.")
        names = list(feature_names) if feature_names is not None else [
            f"feature_{index}" for index in range(values.shape[1])
        ]
        if len(names) != values.shape[1]:
            raise ValueError("Feature names do not match the feature count.")
        frame = pd.DataFrame(values, columns=names)

    if frame.empty or frame.shape[1] == 0:
        raise ValueError("At least one feature row and one feature column are required.")
    if frame.columns.duplicated().any():
        raise ValueError("Feature names must be unique.")
    if feature_names is not None:
        expected = list(feature_names)
        if set(frame.columns) != set(expected):
            raise ValueError("Input features must match the features used for training.")
        frame = frame.loc[:, expected]

    if validate_values:
        try:
            numeric = frame.to_numpy(dtype=np.float32)
        except (TypeError, ValueError) as error:
            raise ValueError("All model features must be numeric.") from error
        if not np.isfinite(numeric).all():
            raise ValueError("Model features must be finite and imputed before training or scoring.")
    return frame


def _default_hidden_dims(input_dim: int, latent_dim: int) -> tuple[int, ...]:
    first_width = min(256, max(16, input_dim * 2))
    widths = [first_width]
    while len(widths) < 3:
        next_width = max(latent_dim * 2, widths[-1] // 2)
        if next_width == widths[-1]:
            break
        widths.append(next_width)
    return tuple(widths)


def train_autoencoder(
    X_train,
    X_validation,
    *,
    hidden_dims: Sequence[int] | None = None,
    latent_dim: int | None = None,
    learning_rate: float = 1e-3,
    weight_decay: float = 1e-5,
    batch_size: int = 256,
    max_epochs: int = 100,
    patience: int = 10,
    min_delta: float = 1e-5,
    random_state: int = 42,
    device: str = "cpu",
    progress_callback=None,
) -> AutoencoderModel:
    """Fit a deep autoencoder on normal training traffic only.

    The scaler is fitted only on X_train. X_validation is used only to monitor
    normal-traffic reconstruction loss for early stopping; threshold selection
    is a separate step and can use validation labels after training.
    """
    if len(X_train) < 2:
        raise ValueError("At least two training rows are required.")
    if len(X_validation) < 1:
        raise ValueError("At least one validation row is required.")
    if learning_rate <= 0 or batch_size < 1 or max_epochs < 1 or patience < 1:
        raise ValueError("Learning rate, batch size, epochs, and patience must be positive.")
    if weight_decay < 0 or min_delta < 0:
        raise ValueError("Weight decay and min_delta cannot be negative.")

    train_frame = _to_frame(X_train)
    feature_names = tuple(train_frame.columns)
    validation_frame = _to_frame(X_validation, feature_names)
    input_dim = len(feature_names)
    resolved_latent_dim = latent_dim or max(1, min(32, input_dim // 4))
    if resolved_latent_dim < 1 or resolved_latent_dim > input_dim:
        raise ValueError("latent_dim must be at least 1 and no larger than the input feature count.")

    resolved_hidden_dims = tuple(
        int(width) for width in (
            hidden_dims if hidden_dims is not None
            else _default_hidden_dims(input_dim, resolved_latent_dim)
        )
    )
    if not resolved_hidden_dims or any(width < 1 for width in resolved_hidden_dims):
        raise ValueError("hidden_dims must contain positive layer widths.")

    selected_device = torch.device(device)
    if selected_device.type == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA was requested but is not available in this environment.")

    torch.manual_seed(random_state)
    scaler = StandardScaler()
    train_scaled = scaler.fit_transform(train_frame.to_numpy(dtype=np.float32)).astype(np.float32)
    validation_scaled = scaler.transform(
        validation_frame.to_numpy(dtype=np.float32)
    ).astype(np.float32)

    train_tensor = torch.from_numpy(train_scaled)
    validation_tensor = torch.from_numpy(validation_scaled).to(selected_device)
    generator = torch.Generator(device="cpu").manual_seed(random_state)
    loader = DataLoader(
        TensorDataset(train_tensor),
        batch_size=min(batch_size, len(train_tensor)),
        shuffle=True,
        generator=generator,
        num_workers=0,
    )

    network = _DeepAutoencoder(
        input_dim=input_dim,
        hidden_dims=resolved_hidden_dims,
        latent_dim=resolved_latent_dim,
    ).to(selected_device)
    optimizer = torch.optim.AdamW(
        network.parameters(),
        lr=learning_rate,
        weight_decay=weight_decay,
    )
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer,
        mode="min",
        factor=0.5,
        patience=max(1, patience // 3),
    )
    loss_function = nn.MSELoss()

    history = {"train_loss": [], "validation_loss": []}
    best_loss = float("inf")
    best_state = None
    epochs_without_improvement = 0
    started = perf_counter()

    for _epoch in range(max_epochs):
        network.train()
        total_train_loss = 0.0
        train_rows = 0
        for (batch,) in loader:
            batch = batch.to(selected_device)
            optimizer.zero_grad(set_to_none=True)
            reconstructed = network(batch)
            loss = loss_function(reconstructed, batch)
            loss.backward()
            optimizer.step()
            total_train_loss += float(loss.detach().cpu()) * len(batch)
            train_rows += len(batch)

        network.eval()
        with torch.no_grad():
            validation_reconstruction = network(validation_tensor)
            validation_loss = float(
                loss_function(validation_reconstruction, validation_tensor).cpu()
            )
        train_loss = total_train_loss / max(train_rows, 1)
        history["train_loss"].append(train_loss)
        history["validation_loss"].append(validation_loss)
        scheduler.step(validation_loss)
        if progress_callback is not None:
            progress_callback((_epoch + 1) / max_epochs)

        if validation_loss < best_loss - min_delta:
            best_loss = validation_loss
            best_state = {
                name: value.detach().cpu().clone()
                for name, value in network.state_dict().items()
            }
            epochs_without_improvement = 0
        else:
            epochs_without_improvement += 1
            if epochs_without_improvement >= patience:
                break

    if best_state is None:
        raise RuntimeError("Training did not produce a valid model checkpoint.")
    network.load_state_dict(best_state)
    network.eval()

    return AutoencoderModel(
        network=network,
        scaler=scaler,
        feature_names=feature_names,
        hidden_dims=resolved_hidden_dims,
        latent_dim=resolved_latent_dim,
        device=selected_device,
        history=history,
        training_seconds=perf_counter() - started,
        best_validation_loss=best_loss,
    )


def select_validation_threshold(
    y_validation,
    validation_scores,
    *,
    max_false_positive_rate: float = 0.05,
) -> tuple[float, float]:
    """Choose an anomaly-score cutoff using validation labels only.

    A record is suspicious when its mean scaled reconstruction error is at or
    above the returned threshold. The rule maximizes validation recall while
    respecting the requested false-positive-rate budget. When a non-zero recall
    ties, it uses more of the allowed FPR budget to choose a lower cutoff.
    """
    labels = np.asarray(y_validation, dtype=np.int64).reshape(-1)
    scores = np.asarray(validation_scores, dtype=np.float64).reshape(-1)
    if len(labels) != len(scores) or len(labels) == 0:
        raise ValueError("Validation labels and scores must have the same non-zero length.")
    if not np.isin(labels, [0, 1]).all() or np.unique(labels).size != 2:
        raise ValueError("Validation threshold tuning requires both binary classes (0 and 1).")
    if not np.isfinite(scores).all():
        raise ValueError("Validation scores must be finite.")
    if not 0 <= max_false_positive_rate <= 1:
        raise ValueError("max_false_positive_rate must be between 0 and 1.")

    candidates = np.concatenate((
        [np.nextafter(scores.max(), np.inf)],
        np.unique(scores),
        [np.nextafter(scores.min(), -np.inf)],
    ))
    best_threshold = float(candidates[0])
    best_f1 = 0.0
    best_key = (-1.0, -1.0, -float("inf"))
    negatives = labels == 0
    positives = labels == 1
    for threshold in candidates:
        predictions = (scores >= threshold).astype(np.int64)
        current_f1 = float(f1_score(labels, predictions, zero_division=0))
        fpr = float(np.mean(predictions[negatives] == 1))
        recall = float(np.mean(predictions[positives] == 1))
        if fpr > max_false_positive_rate:
            continue
        fpr_tiebreak = fpr if recall > 0 else -fpr
        candidate_key = (recall, fpr_tiebreak, -float(threshold))
        if candidate_key > best_key:
            best_key = candidate_key
            best_threshold = float(threshold)
            best_f1 = current_f1
    return best_threshold, best_f1


def reconstruction_errors(model: AutoencoderModel, X) -> pd.DataFrame:
    """Return per-feature squared reconstruction errors in scaled feature space."""
    frame = _to_frame(X, model.feature_names)
    scaled = model.scaler.transform(frame.to_numpy(dtype=np.float32)).astype(np.float32)
    errors: list[np.ndarray] = []
    model.network.eval()
    with torch.no_grad():
        for start in range(0, len(scaled), 2048):
            batch = torch.from_numpy(scaled[start : start + 2048]).to(model.device)
            reconstructed = model.network(batch)
            errors.append((batch - reconstructed).square().cpu().numpy())
    values = np.concatenate(errors, axis=0)
    return pd.DataFrame(values, index=frame.index, columns=model.feature_names)


def predict_autoencoder(
    model: AutoencoderModel,
    X,
    *,
    threshold: float | None = None,
    batch_size: int = 8_192,
    progress_callback=None,
) -> pd.DataFrame:
    """Score rows in bounded batches with a validation-selected threshold.

    Only one scalar reconstruction score per row is retained. This avoids
    materializing a full rows-by-features error matrix for large CSV uploads.
    """
    selected_threshold = model.threshold if threshold is None else threshold
    if selected_threshold is None or not np.isfinite(selected_threshold):
        raise ValueError("Choose a threshold from validation data before classifying records.")
    if batch_size < 1:
        raise ValueError("batch_size must be a positive integer.")

    frame = _to_frame(X, model.feature_names, validate_values=False)
    scores = np.empty(len(frame), dtype=np.float64)
    model.network.eval()
    step = int(batch_size)
    with torch.no_grad():
        for start in range(0, len(frame), step):
            end = min(start + step, len(frame))
            values = frame.iloc[start:end].to_numpy(dtype=np.float32)
            if not np.isfinite(values).all():
                raise ValueError(
                    "Model features must be finite and imputed before training or scoring."
                )
            scaled = model.scaler.transform(values).astype(np.float32)
            batch = torch.from_numpy(scaled).to(model.device)
            reconstructed = model.network(batch)
            scores[start:end] = (
                (batch - reconstructed).square().mean(dim=1).cpu().numpy()
            )
            if progress_callback is not None:
                progress_callback(end / len(frame))

    predicted = (scores >= float(selected_threshold)).astype(np.int64)
    return pd.DataFrame(
        {
            "anomaly_score": scores,
            "predicted": predicted,
            "status": np.where(predicted == 1, "Suspicious", "Normal"),
        },
        index=frame.index,
    )


def save_autoencoder_checkpoint(model: AutoencoderModel, path: str | Path) -> None:
    """Save weights and plain metadata; no executable Python objects are pickled."""
    checkpoint_path = Path(path)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "format_version": 1,
            "input_dim": len(model.feature_names),
            "feature_names": list(model.feature_names),
            "hidden_dims": list(model.hidden_dims),
            "latent_dim": model.latent_dim,
            "state_dict": {
                name: value.detach().cpu()
                for name, value in model.network.state_dict().items()
            },
            "scaler_mean": torch.as_tensor(model.scaler.mean_, dtype=torch.float64),
            "scaler_var": torch.as_tensor(model.scaler.var_, dtype=torch.float64),
            "scaler_scale": torch.as_tensor(model.scaler.scale_, dtype=torch.float64),
            "scaler_samples_seen": torch.as_tensor(
                np.asarray(model.scaler.n_samples_seen_), dtype=torch.int64
            ),
            "history": model.history,
            "threshold": model.threshold,
            "training_seconds": model.training_seconds,
            "best_validation_loss": model.best_validation_loss,
        },
        checkpoint_path,
    )


def load_autoencoder_checkpoint(
    path: str | Path,
    *,
    device: str = "cpu",
) -> AutoencoderModel:
    """Load a checkpoint using PyTorch's restricted weights-only loader."""
    selected_device = torch.device(device)
    if selected_device.type == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA was requested but is not available in this environment.")
    checkpoint = torch.load(path, map_location="cpu", weights_only=True)
    if checkpoint.get("format_version") != 1:
        raise ValueError("Unsupported autoencoder checkpoint format.")

    feature_names = tuple(str(name) for name in checkpoint["feature_names"])
    hidden_dims = tuple(int(width) for width in checkpoint["hidden_dims"])
    latent_dim = int(checkpoint["latent_dim"])
    network = _DeepAutoencoder(
        input_dim=int(checkpoint["input_dim"]),
        hidden_dims=hidden_dims,
        latent_dim=latent_dim,
    )
    network.load_state_dict(checkpoint["state_dict"])
    network.to(selected_device)
    network.eval()

    scaler = StandardScaler()
    scaler.mean_ = checkpoint["scaler_mean"].numpy()
    scaler.var_ = checkpoint["scaler_var"].numpy()
    scaler.scale_ = checkpoint["scaler_scale"].numpy()
    scaler.n_features_in_ = len(feature_names)
    samples_seen = checkpoint["scaler_samples_seen"].numpy()
    scaler.n_samples_seen_ = int(samples_seen) if samples_seen.ndim == 0 else samples_seen

    history = {
        str(name): [float(value) for value in values]
        for name, values in checkpoint["history"].items()
    }
    threshold = checkpoint["threshold"]
    return AutoencoderModel(
        network=network,
        scaler=scaler,
        feature_names=feature_names,
        hidden_dims=hidden_dims,
        latent_dim=latent_dim,
        device=selected_device,
        history=history,
        threshold=None if threshold is None else float(threshold),
        training_seconds=float(checkpoint["training_seconds"]),
        best_validation_loss=float(checkpoint["best_validation_loss"]),
    )
