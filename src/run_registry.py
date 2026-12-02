"""Saved detection-run configurations for reproducibility.

Each run directory under models/runs/<run_id>/ holds:
* config.json      - model, parameters, seeds, reference sampling, features,
                     threshold, dataset SHA-256, result summary, library versions
* autoencoder.pt   - PyTorch weights + scaler (autoencoder runs only), saved
                     with plain tensors and loaded with weights_only=True

Isolation Forest models are not pickled: loading pickles can execute code.
They are reproduced exactly by retraining with the recorded seed, sampling,
and parameters on the same dataset (checked with the recorded SHA-256).
"""

from __future__ import annotations

import json
import os
import platform
import re
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_RUNS_DIR = Path(__file__).resolve().parents[1] / "models" / "runs"


def runs_directory(runs_dir: str | Path | None = None) -> Path:
    """Explicit folder, else $MODEL_RUNS_DIR (read at call time), else models/runs."""
    return Path(runs_dir or os.environ.get("MODEL_RUNS_DIR") or DEFAULT_RUNS_DIR)
_RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-z0-9-]{1,40}$")
SETTING_KEYS = (
    "detection_model_choice",
    "training_row_cap",
    "if_contamination",
    "torch_detection_epochs",
    "torch_detection_percentile",
)


def environment_versions() -> dict:
    import numpy
    import pandas
    import sklearn

    versions = {
        "python": platform.python_version(),
        "numpy": numpy.__version__,
        "pandas": pandas.__version__,
        "scikit-learn": sklearn.__version__,
    }
    try:
        import torch

        versions["torch"] = torch.__version__
    except ImportError:  # pragma: no cover - torch is a project dependency
        versions["torch"] = None
    return versions


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")[:40] or "run"


def save_run(config: dict, *, autoencoder=None, runs_dir: str | Path | None = None) -> str:
    runs_dir = runs_directory(runs_dir)
    created = datetime.now(timezone.utc)
    run_id = f"{created.strftime('%Y%m%dT%H%M%SZ')}-{_slug(config.get('model', 'run'))}"
    directory = Path(runs_dir) / run_id
    suffix = 1
    while directory.exists():
        suffix += 1
        run_id = f"{created.strftime('%Y%m%dT%H%M%SZ')}-{_slug(config.get('model', 'run'))}-{suffix}"
        directory = Path(runs_dir) / run_id
    directory.mkdir(parents=True)
    payload = {
        "run_id": run_id,
        "created_at": created.isoformat(timespec="seconds"),
        "environment": environment_versions(),
        **config,
    }
    if autoencoder is not None:
        from src.torch_autoencoder import save_autoencoder_checkpoint

        save_autoencoder_checkpoint(autoencoder, directory / "autoencoder.pt")
        payload["artifacts"] = ["autoencoder.pt"]
    (directory / "config.json").write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return run_id


def _run_directory(run_id: str, runs_dir: str | Path | None) -> Path:
    if not _RUN_ID.fullmatch(str(run_id)):
        raise ValueError("Invalid run id.")
    return runs_directory(runs_dir) / run_id


def load_run_config(run_id: str, *, runs_dir: str | Path | None = None) -> dict:
    return json.loads((_run_directory(run_id, runs_dir) / "config.json").read_text(encoding="utf-8"))


def load_run_autoencoder(run_id: str, *, runs_dir: str | Path | None = None):
    from src.torch_autoencoder import load_autoencoder_checkpoint

    return load_autoencoder_checkpoint(_run_directory(run_id, runs_dir) / "autoencoder.pt")


def list_runs(*, runs_dir: str | Path | None = None, limit: int = 100) -> list[dict]:
    base = runs_directory(runs_dir)
    if not base.exists():
        return []
    runs = []
    for directory in sorted(base.iterdir(), reverse=True):
        if not directory.is_dir() or not _RUN_ID.fullmatch(directory.name):
            continue
        try:
            runs.append(json.loads((directory / "config.json").read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
        if len(runs) >= limit:
            break
    return runs


def dashboard_settings(config: dict) -> dict:
    """Widget values that recreate a saved run on the Threat Dashboard."""
    settings = config.get("dashboard_settings", {})
    return {key: settings[key] for key in SETTING_KEYS if key in settings}
