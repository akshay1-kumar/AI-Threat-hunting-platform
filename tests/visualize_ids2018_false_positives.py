
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from pathlib import Path

OUTPUT_DIR = Path("results/CIC-IDS2018")

fp_path = OUTPUT_DIR / "false_positive_records.csv"
tn_path = OUTPUT_DIR / "true_negative_records.csv"

false_positives = pd.read_csv(fp_path)
true_negatives = pd.read_csv(tn_path)

features = [
    "Flow Duration",
    "Flow IAT Max",
    "Fwd IAT Max",
    "Fwd IAT Tot",
    "Idle Max",
    "Idle Mean"
]

for feature in features:

    if feature not in false_positives.columns:
        print("Missing feature:", feature)
        continue

    fp = pd.to_numeric(
        false_positives[feature],
        errors="coerce"
    ).replace([np.inf, -np.inf], np.nan).dropna()

    tn = pd.to_numeric(
        true_negatives[feature],
        errors="coerce"
    ).replace([np.inf, -np.inf], np.nan).dropna()

    # These network timing features should be nonnegative.
    fp = fp.clip(lower=0)
    tn = tn.clip(lower=0)

    # Apply log1p only for visualization.
    fp_log = np.log1p(fp)
    tn_log = np.log1p(tn)

    # Use identical bin boundaries for both groups.
    combined = np.concatenate([
        fp_log.to_numpy(),
        tn_log.to_numpy()
    ])

    bins = np.linspace(
        combined.min(),
        combined.max(),
        61
    )

    plt.figure(figsize=(10, 5))

    plt.hist(
        tn_log,
        bins=bins,
        density=True,
        alpha=0.6,
        label="Correctly identified benign"
    )

    plt.hist(
        fp_log,
        bins=bins,
        density=True,
        alpha=0.6,
        label="False positives"
    )

    plt.title(
        f"Log-scaled Feature Distribution: {feature}"
    )

    plt.xlabel(f"log(1 + {feature})")
    plt.ylabel("Density")

    plt.legend()
    plt.grid(alpha=0.2)
    plt.tight_layout()

    safe_name = (
        feature.lower()
        .replace(" ", "_")
        .replace("/", "_")
    )

    save_path = OUTPUT_DIR / (
        f"improved_false_positive_{safe_name}.png"
    )

    plt.savefig(save_path, dpi=150)
    plt.close()

    print("Saved:", save_path)

print("\nIMPROVED VISUALIZATION COMPLETED!")
