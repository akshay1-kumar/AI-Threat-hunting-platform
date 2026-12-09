
import sys
from pathlib import Path

import numpy as np
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]

SOURCE_FILE = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
)

OUTPUT_FILE = (
    OUTPUT_DIR
    / "Wednesday-14-02_sample_100k.csv"
)

SAMPLE_SIZE = 100_000
CHUNK_SIZE = 50_000
RANDOM_SEED = 42


def find_label_column(file_path):

    header = pd.read_csv(
        file_path,
        nrows=0,
        encoding="utf-8-sig"
    )

    for column in header.columns:
        if str(column).strip().lower() == "label":
            return column

    raise ValueError("Label column not found.")


def calculate_quotas(label_counts):

    total = sum(label_counts.values())

    if SAMPLE_SIZE > total:
        raise ValueError("Sample size exceeds available records.")

    labels = list(label_counts.keys())

    # Proportional allocation
    raw_quotas = {
        label: (label_counts[label] / total) * SAMPLE_SIZE
        for label in labels
    }

    quotas = {
        label: int(np.floor(raw_quotas[label]))
        for label in labels
    }

    # Distribute remaining records using largest remainders
    remaining = SAMPLE_SIZE - sum(quotas.values())

    labels_by_remainder = sorted(
        labels,
        key=lambda label: (
            raw_quotas[label] - quotas[label]
        ),
        reverse=True
    )

    for label in labels_by_remainder[:remaining]:
        quotas[label] += 1

    return quotas


def main():

    if not SOURCE_FILE.exists():
        raise FileNotFoundError(
            f"Source dataset not found: {SOURCE_FILE}"
        )

    if OUTPUT_FILE.exists() and "--force" not in sys.argv[1:]:
        raise SystemExit(
            f"{OUTPUT_FILE} already exists and was not changed. "
            "Re-run with --force to regenerate it."
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(RANDOM_SEED)

    print("\n========== CIC-IDS2018 SAMPLE CREATION ==========")

    print("Source:", SOURCE_FILE.name)
    print("Target sample size:", SAMPLE_SIZE)

    label_column = find_label_column(SOURCE_FILE)

    print("Label column:", label_column)

    # ------------------------------------------------
    # PASS 1: Count valid records in each category
    # ------------------------------------------------

    print("\n========== PASS 1: COUNT LABELS ==========")

    label_counts = {}
    total_valid_records = 0

    reader = pd.read_csv(
        SOURCE_FILE,
        usecols=[label_column],
        chunksize=100_000,
        low_memory=False,
        encoding="utf-8-sig",
        skipinitialspace=True
    )

    for chunk in reader:

        labels = (
            chunk[label_column]
            .astype("string")
            .str.strip()
        )

        # Remove repeated header rows and empty labels
        labels = labels[
            labels.notna()
            & (labels.str.lower() != "label")
            & (labels != "")
        ]

        counts = labels.value_counts()

        for label, count in counts.items():
            label_counts[label] = (
                label_counts.get(label, 0) + int(count)
            )

        total_valid_records += len(labels)

    if not label_counts:
        raise ValueError("No valid labels found.")

    print("Valid records:", f"{total_valid_records:,}")

    print("\nOriginal label distribution:")

    for label, count in label_counts.items():
        print(f"{label}: {count:,}")

    # Calculate proportional sample sizes
    quotas = calculate_quotas(label_counts)

    print("\n========== SAMPLE QUOTAS ==========")

    for label, quota in quotas.items():
        print(f"{label}: {quota:,}")

    # ------------------------------------------------
    # PASS 2: Uniform random sampling within each class
    # ------------------------------------------------

    print("\n========== PASS 2: RANDOM SAMPLING ==========")

    reservoirs = {
        label: pd.DataFrame()
        for label in quotas
    }

    processed_records = 0

    reader = pd.read_csv(
        SOURCE_FILE,
        chunksize=CHUNK_SIZE,
        low_memory=False,
        encoding="utf-8-sig",
        skipinitialspace=True
    )

    for chunk in reader:

        chunk.columns = (
            chunk.columns.astype(str).str.strip()
        )

        # Remove repeated header rows and empty labels
        labels = (
            chunk[label_column]
            .astype("string")
            .str.strip()
        )

        valid_mask = (
            labels.notna()
            & (labels.str.lower() != "label")
            & (labels != "")
        )

        chunk = chunk.loc[valid_mask].copy()

        chunk[label_column] = labels.loc[valid_mask]

        processed_records += len(chunk)

        for label, quota in quotas.items():

            if quota == 0:
                continue

            class_rows = chunk[
                chunk[label_column] == label
            ].copy()

            if class_rows.empty:
                continue

            # Assign random priority to each row
            class_rows["__sample_key"] = rng.random(
                len(class_rows)
            )

            candidates = pd.concat(
                [reservoirs[label], class_rows],
                ignore_index=True
            )

            # Keep the rows with the smallest random priorities
            reservoirs[label] = candidates.nsmallest(
                quota,
                "__sample_key"
            )

        if processed_records % 200_000 < CHUNK_SIZE:
            print(
                "Processed:",
                f"{processed_records:,}",
                "records"
            )

    # Combine category samples
    sample = pd.concat(
        list(reservoirs.values()),
        ignore_index=True
    )

    # Remove internal sampling column
    sample = sample.drop(
        columns=["__sample_key"]
    )

    # Shuffle the final sample
    sample = sample.sample(
        frac=1,
        random_state=RANDOM_SEED
    ).reset_index(drop=True)

    if len(sample) != SAMPLE_SIZE:
        raise ValueError(
            f"Expected {SAMPLE_SIZE} records, "
            f"but obtained {len(sample)}."
        )

    # Save sample separately
    sample.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\n========== SAMPLE CREATED ==========")

    print("Output:", OUTPUT_FILE)
    print("Total records:", f"{len(sample):,}")
    print("Total columns:", len(sample.columns))

    print("\nSample label distribution:")

    print(
        sample[label_column].value_counts().to_string()
    )

    print("\nOriginal dataset remains unchanged.")

    print("\nSAMPLE CREATION COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
