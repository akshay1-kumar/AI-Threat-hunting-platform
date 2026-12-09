
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATASET_DIR = PROJECT_ROOT / "dataset" / "CIC-IDS2018"


def inspect_dataset(file_path):

    print("\n" + "=" * 75)
    print("DATASET:", file_path.name)
    print("=" * 75)

    # Read only the header first
    header = pd.read_csv(
        file_path,
        nrows=0,
        encoding="utf-8-sig",
        skipinitialspace=True
    )

    columns = header.columns.astype(str).str.strip()

    print("\nTotal columns:", len(columns))
    print("First 15 columns:", columns[:15].tolist())

    # Identify the label column
    label_columns = [
        column for column in columns
        if column.strip().lower() in {
            "label", "class", "attack", "category"
        }
    ]

    if not label_columns:
        print("WARNING: No recognized label column found.")
        return

    label_column = label_columns[0]

    print("Label column:", label_column)

    # Count labels without loading the entire CSV
    label_counts = {}
    total_records = 0

    reader = pd.read_csv(
        file_path,
        chunksize=100_000,
        low_memory=False,
        encoding="utf-8-sig",
        skipinitialspace=True,
        usecols=[label_column]
    )

    for chunk in reader:

        labels = (
            chunk[label_column]
            .astype("string")
            .str.strip()
            .fillna("MISSING")
        )

        counts = labels.value_counts()

        for label, count in counts.items():
            label_counts[label] = (
                label_counts.get(label, 0) + int(count)
            )

        total_records += len(chunk)

    print("\nTotal records:", f"{total_records:,}")
    print("\nAttack / label distribution:")

    for label, count in sorted(
        label_counts.items(),
        key=lambda item: item[1],
        reverse=True
    ):

        percentage = count / total_records * 100

        print(
            f"{label}: {count:,} ({percentage:.2f}%)"
        )


def main():

    files = sorted(DATASET_DIR.glob("*.csv"))

    print("CIC-IDS2018 DATASET INSPECTION")
    print("Files found:", len(files))

    for file_path in files:

        try:
            inspect_dataset(file_path)

        except Exception as error:
            print("\nERROR:", file_path.name)
            print(error)


if __name__ == "__main__":
    main()
