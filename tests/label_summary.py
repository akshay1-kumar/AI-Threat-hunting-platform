
from pathlib import Path
from collections import Counter
import pandas as pd
import sys

sys.stdout.reconfigure(encoding="utf-8")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_ROOT = PROJECT_ROOT / "dataset"

LABEL_COLUMNS = {
    "label",
    "attack_cat",
    "attack label",
    "class",
    "category",
    "target"
}

CHUNK_SIZE = 100000


def clean_column_names(df):
    df.columns = (
        df.columns.astype(str)
        .str.replace("\ufeff", "", regex=False)
        .str.strip()
    )
    return df


def inspect_labels(file_path):

    print("\n" + "=" * 65)
    print("DATASET:", file_path.name)
    print("=" * 65)

    try:

        header = pd.read_csv(
            file_path,
            nrows=0,
            low_memory=False,
            skipinitialspace=True
        )

        header = clean_column_names(header)

        label_columns = [
            column for column in header.columns
            if column.lower() in LABEL_COLUMNS
        ]

        if not label_columns:
            print("No recognised label column.")
            return

        counts = {
            column: Counter()
            for column in label_columns
        }

        total_records = 0

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False,
            skipinitialspace=True
        ):

            chunk = clean_column_names(chunk)

            total_records += len(chunk)

            for column in label_columns:

                if column not in chunk.columns:
                    continue

                values = (
                    chunk[column]
                    .astype("string")
                    .fillna("MISSING")
                    .str.strip()
                )

                counts[column].update(
                    values.value_counts().to_dict()
                )

        print("Total records:", f"{total_records:,}")

        for column, distribution in counts.items():

            print(f"\nLabel column: {column}")

            for label, count in distribution.most_common():

                percentage = count / total_records * 100

                print(
                    f"{label}: {count:,} "
                    f"({percentage:.2f}%)"
                )

    except Exception as error:

        print("Inspection failed:", error)


def main():

    csv_files = sorted(DATASET_ROOT.rglob("*.csv"))

    print("Datasets found:", len(csv_files))

    for file_path in csv_files:
        inspect_labels(file_path)


if __name__ == "__main__":
    main()
