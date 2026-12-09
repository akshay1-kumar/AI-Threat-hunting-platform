
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_ROOT = PROJECT_ROOT / "dataset"

LABEL_KEYWORDS = [
    "label",
    "attack",
    "class",
    "category",
    "target",
    "traffic_type"
]


def inspect_dataset(file_path):

    print("\n" + "=" * 70)
    print("DATASET:", file_path.name)
    print("=" * 70)

    try:

        df = pd.read_csv(
            file_path,
            nrows=5,
            low_memory=False
        )

        columns = df.columns.astype(str).str.strip()

        print("\nTotal columns:", len(columns))

        print("\nColumn names:")

        for index, column in enumerate(columns, start=1):
            print(f"{index}. {column}")

        possible_labels = [
            column
            for column in columns
            if any(
                keyword in column.lower()
                for keyword in LABEL_KEYWORDS
            )
        ]

        print("\nPossible label columns:")

        if possible_labels:

            for column in possible_labels:
                print("-", column)

                if column in df.columns:
                    print(
                        "  Sample values:",
                        df[column].dropna().unique()[:5].tolist()
                    )

        else:

            print("No obvious label column found.")

        print("\nFirst five rows:")
        print(df.head().to_string(index=False))

    except Exception as error:

        print("\nUnable to inspect dataset:", error)


def main():

    if not DATASET_ROOT.exists():
        print("Dataset folder does not exist.")
        return

    csv_files = list(DATASET_ROOT.rglob("*.csv"))

    if not csv_files:
        print("No CSV datasets found inside dataset folder.")
        return

    print("CSV files found:", len(csv_files))

    for file_path in csv_files:
        inspect_dataset(file_path)


if __name__ == "__main__":
    main()
