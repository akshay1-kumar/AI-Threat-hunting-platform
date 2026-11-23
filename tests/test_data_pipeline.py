
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.feature_selector import select_features


def main():

    file_path = (
        PROJECT_ROOT
        / "dataset"
        / "sample"
        / "test_network_traffic.csv"
    )

    
    df = load_csv(file_path)

    print("\n========== DATASET INFORMATION ==========")
    print("Total records:", len(df))
    print("Total columns:", len(df.columns))
    print("\nOriginal columns:")
    print(df.columns.tolist())

    
    features, report = select_features(df)

    print("\n========== FEATURE SELECTION ==========")

    print("\nSelected features:")
    for feature in report["selected_features"]:
        print("-", feature)

    print("\nExcluded features:")
    for feature, reason in report["excluded_features"].items():
        print("-", feature, ":", reason)

    print("\n========== PROCESSED DATA ==========")
    print(features)

    print("\nMissing values remaining:")
    print(features.isnull().sum().sum())

    print("\nTEST COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
