
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import load_csv
from src.feature_selector import select_features
from src.anomaly_detector import detect_anomalies


def main():

    dataset_path = (
        PROJECT_ROOT
        / "dataset"
        / "sample"
        / "test_network_traffic.csv"
    )

    
    df = load_csv(dataset_path)

    
    features, report = select_features(df)

    
    results, model = detect_anomalies(
        features,
        contamination=0.20
    )

    print("\n========== ISOLATION FOREST RESULTS ==========")

    print("\nTotal records:", len(results))

    print(
        "Normal records:",
        (results["prediction"] == 1).sum()
    )

    print(
        "Suspicious records:",
        (results["prediction"] == -1).sum()
    )

    print("\nDetailed results:")
    print(
        results[
            ["status", "anomaly_score"]
        ].to_string()
    )

    print("\n========== TEST COMPLETED SUCCESSFULLY ==========")


if __name__ == "__main__":
    main()
