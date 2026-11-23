
import pandas as pd

from src.explainer import (
    calculate_feature_deviations,
    identify_known_patterns,
    explain_record
)


def main():

    benign_data = pd.DataFrame({
        "Dst Port": [53, 80, 443, 53, 80, 443],
        "Protocol": [17, 6, 6, 17, 6, 6],
        "Flow Duration": [100, 200, 300, 150, 250, 350],
        "Flow IAT Mean": [10, 20, 30, 15, 25, 35],
        "Label": ["Benign"] * 6
    })

    suspicious_record = pd.Series({
        "Dst Port": 0,
        "Protocol": 0,
        "Flow Duration": 100000,
        "Flow IAT Mean": 50000,
        "Label": "Benign"
    })

    print("\n========== FEATURE DEVIATIONS ==========")

    deviations = calculate_feature_deviations(
        suspicious_record,
        benign_data
    )

    print(deviations.to_string(index=False))

    print("\n========== KNOWN PATTERNS ==========")

    warnings = identify_known_patterns(
        suspicious_record
    )

    for warning in warnings:
        print(warning)

    print("\n========== COMPLETE EXPLANATION ==========")

    explanation = explain_record(
        suspicious_record,
        benign_data
    )

    assert not explanation["feature_deviations"].empty
    assert len(explanation["known_patterns"]) == 1

    print("All explanation tests passed!")


if __name__ == "__main__":
    main()
