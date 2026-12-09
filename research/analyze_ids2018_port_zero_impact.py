
import pandas as pd
from pathlib import Path

OUTPUT_DIR = Path("results/CIC-IDS2018")

FP_PATH = OUTPUT_DIR / "false_positive_records.csv"
TN_PATH = OUTPUT_DIR / "true_negative_records.csv"


def main():

    fp = pd.read_csv(FP_PATH)
    tn = pd.read_csv(TN_PATH)

    # Identify port-zero records
    fp["Dst Port"] = pd.to_numeric(
        fp["Dst Port"], errors="coerce"
    )

    tn["Dst Port"] = pd.to_numeric(
        tn["Dst Port"], errors="coerce"
    )

    fp_zero = fp[fp["Dst Port"] == 0]
    tn_zero = tn[tn["Dst Port"] == 0]

    fp_other = fp[fp["Dst Port"] != 0]
    tn_other = tn[tn["Dst Port"] != 0]

    print("\n========== PORT ZERO IMPACT ==========")

    print("\nOriginal evaluation:")
    print("False positives:", len(fp))
    print("True negatives:", len(tn))

    original_fpr = len(fp) / (len(fp) + len(tn))

    print(f"False-positive rate: {original_fpr * 100:.2f}%")

    print("\nPort-zero subgroup:")
    print("False positives:", len(fp_zero))
    print("True negatives:", len(tn_zero))

    print("\nNon-zero-port subgroup:")
    print("False positives:", len(fp_other))
    print("True negatives:", len(tn_other))

    subgroup_fpr = (
        len(fp_zero) / (len(fp_zero) + len(tn_zero))
    )

    print(f"\nPort-zero subgroup FPR: {subgroup_fpr * 100:.2f}%")

    other_fpr = (
        len(fp_other) / (len(fp_other) + len(tn_other))
    )

    print(f"Non-zero-port subgroup FPR: {other_fpr * 100:.2f}%")

    print("\n========== FALSE POSITIVE CONTRIBUTION ==========")

    contribution = len(fp_zero) / len(fp) * 100

    print(f"Port-zero share of all false positives: {contribution:.2f}%")

    print("\n========== INTERPRETATION ==========")

    print(
        "This is a subgroup analysis only. "
        "It does not establish that port-zero traffic is malicious "
        "or that it should be excluded from production."
    )


if __name__ == "__main__":
    main()
