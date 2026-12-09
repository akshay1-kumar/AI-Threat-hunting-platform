
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

from src.data_loader import load_csv
from src.preprocessor import clean_input

# --------------------------------------------------
# 1. LOAD AND CLEAN DATA
# --------------------------------------------------

DATASET = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

df = clean_input(load_csv(DATASET))
df = df.drop_duplicates().reset_index(drop=True)

label_col = "Label"

labels = df[label_col].astype(str).str.strip()

# Reproduce the original 60/20/20 stratified split.
train_df, temporary_df = train_test_split(
    df,
    test_size=0.40,
    random_state=42,
    stratify=labels
)

train_benign = train_df[
    train_df[label_col].astype(str).str.strip().str.lower()
    == "benign"
].copy()

# --------------------------------------------------
# 2. SEPARATE PORT-ZERO AND NORMAL BENIGN RECORDS
# --------------------------------------------------

train_benign["Dst Port"] = pd.to_numeric(
    train_benign["Dst Port"],
    errors="coerce"
)

port_zero = train_benign[
    train_benign["Dst Port"] == 0
].copy()

non_port_zero = train_benign[
    train_benign["Dst Port"] != 0
].copy()

print("\n========== DATASET SUMMARY ==========")
print("Benign training records:", len(train_benign))
print("Port-zero records:", len(port_zero))
print("Non-port-zero records:", len(non_port_zero))

# --------------------------------------------------
# 3. SELECT USEFUL COLUMNS
# --------------------------------------------------

desired_columns = [
    "Timestamp",
    "Src IP",
    "Dst IP",
    "Src Port",
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Flow IAT Mean",
    "Flow IAT Min",
    "Flow IAT Max",
    "Idle Mean",
    "Idle Min",
    "Idle Max",
    "Label",
]

available_columns = [
    column for column in desired_columns
    if column in train_benign.columns
]

print("\nAvailable investigation columns:")
print(available_columns)

# --------------------------------------------------
# 4. SELECT REPRESENTATIVE RECORDS
# --------------------------------------------------

def select_records(group, group_name):
    group = group.copy()

    group["Flow Duration"] = pd.to_numeric(
        group["Flow Duration"],
        errors="coerce"
    )

    # Five records closest to the median duration.
    median_duration = group["Flow Duration"].median()

    median_records = (
        group.assign(
            median_distance=(
                group["Flow Duration"] - median_duration
            ).abs()
        )
        .sort_values("median_distance")
        .head(5)
        .drop(columns="median_distance")
    )

    # Five records with the longest durations.
    longest_records = group.nlargest(
        5,
        "Flow Duration"
    )

    selected = pd.concat(
        [median_records, longest_records]
    ).drop_duplicates()

    selected = selected[available_columns]

    print(f"\n========== {group_name} ==========")
    print(selected.to_string(index=False))

    return selected


port_zero_sample = select_records(
    port_zero,
    "PORT-ZERO BENIGN RECORDS"
)

normal_sample = select_records(
    non_port_zero,
    "ORDINARY BENIGN RECORDS"
)

# --------------------------------------------------
# 5. SAVE RESULTS
# --------------------------------------------------

output_dir = Path("results/CIC-IDS2018")
output_dir.mkdir(parents=True, exist_ok=True)

port_zero_sample.to_csv(
    output_dir / "port_zero_representative_records.csv",
    index=False
)

normal_sample.to_csv(
    output_dir / "normal_benign_representative_records.csv",
    index=False
)

print("\n========== INVESTIGATION COMPLETED ==========")
print("Saved port-zero records:")
print(output_dir / "port_zero_representative_records.csv")

print("Saved ordinary benign records:")
print(output_dir / "normal_benign_representative_records.csv")
