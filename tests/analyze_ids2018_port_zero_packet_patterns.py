
import pandas as pd
from pathlib import Path

from sklearn.model_selection import train_test_split

from src.data_loader import load_csv
from src.preprocessor import clean_input

DATASET = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

df = clean_input(load_csv(DATASET))
df = df.drop_duplicates().reset_index(drop=True)

label_col = "Label"
labels = df[label_col].astype(str).str.strip()

benign_mask = labels.str.lower() == "benign"
benign_df = df[benign_mask].copy()

_, X_train = train_test_split(
    benign_df,
    test_size=0.20,
    random_state=42
)

# Reproduce the original stratified split instead of
# independently splitting benign records.
_, remaining = train_test_split(
    df,
    test_size=0.40,
    random_state=42,
    stratify=labels
)

train_df, _ = train_test_split(
    df,
    test_size=0.40,
    random_state=42,
    stratify=labels
)

# Reproduce the original 60/20/20 split.
train_df, temp_df = train_test_split(
    df,
    test_size=0.40,
    random_state=42,
    stratify=labels
)

train_benign = train_df[
    train_df[label_col].astype(str).str.strip().str.lower() == "benign"
].copy()

port_zero = train_benign[
    pd.to_numeric(train_benign["Dst Port"], errors="coerce") == 0
]

non_port_zero = train_benign[
    pd.to_numeric(train_benign["Dst Port"], errors="coerce") != 0
]

features = [
    "Protocol",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Flow Duration",
    "Flow IAT Mean",
    "Idle Mean",
]

for name, group in [
    ("PORT ZERO", port_zero),
    ("NON-PORT ZERO", non_port_zero),
]:
    print(f"\n========== {name} ==========")
    print("Records:", len(group))

    available = [c for c in features if c in group.columns]

    numeric = group[available].apply(
        pd.to_numeric,
        errors="coerce"
    )

    print("\nMedian values:")
    print(numeric.median().to_string())

    print("\nPacket count distribution:")
    for column in ["Tot Fwd Pkts", "Tot Bwd Pkts"]:
        if column in numeric:
            print(f"\n{column}:")
            print(numeric[column].value_counts().head(10).to_string())

    print("\nRecords with zero forward and backward packets:")
    if {"Tot Fwd Pkts", "Tot Bwd Pkts"}.issubset(numeric.columns):
        zero_packets = (
            (numeric["Tot Fwd Pkts"] == 0)
            & (numeric["Tot Bwd Pkts"] == 0)
        )
        print(int(zero_packets.sum()))

output_dir = Path("results/CIC-IDS2018")
output_dir.mkdir(parents=True, exist_ok=True)

summary = []

for name, group in [
    ("Port-zero", port_zero),
    ("Non-port-zero", non_port_zero),
]:
    for column in features:
        if column not in group.columns:
            continue

        values = pd.to_numeric(group[column], errors="coerce")

        summary.append({
            "group": name,
            "feature": column,
            "records": len(values),
            "median": values.median(),
            "mean": values.mean(),
            "zero_count": int((values == 0).sum()),
            "zero_percentage": float((values == 0).mean() * 100),
        })

pd.DataFrame(summary).to_csv(
    output_dir / "port_zero_packet_patterns.csv",
    index=False
)

print("\nSaved: results/CIC-IDS2018/port_zero_packet_patterns.csv")
