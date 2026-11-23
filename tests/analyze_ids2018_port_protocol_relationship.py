
import pandas as pd
from pathlib import Path

from src.data_loader import load_csv
from src.preprocessor import clean_input

DATASET = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

df = clean_input(load_csv(DATASET))
df = df.drop_duplicates().reset_index(drop=True)

for column in [
    "Dst Port",
    "Protocol",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
]:
    df[column] = pd.to_numeric(df[column], errors="coerce")

print("\n========== PORT AND PROTOCOL RELATIONSHIP ==========")

print("\nDestination Port vs Protocol:")
print(pd.crosstab(df["Dst Port"], df["Protocol"]).to_string())

print("\nProtocol distribution:")
print(df["Protocol"].value_counts(dropna=False).to_string())

print("\nProtocol 0 records:")
protocol_zero = df[df["Protocol"] == 0]
print("Total:", len(protocol_zero))
print(
    "Destination port zero:",
    int((protocol_zero["Dst Port"] == 0).sum())
)
print(
    "Destination port non-zero:",
    int((protocol_zero["Dst Port"] != 0).sum())
)

print("\nDestination port zero records:")
port_zero = df[df["Dst Port"] == 0]
print("Total:", len(port_zero))
print(
    "Protocol zero:",
    int((port_zero["Protocol"] == 0).sum())
)
print(
    "Protocol non-zero:",
    int((port_zero["Protocol"] != 0).sum())
)

print("\n========== PACKET LENGTH CHECK ==========")

for name, group in [
    ("Protocol 0", protocol_zero),
    ("Port 0", port_zero),
]:
    print(f"\n{name}: {len(group)} records")

    for column in [
        "Tot Fwd Pkts",
        "Tot Bwd Pkts",
        "TotLen Fwd Pkts",
        "TotLen Bwd Pkts",
    ]:
        values = group[column]

        print(
            f"{column}: "
            f"zero={int((values == 0).sum())}, "
            f"nonzero={int((values != 0).sum())}, "
            f"missing={int(values.isna().sum())}"
        )

output = Path("results/CIC-IDS2018")
output.mkdir(parents=True, exist_ok=True)

pd.crosstab(
    df["Dst Port"],
    df["Protocol"]
).to_csv(output / "port_protocol_crosstab.csv")

print("\nSaved: results/CIC-IDS2018/port_protocol_crosstab.csv")
print("\nINVESTIGATION COMPLETED!")
