
import pandas as pd
from pathlib import Path

from src.data_loader import load_csv
from src.preprocessor import clean_input

DATASET = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)

df = clean_input(load_csv(DATASET))
df = df.drop_duplicates().reset_index(drop=True)

df["Dst Port"] = pd.to_numeric(
    df["Dst Port"], errors="coerce"
)
df["Protocol"] = pd.to_numeric(
    df["Protocol"], errors="coerce"
)

port_zero = df[
    (df["Dst Port"] == 0) &
    (df["Protocol"] == 0)
].copy()

print("\n========== PORT ZERO LABEL DISTRIBUTION ==========")
print(port_zero["Label"].value_counts(dropna=False).to_string())

print("\n========== LABEL PERCENTAGES ==========")
print(
    (port_zero["Label"].value_counts(normalize=True) * 100)
    .round(2)
    .to_string()
)

print("\n========== COMPARISON WITH OTHER TRAFFIC ==========")

other = df[
    ~((df["Dst Port"] == 0) & (df["Protocol"] == 0))
]

comparison = pd.DataFrame({
    "Port-zero/protocol-zero": port_zero["Label"].value_counts(),
    "Other traffic": other["Label"].value_counts()
}).fillna(0).astype(int)

print(comparison.to_string())

output = Path("results/CIC-IDS2018")
output.mkdir(parents=True, exist_ok=True)

comparison.to_csv(
    output / "port_zero_label_comparison.csv"
)

print("\nSaved: results/CIC-IDS2018/port_zero_label_comparison.csv")
