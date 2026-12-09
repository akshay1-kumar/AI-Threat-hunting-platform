
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATA_FILE = (
    PROJECT_ROOT
    / "dataset"
    / "CIC-IDS2018"
    / "sample"
    / "Wednesday-14-02_sample_100k.csv"
)

print("\n========== CIC-IDS2018 SAMPLE INSPECTION ==========")

df = pd.read_csv(DATA_FILE, low_memory=False)

print("\n1. DATASET SHAPE")
print("Rows:", f"{df.shape[0]:,}")
print("Columns:", df.shape[1])

print("\n2. COLUMN NAMES")
for index, column in enumerate(df.columns, start=1):
    print(f"{index:02}. {column}")

print("\n3. DATA TYPES")
print(df.dtypes.value_counts())

print("\n4. LABEL DISTRIBUTION")
print(df["Label"].value_counts())

print("\n5. MISSING VALUES")
missing = df.isnull().sum()
print(missing[missing > 0].sort_values(ascending=False))

print("\n6. INFINITE VALUES")
numeric_df = df.select_dtypes(include=np.number)

infinite_counts = np.isinf(numeric_df).sum()
print(infinite_counts[infinite_counts > 0])

print("\n7. DUPLICATE ROWS")
print("Duplicates:", df.duplicated().sum())

print("\n8. SAMPLE PREVIEW")
print(df.head())

print("\nINSPECTION COMPLETED!")
