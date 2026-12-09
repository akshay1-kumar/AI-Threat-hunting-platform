
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

DATASET_PATH = Path(
    "dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv"
)


def main():

    df = pd.read_csv(DATASET_PATH, low_memory=False)

    df.columns = df.columns.astype(str).str.strip()

    df = df.replace([float("inf"), float("-inf")], float("nan"))
    df = df.dropna(subset=["Label"])
    df = df.drop_duplicates()

    df["Label"] = df["Label"].astype(str).str.strip()

    df = df[df["Label"].str.lower() != "label"].copy()

    y = (
        df["Label"].str.lower() != "benign"
    ).astype(int)

    X = df.drop(columns=["Label"])

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.40,
        stratify=y,
        random_state=42
    )

    X_validation, X_test, y_validation, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.50,
        stratify=y_temp,
        random_state=42
    )

    datasets = [
        ("Training", X_train, y_train),
        ("Validation", X_validation, y_validation),
        ("Testing", X_test, y_test)
    ]

    print("\n========== PORT ZERO DISTRIBUTION ==========")

    for dataset_name, features, labels in datasets:

        data = features.copy()

        data["actual"] = labels.to_numpy()

        data["traffic_type"] = data["actual"].map({
            0: "Benign",
            1: "Attack"
        })

        data["Dst Port"] = pd.to_numeric(
            data["Dst Port"],
            errors="coerce"
        )

        data["Protocol"] = pd.to_numeric(
            data["Protocol"],
            errors="coerce"
        )

        port_zero = data[data["Dst Port"] == 0]

        print(f"\n========== {dataset_name} ==========")

        print("Total records:", len(data))

        print("\nPort-zero records:")
        print(len(port_zero))

        print("\nPort-zero percentage:")
        print(
            f"{len(port_zero) / len(data) * 100:.4f}%"
        )

        print("\nPort-zero by traffic type:")
        print(
            port_zero["traffic_type"].value_counts()
        )

        print("\nProtocol distribution among port-zero records:")
        print(
            port_zero["Protocol"].value_counts()
        )

        print("\nPort-zero flow duration statistics:")

        print(
            port_zero["Flow Duration"].describe()
        )

    print("\nPORT ZERO DISTRIBUTION ANALYSIS COMPLETED!")


if __name__ == "__main__":
    main()
