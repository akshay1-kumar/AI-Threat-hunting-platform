from pathlib import Path

from src.data_loader import load_csv
from src.evaluator import evaluate_supervised_model


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "UNSW-NB15"
    / "UNSW_NB15_training-set.csv"
)


# Benchmark script (needs the local dataset file), not a unit test: guarded so
# `python -m unittest discover` can import it without running an evaluation.
def main():
    print("Loading UNSW-NB15 official training CSV...")
    df = load_csv(DATASET_PATH)

    print("Running duplicate-isolated 60/20/20 evaluation...")
    evaluation = evaluate_supervised_model(
        df=df,
        random_state=42,
    )

    if not evaluation["available"]:
        print("Evaluation unavailable:")
        print(evaluation["reason"])
        raise SystemExit(1)

    metrics = evaluation["metrics"]
    validation_metrics = evaluation["validation_metrics"]

    print("\n========== EVALUATION SETUP ==========")
    print("Dataset: UNSW-NB15 training-set.csv")
    print("Label column:", evaluation["label_column"])
    print("Label profile: binary label cross-checked against attack_cat")
    print("Model:", evaluation["evaluation_method"])
    print("Split strategy:", evaluation["split_strategy"])
    print("Training:", evaluation["training_records"])
    print("Validation:", evaluation["validation_records"])
    print("Testing:", evaluation["testing_records"])
    print("Selected numeric features:", len(evaluation["selected_features"]))

    print("\n========== VALIDATION PERFORMANCE ==========")
    for metric in ["accuracy", "precision", "recall", "f1_score"]:
        print(metric, f"{validation_metrics[metric] * 100:.2f}%")

    print("\n========== HELD-OUT TEST PERFORMANCE ==========")
    for metric in [
        "accuracy",
        "precision",
        "recall",
        "detection_rate",
        "f1_score",
        "false_positive_rate",
        "prediction_rate",
    ]:
        print(metric, f"{metrics[metric] * 100:.2f}%")

    print("\n========== CONFUSION MATRIX ==========")
    for name, value in metrics["confusion_matrix"].items():
        print(f"{name}: {value:,}")

    print("\nEvaluation completed.")


if __name__ == "__main__":
    main()
