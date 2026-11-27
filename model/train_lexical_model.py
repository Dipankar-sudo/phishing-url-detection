import os
import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)
from sklearn.model_selection import train_test_split


BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATASET_PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_features.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

MODEL_PATH = os.path.join(
    MODEL_DIR, "lexical_phishing_model.pkl"
)


FEATURE_COLUMNS = [
    "url_length",
    "num_dots",
    "has_https",
    "has_ip",
    "num_subdirs",
    "num_params",
    "suspicious_words",
    "special_char_count",
    "digits_count",
    "entropy",
]


def load_dataset():
    print("\nLoading dataset...")
    df = pd.read_csv(DATASET_PATH)

    print(f"Original rows: {len(df):,}")

    required = ["url", "label"] + FEATURE_COLUMNS

    missing = [column for column in required if column not in df.columns]

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}"
        )

    df = df[required].copy()

    # Remove rows with missing model inputs.
    df = df.dropna(subset=FEATURE_COLUMNS + ["label"])

    # Keep only the two expected labels:
    # 0 = legitimate
    # 1 = phishing
    df = df[df["label"].isin([0, 1])].copy()

    # Remove duplicate URLs.
    df = df.drop_duplicates(subset=["url"])

    print(f"Rows after cleaning: {len(df):,}")

    print("\nOriginal class distribution:")
    print(df["label"].value_counts().sort_index())

    return df


def build_training_set(df):
    """
    The Kaggle dataset is extremely imbalanced:
    roughly 159K phishing vs 820 legitimate.

    We keep every legitimate URL and randomly sample a manageable
    subset of phishing URLs. The classifier also uses balanced
    class weights.
    """

    legitimate = df[df["label"] == 0].copy()
    phishing = df[df["label"] == 1].copy()

    # Use up to 10 phishing URLs for every legitimate URL.
    target_phishing = min(
        len(phishing),
        len(legitimate) * 10
    )

    phishing_sample = phishing.sample(
        n=target_phishing,
        random_state=42
    )

    balanced = pd.concat(
        [legitimate, phishing_sample],
        ignore_index=True
    )

    balanced = balanced.sample(
        frac=1,
        random_state=42
    ).reset_index(drop=True)

    print("\nTraining subset:")
    print(f"Legitimate: {len(legitimate):,}")
    print(f"Phishing used: {len(phishing_sample):,}")
    print(f"Total: {len(balanced):,}")

    return balanced


def train():
    os.makedirs(MODEL_DIR, exist_ok=True)

    df = load_dataset()
    df = build_training_set(df)

    X = df[FEATURE_COLUMNS]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining lexical Random Forest...")

    model = RandomForestClassifier(
        n_estimators=400,
        max_depth=18,
        min_samples_split=4,
        min_samples_leaf=1,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    precision = precision_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        pos_label=1,
        zero_division=0
    )

    print("\n" + "=" * 60)
    print("LEXICAL MODEL RESULTS")
    print("=" * 60)

    print(f"Accuracy : {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall   : {recall * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")

    print("\nClassification report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["LEGITIMATE", "PHISHING"],
            zero_division=0
        )
    )

    print("Confusion matrix:")
    print(confusion_matrix(y_test, predictions))

    print("\nFeature importance:")

    importance = pd.Series(
        model.feature_importances_,
        index=FEATURE_COLUMNS
    ).sort_values(ascending=False)

    print(importance.to_string())

    package = {
        "model": model,
        "features": FEATURE_COLUMNS,
        "label_meaning": {
            0: "LEGITIMATE",
            1: "PHISHING"
        }
    }

    joblib.dump(package, MODEL_PATH)

    print("\nModel saved to:")
    print(MODEL_PATH)

    print("\nTraining complete.")


if __name__ == "__main__":
    train()
