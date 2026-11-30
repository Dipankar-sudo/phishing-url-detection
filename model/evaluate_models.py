import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


# =====================================================
# PATHS
# =====================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_DIR = os.path.join(BASE_DIR, "model")


# =====================================================
# EVALUATION FUNCTION
# =====================================================

def evaluate_model(name, model, X_test, y_test,
                   phishing_label, labels, target_names):

    predictions = model.predict(X_test)

    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    print(
        f"Accuracy : {accuracy_score(y_test, predictions) * 100:.2f}%"
    )

    print(
        f"Precision: {precision_score(y_test, predictions, pos_label=phishing_label, zero_division=0) * 100:.2f}%"
    )

    print(
        f"Recall   : {recall_score(y_test, predictions, pos_label=phishing_label, zero_division=0) * 100:.2f}%"
    )

    print(
        f"F1 Score : {f1_score(y_test, predictions, pos_label=phishing_label, zero_division=0) * 100:.2f}%"
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            labels=labels,
            target_names=target_names,
            zero_division=0
        )
    )

    print("Confusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions,
            labels=labels
        )
    )


# =====================================================
# ORIGINAL MODEL EVALUATION
# =====================================================

def evaluate_original_model():

    print("\nLoading original dataset...")

    path = os.path.join(
        DATASET_DIR,
        "phishingData.csv"
    )

    df = pd.read_csv(path)

    df.columns = df.columns.astype(str).str.strip()

    unwanted = [
        c for c in df.columns
        if c.lower().startswith("unnamed")
        or c.lower() == "index"
    ]

    df = df.drop(columns=unwanted)

    df = df.drop_duplicates()

    X = df.drop("Result", axis=1)
    y = df["Result"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    model = joblib.load(
        os.path.join(
            MODEL_DIR,
            "phishing_model.pkl"
        )
    )

    X_test = X_test[
        model.feature_names_in_
    ]

    evaluate_model(
        "ORIGINAL 30-FEATURE RANDOM FOREST",
        model,
        X_test,
        y_test,
        phishing_label=-1,
        labels=[-1, 1],
        target_names=["PHISHING", "LEGITIMATE"]
    )


# =====================================================
# LEXICAL MODEL EVALUATION
# =====================================================

def evaluate_lexical_model():

    print("\nLoading lexical dataset...")

    path = os.path.join(
        DATASET_DIR,
        "phishing_features.csv"
    )

    df = pd.read_csv(path)

    features = [
        "url_length",
        "num_dots",
        "has_https",
        "has_ip",
        "num_subdirs",
        "num_params",
        "suspicious_words",
        "special_char_count",
        "digits_count",
        "entropy"
    ]

    required = ["url", "label"] + features

    df = df[required].copy()

    df = df.dropna(
        subset=features + ["label"]
    )

    df = df[
        df["label"].isin([0, 1])
    ].copy()

    df = df.drop_duplicates(
        subset=["url"]
    )

    legitimate = df[df["label"] == 0]
    phishing = df[df["label"] == 1]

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

    X = balanced[features]
    y = balanced["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    package = joblib.load(
        os.path.join(
            MODEL_DIR,
            "lexical_phishing_model.pkl"
        )
    )

    model = package["model"]

    X_test = X_test[
        package["features"]
    ]

    evaluate_model(
        "LEXICAL 10-FEATURE RANDOM FOREST",
        model,
        X_test,
        y_test,
        phishing_label=1,
        labels=[0, 1],
        target_names=["LEGITIMATE", "PHISHING"]
    )


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":

    print("\n")
    print("=" * 65)
    print("       PHISHGUARD - MODEL EVALUATION")
    print("=" * 65)

    evaluate_original_model()

    evaluate_lexical_model()

    print("\n")
    print("=" * 65)
    print("             EVALUATION COMPLETE")
    print("=" * 65)