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
from sklearn.model_selection import StratifiedGroupKFold


# =====================================================
# PATHS
# =====================================================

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


# =====================================================
# FEATURES
# =====================================================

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


# =====================================================
# LOAD DATASET
# =====================================================

def load_dataset():

    print("\nLoading lexical dataset...")

    df = pd.read_csv(DATASET_PATH)

    print(f"Original rows: {len(df):,}")

    required = ["url", "label"] + FEATURE_COLUMNS

    missing = [
        column
        for column in required
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}"
        )

    df = df[required].copy()

    df = df.dropna(
        subset=FEATURE_COLUMNS + ["label"]
    )

    df = df[
        df["label"].isin([0, 1])
    ].copy()

    df = df.drop_duplicates(
        subset=["url"]
    )

    print(f"Rows after cleaning: {len(df):,}")

    print("\nClass distribution:")
    print(df["label"].value_counts().sort_index())

    return df


# =====================================================
# BALANCE DATASET
# =====================================================

def build_training_set(df):

    print("\nBalancing dataset...")

    legitimate = df[
        df["label"] == 0
    ].copy()

    phishing = df[
        df["label"] == 1
    ].copy()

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

    print("\nTraining dataset:")

    print(
        f"Legitimate: {(balanced['label'] == 0).sum():,}"
    )

    print(
        f"Phishing: {(balanced['label'] == 1).sum():,}"
    )

    print(f"Total: {len(balanced):,}")

    return balanced


# =====================================================
# GROUP-BASED TRAIN TEST SPLIT
# =====================================================

def create_group_split(df):

    X = df[FEATURE_COLUMNS]
    y = df["label"]

    # Identical feature combinations receive
    # the same group ID.

    groups = pd.util.hash_pandas_object(
        X,
        index=False
    )

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    train_indices, test_indices = next(
        splitter.split(
            X,
            y,
            groups=groups
        )
    )

    X_train = X.iloc[train_indices]
    X_test = X.iloc[test_indices]

    y_train = y.iloc[train_indices]
    y_test = y.iloc[test_indices]

    train_groups = set(
        groups.iloc[train_indices]
    )

    test_groups = set(
        groups.iloc[test_indices]
    )

    overlap = train_groups.intersection(
        test_groups
    )

    if overlap:
        raise ValueError(
            "Data leakage detected: "
            "identical feature groups overlap."
        )

    print("\nGROUP-BASED SPLIT")

    print(f"Training rows: {len(X_train):,}")
    print(f"Testing rows: {len(X_test):,}")

    print(
        f"Training groups: {len(train_groups):,}"
    )

    print(
        f"Testing groups: {len(test_groups):,}"
    )

    print("Overlapping groups: 0")

    return X_train, X_test, y_train, y_test


# =====================================================
# TRAIN RANDOM FOREST
# =====================================================

def train():

    os.makedirs(
        MODEL_DIR,
        exist_ok=True
    )

    df = load_dataset()

    df = build_training_set(df)

    X_train, X_test, y_train, y_test = (
        create_group_split(df)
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

    model.fit(
        X_train,
        y_train
    )

    # =================================================
    # EVALUATION
    # =================================================

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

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
    print("LEXICAL RANDOM FOREST RESULTS")
    print("=" * 60)

    print(f"Accuracy : {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall   : {recall * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=[
                "LEGITIMATE",
                "PHISHING"
            ],
            zero_division=0
        )
    )

    print("Confusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1]
        )
    )

    # =================================================
    # FEATURE IMPORTANCE
    # =================================================

    print("\nFEATURE IMPORTANCE")

    importance = pd.Series(
        model.feature_importances_,
        index=FEATURE_COLUMNS
    ).sort_values(ascending=False)

    print(
        importance.to_string()
    )

    # =================================================
    # SAVE MODEL
    # =================================================

    package = {
        "model": model,
        "features": FEATURE_COLUMNS,

        "label_meaning": {
            0: "LEGITIMATE",
            1: "PHISHING"
        },

        "evaluation_split": (
            "StratifiedGroupKFold"
        ),

        "n_estimators": 400
    }

    joblib.dump(
        package,
        MODEL_PATH
    )

    print("\n" + "=" * 60)
    print("LEXICAL MODEL SAVED")
    print("=" * 60)

    print(MODEL_PATH)

    print("\nTraining complete.")


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":
    train()