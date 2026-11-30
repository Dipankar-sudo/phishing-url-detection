
import os
import joblib
import pandas as pd
import numpy as np
import tldextract

from urllib.parse import urlparse

from sklearn.ensemble import RandomForestClassifier
from lightgbm import LGBMClassifier

from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    brier_score_loss,
    confusion_matrix,
    classification_report
)


# =====================================================
# PATHS
# =====================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATASET_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features_corrected.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

RF_PATH = os.path.join(
    MODEL_DIR,
    "lexical_rf_corrected.pkl"
)

LGBM_PATH = os.path.join(
    MODEL_DIR,
    "lexical_lightgbm_corrected.pkl"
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
    "entropy"
]


# =====================================================
# DOMAIN EXTRACTION
# =====================================================

def extract_domain(url):

    try:
        parsed = urlparse(
            str(url) if "://" in str(url)
            else "http://" + str(url)
        )

        hostname = parsed.hostname

        if not hostname:
            return "invalid-" + str(url)

        result = tldextract.extract(hostname)

        registered_domain = result.top_domain_under_public_suffix

        if registered_domain:
            return registered_domain.lower()

        # Fallback for IP addresses and local hosts.
        return hostname.lower()

    except Exception:
        return "invalid-" + str(url)


# =====================================================
# LOAD DATASET
# =====================================================

def load_dataset():

    print("\nLoading corrected dataset...")

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(DATASET_PATH)

    df = pd.read_csv(DATASET_PATH)

    required = ["url", "label"] + FEATURE_COLUMNS

    missing = [
        column for column in required
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing columns: {missing}"
        )

    df = df[required].copy()

    df = df.dropna(
        subset=required
    )

    df = df[
        df["label"].isin([0, 1])
    ].copy()

    df = df.drop_duplicates(
        subset=["url"]
    ).reset_index(drop=True)

    print("Total records:", len(df))

    print("\nOriginal class distribution:")
    print(df["label"].value_counts().sort_index())

    return df


# =====================================================
# DOMAIN-BASED SPLIT
# =====================================================

def create_domain_split(df):

    print("\nExtracting registered domains...")

    domains = df["url"].apply(extract_domain)

    print("Unique registered domains:", domains.nunique())

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    X = df[FEATURE_COLUMNS]
    y = df["label"]

    train_idx, test_idx = next(
        splitter.split(
            X,
            y,
            groups=domains
        )
    )

    train_df = df.iloc[train_idx].copy()
    test_df = df.iloc[test_idx].copy()

    train_domains = set(
        domains.iloc[train_idx]
    )

    test_domains = set(
        domains.iloc[test_idx]
    )

    overlap = train_domains.intersection(
        test_domains
    )

    if overlap:
        raise ValueError(
            f"Domain leakage detected: {len(overlap)} overlapping domains"
        )

    print("\nDOMAIN-BASED SPLIT")
    print("-" * 55)

    print("Training records:", len(train_df))
    print("Testing records:", len(test_df))

    print("Training domains:", len(train_domains))
    print("Testing domains:", len(test_domains))
    print("Overlapping domains:", len(overlap))

    print("\nTraining class distribution:")
    print(train_df["label"].value_counts().sort_index())

    print("\nTesting class distribution:")
    print(test_df["label"].value_counts().sort_index())

    return train_df, test_df


# =====================================================
# BALANCE TRAINING DATA ONLY
# =====================================================

def balance_training_data(train_df):

    print("\nPreparing training data...")

    legitimate = train_df[
        train_df["label"] == 0
    ]

    phishing = train_df[
        train_df["label"] == 1
    ]

    if len(legitimate) == 0 or len(phishing) == 0:
        raise ValueError(
            "Training split must contain both classes."
        )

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

    print("Training legitimate:", len(legitimate))
    print("Training phishing:", target_phishing)
    print("Total training records:", len(balanced))

    return balanced


# =====================================================
# EVALUATION
# =====================================================

def evaluate_model(
    name,
    model,
    X_test,
    y_test
):

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": accuracy_score(
            y_test, predictions
        ),

        "precision": precision_score(
            y_test,
            predictions,
            pos_label=1,
            zero_division=0
        ),

        "recall": recall_score(
            y_test,
            predictions,
            pos_label=1,
            zero_division=0
        ),

        "f1": f1_score(
            y_test,
            predictions,
            pos_label=1,
            zero_division=0
        ),

        "roc_auc": roc_auc_score(
            y_test,
            probabilities
        ),

        "brier": brier_score_loss(
            y_test,
            probabilities
        )
    }

    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    for metric, value in metrics.items():
        print(f"{metric:15s}: {value:.6f}")

    print("\nClassification report:")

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

    print("Confusion matrix:")
    print(
        confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1]
        )
    )

    return metrics


# =====================================================
# FEATURE IMPORTANCE
# =====================================================

def show_importance(model, name):

    print("\n" + name + " FEATURE IMPORTANCE")
    print("-" * 50)

    importance = pd.Series(
        model.feature_importances_,
        index=FEATURE_COLUMNS
    ).sort_values(ascending=False)

    print(importance.to_string())


# =====================================================
# MAIN TRAINING
# =====================================================

def train():

    os.makedirs(
        MODEL_DIR,
        exist_ok=True
    )

    df = load_dataset()

    train_df, test_df = create_domain_split(df)

    balanced_train = balance_training_data(
        train_df
    )

    X_train = balanced_train[FEATURE_COLUMNS]
    y_train = balanced_train["label"]

    X_test = test_df[FEATURE_COLUMNS]
    y_test = test_df["label"]

    # -------------------------------------------------
    # RANDOM FOREST
    # -------------------------------------------------

    print("\nTraining corrected Random Forest...")

    rf_model = RandomForestClassifier(
        n_estimators=400,
        max_depth=18,
        min_samples_split=4,
        min_samples_leaf=1,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    rf_model.fit(
        X_train,
        y_train
    )

    rf_metrics = evaluate_model(
        "RANDOM FOREST - CORRECTED DATASET",
        rf_model,
        X_test,
        y_test
    )

    show_importance(
        rf_model,
        "RANDOM FOREST"
    )

    # -------------------------------------------------
    # LIGHTGBM
    # -------------------------------------------------

    print("\nTraining corrected LightGBM...")

    lgbm_model = LGBMClassifier(
        n_estimators=400,
        learning_rate=0.05,
        max_depth=12,
        num_leaves=31,
        min_child_samples=20,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.1,
        reg_lambda=0.1,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
        verbosity=-1
    )

    lgbm_model.fit(
        X_train,
        y_train
    )

    lgbm_metrics = evaluate_model(
        "LIGHTGBM - CORRECTED DATASET",
        lgbm_model,
        X_test,
        y_test
    )

    show_importance(
        lgbm_model,
        "LIGHTGBM"
    )

    # -------------------------------------------------
    # SAVE MODELS
    # -------------------------------------------------

    rf_package = {
        "model": rf_model,
        "features": FEATURE_COLUMNS,
        "label_meaning": {
            0: "LEGITIMATE",
            1: "PHISHING"
        },
        "dataset": "phishing_features_corrected.csv",
        "split": "StratifiedGroupKFold by registered domain",
        "evaluation": rf_metrics
    }

    lgbm_package = {
        "model": lgbm_model,
        "features": FEATURE_COLUMNS,
        "label_meaning": {
            0: "LEGITIMATE",
            1: "PHISHING"
        },
        "dataset": "phishing_features_corrected.csv",
        "split": "StratifiedGroupKFold by registered domain",
        "evaluation": lgbm_metrics
    }

    joblib.dump(
        rf_package,
        RF_PATH
    )

    joblib.dump(
        lgbm_package,
        LGBM_PATH
    )

    # -------------------------------------------------
    # COMPARISON
    # -------------------------------------------------

    print("\n" + "=" * 75)
    print("CORRECTED MODEL COMPARISON")
    print("=" * 75)

    comparison = pd.DataFrame(
        {
            "Random Forest": rf_metrics,
            "LightGBM": lgbm_metrics
        }
    ).T

    print(comparison.to_string())

    print("\nSaved models:")
    print(RF_PATH)
    print(LGBM_PATH)

    print("\nTraining and evaluation complete.")


if __name__ == "__main__":
    train()
