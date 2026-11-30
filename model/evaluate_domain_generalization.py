
import os
import joblib
import pandas as pd
import tldextract
import lightgbm as lgb

from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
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
    BASE_DIR, "dataset", "phishing_features.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

RF_PATH = os.path.join(
    MODEL_DIR, "lexical_phishing_model.pkl"
)

LGB_PATH = os.path.join(
    MODEL_DIR, "lexical_lightgbm_model.pkl"
)

FEATURES = [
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

# Use the installed Public Suffix List snapshot.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)


# =====================================================
# DOMAIN EXTRACTION
# =====================================================

def get_domain(url):

    value = str(url).strip()

    if "://" not in value:
        value = "http://" + value

    parsed = urlparse(value)
    hostname = (parsed.hostname or "").lower()

    if not hostname:
        return "invalid_" + str(abs(hash(value)))

    result = extract_domain(hostname)

    domain = result.top_domain_under_public_suffix

    if domain:
        return domain

    # Fallback for IP addresses and unusual hostnames.
    return hostname


# =====================================================
# LOAD DATASET
# =====================================================

def load_dataset():

    print("\nLoading lexical dataset...")

    df = pd.read_csv(DATASET_PATH)

    required = ["url", "label"] + FEATURES

    missing = [
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing dataset columns: {missing}"
        )

    df = df[required].copy()

    for col in FEATURES:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    df["label"] = pd.to_numeric(
        df["label"], errors="coerce"
    )

    df = df.dropna(
        subset=FEATURES + ["label"]
    )

    df = df[df["label"].isin([0, 1])].copy()

    df = df.drop_duplicates(subset=["url"])

    df["label"] = df["label"].astype(int)

    print("Total records:", len(df))

    print("\nOriginal class distribution:")
    print(df["label"].value_counts())

    print("\nExtracting domains...")

    df["domain"] = df["url"].apply(get_domain)

    print("Unique domains:", df["domain"].nunique())

    return df


# =====================================================
# DOMAIN-BASED TRAIN TEST SPLIT
# =====================================================

def create_domain_split(df):

    X = df[FEATURES]
    y = df["label"]
    groups = df["domain"]

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    train_indices, test_indices = next(
        splitter.split(X, y, groups)
    )

    train_df = df.iloc[train_indices].copy()
    test_df = df.iloc[test_indices].copy()

    train_domains = set(train_df["domain"])
    test_domains = set(test_df["domain"])

    overlap = train_domains.intersection(test_domains)

    if overlap:
        raise ValueError(
            "Domain leakage detected!"
        )

    print("\nDOMAIN-BASED SPLIT")
    print("-" * 50)

    print("Training records:", len(train_df))
    print("Testing records:", len(test_df))

    print("Training domains:", len(train_domains))
    print("Testing domains:", len(test_domains))

    print("Overlapping domains:", len(overlap))

    print("\nTraining class distribution:")
    print(train_df["label"].value_counts())

    print("\nTesting class distribution:")
    print(test_df["label"].value_counts())

    return train_df, test_df


# =====================================================
# BALANCE TRAINING DATA ONLY
# =====================================================

def balance_training_data(train_df):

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

    print("\nTraining data after sampling:")
    print(balanced["label"].value_counts())

    return balanced


# =====================================================
# EVALUATION
# =====================================================

def evaluate_model(name, model, X_test, y_test):

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)

    print(
        f"Accuracy : {accuracy_score(y_test, predictions) * 100:.2f}%"
    )

    print(
        f"Precision: {precision_score(y_test, predictions, zero_division=0) * 100:.2f}%"
    )

    print(
        f"Recall   : {recall_score(y_test, predictions, zero_division=0) * 100:.2f}%"
    )

    print(
        f"F1 Score : {f1_score(y_test, predictions, zero_division=0) * 100:.2f}%"
    )

    print(
        f"ROC-AUC  : {roc_auc_score(y_test, probabilities):.4f}"
    )

    print(
        f"Brier    : {brier_score_loss(y_test, probabilities):.4f}"
    )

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

    return {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(
            y_test, predictions, zero_division=0
        ),
        "recall": recall_score(
            y_test, predictions, zero_division=0
        ),
        "f1": f1_score(
            y_test, predictions, zero_division=0
        ),
        "roc_auc": roc_auc_score(
            y_test, probabilities
        ),
        "brier": brier_score_loss(
            y_test, probabilities
        )
    }


# =====================================================
# MAIN
# =====================================================

def main():

    print("\n")
    print("=" * 60)
    print("PHISHGUARD - DOMAIN GENERALIZATION TEST")
    print("=" * 60)

    df = load_dataset()

    train_df, test_df = create_domain_split(df)

    # Balance training data only.
    train_df = balance_training_data(train_df)

    X_train = train_df[FEATURES]
    y_train = train_df["label"]

    X_test = test_df[FEATURES]
    y_test = test_df["label"]

    # -------------------------------------------------
    # RANDOM FOREST
    # -------------------------------------------------

    print("\nTraining Random Forest...")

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

    rf_model.fit(X_train, y_train)

    rf_results = evaluate_model(
        "RANDOM FOREST - UNSEEN DOMAINS",
        rf_model,
        X_test,
        y_test
    )

    # -------------------------------------------------
    # LIGHTGBM
    # -------------------------------------------------

    print("\nTraining LightGBM...")

    lgb_model = lgb.LGBMClassifier(
        objective="binary",
        n_estimators=800,
        learning_rate=0.03,
        num_leaves=31,
        max_depth=-1,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
        verbosity=-1
    )

    lgb_model.fit(X_train, y_train)

    lgb_results = evaluate_model(
        "LIGHTGBM - UNSEEN DOMAINS",
        lgb_model,
        X_test,
        y_test
    )

    # -------------------------------------------------
    # COMPARISON
    # -------------------------------------------------

    comparison = pd.DataFrame(
        [rf_results, lgb_results],
        index=["Random Forest", "LightGBM"]
    )

    print("\n" + "=" * 60)
    print("DOMAIN GENERALIZATION COMPARISON")
    print("=" * 60)

    print(comparison.round(4).to_string())

    print("\nEvaluation complete.")

    print(
        "\nNote: These are domain-separated results, "
        "not a final independent external benchmark."
    )


if __name__ == "__main__":
    main()

