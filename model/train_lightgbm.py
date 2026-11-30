
import os
import joblib
import pandas as pd
import lightgbm as lgb

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    brier_score_loss,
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

LIGHTGBM_MODEL_PATH = os.path.join(
    MODEL_DIR, "lexical_lightgbm_model.pkl"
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
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing columns: {missing}"
        )

    df = df[required].copy()

    for col in FEATURE_COLUMNS:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    df["label"] = pd.to_numeric(
        df["label"], errors="coerce"
    )

    df = df.dropna(
        subset=FEATURE_COLUMNS + ["label"]
    )

    df = df[df["label"].isin([0, 1])].copy()

    df = df.drop_duplicates(subset=["url"])

    df["label"] = df["label"].astype(int)

    print(f"Clean rows: {len(df):,}")

    print("\nClass distribution:")
    print(df["label"].value_counts().sort_index())

    return df


# =====================================================
# BUILD TRAINING DATASET
# =====================================================

def build_training_set(df):

    print("\nPreparing training dataset...")

    legitimate = df[df["label"] == 0].copy()
    phishing = df[df["label"] == 1].copy()

    if len(legitimate) == 0 or len(phishing) == 0:
        raise ValueError(
            "Dataset must contain both classes."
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
# GROUP-BASED SPLIT
# =====================================================

def create_group_split(df):

    X = df[FEATURE_COLUMNS]
    y = df["label"]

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
        splitter.split(X, y, groups=groups)
    )

    X_train = X.iloc[train_indices]
    X_test = X.iloc[test_indices]

    y_train = y.iloc[train_indices]
    y_test = y.iloc[test_indices]

    print("\nGROUP-BASED SPLIT")
    print(f"Training rows: {len(X_train):,}")
    print(f"Testing rows: {len(X_test):,}")

    return X_train, X_test, y_train, y_test


# =====================================================
# EVALUATION
# =====================================================

def evaluate_model(name, model, X_test, y_test):

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(
        y_test, predictions
    )

    precision = precision_score(
        y_test, predictions,
        pos_label=1,
        zero_division=0
    )

    recall = recall_score(
        y_test, predictions,
        pos_label=1,
        zero_division=0
    )

    f1 = f1_score(
        y_test, predictions,
        pos_label=1,
        zero_division=0
    )

    auc = roc_auc_score(
        y_test, probabilities
    )

    brier = brier_score_loss(
        y_test, probabilities
    )

    print("\n" + "=" * 65)
    print(f"{name} RESULTS")
    print("=" * 65)

    print(f"Accuracy : {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall   : {recall * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")
    print(f"ROC-AUC  : {auc:.4f}")
    print(f"Brier    : {brier:.4f} (lower is better)")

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
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": auc,
        "brier": brier,
    }


# =====================================================
# TRAIN BOTH MODELS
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

    # -------------------------------------------------
    # RANDOM FOREST BASELINE
    # -------------------------------------------------

    print("\nTraining Random Forest baseline...")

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
        "RANDOM FOREST",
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

    lgb_model.fit(
        X_train,
        y_train,
        eval_set=[(X_test, y_test)],
        callbacks=[
            lgb.early_stopping(
                stopping_rounds=50,
                verbose=False
            )
        ]
    )

    lgb_results = evaluate_model(
        "LIGHTGBM",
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

    print("\n" + "=" * 65)
    print("MODEL COMPARISON")
    print("=" * 65)

    print(
        (comparison * 100).round(2).to_string()
    )

    # -------------------------------------------------
    # LIGHTGBM FEATURE IMPORTANCE
    # -------------------------------------------------

    print("\nLIGHTGBM FEATURE IMPORTANCE")

    importance = pd.Series(
        lgb_model.feature_importances_,
        index=FEATURE_COLUMNS
    ).sort_values(ascending=False)

    print(importance.to_string())

    # -------------------------------------------------
    # SAVE LIGHTGBM
    # -------------------------------------------------

    package = {
        "model": lgb_model,
        "features": FEATURE_COLUMNS,
        "label_meaning": {
            0: "LEGITIMATE",
            1: "PHISHING"
        },
        "model_type": "LightGBM",
        "evaluation_split": "StratifiedGroupKFold",
        "evaluation_metrics": lgb_results,
    }

    joblib.dump(
        package,
        LIGHTGBM_MODEL_PATH
    )

    print("\n" + "=" * 65)
    print("LIGHTGBM MODEL SAVED")
    print("=" * 65)

    print(LIGHTGBM_MODEL_PATH)
    print("\nTraining complete.")


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":
    train()
