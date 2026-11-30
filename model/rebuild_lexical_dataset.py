
import os
import sys
import pandas as pd

# =====================================================
# PROJECT PATHS
# =====================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

BACKEND_DIR = os.path.join(BASE_DIR, "backend")

SOURCE_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features.csv"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features_corrected.csv"
)

sys.path.insert(0, BACKEND_DIR)

from predict import lexical_features


# =====================================================
# FEATURE COLUMNS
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
# MAIN
# =====================================================

def rebuild_dataset():

    print("\n" + "=" * 60)
    print("PHISHGUARD - DATASET FEATURE REBUILD")
    print("=" * 60)

    if not os.path.exists(SOURCE_PATH):
        raise FileNotFoundError(
            f"Original dataset not found: {SOURCE_PATH}"
        )

    print("\nLoading original Kaggle dataset...")

    df = pd.read_csv(SOURCE_PATH)

    required_columns = ["url", "label"]

    for column in required_columns:
        if column not in df.columns:
            raise ValueError(
                f"Missing required column: {column}"
            )

    print("Original records:", len(df))

    # Preserve original labels.
    original_labels = df["label"].copy()

    if original_labels.isna().any():
        raise ValueError(
            "Missing labels found. Resolve them before rebuilding."
        )

    if not original_labels.isin([0, 1]).all():
        raise ValueError(
            "Unexpected labels found. Expected 0 and 1."
        )

    if df["url"].isna().any():
        raise ValueError(
            "Missing URLs found. Resolve them before rebuilding."
        )

    # -------------------------------------------------
    # RECOMPUTE FEATURES
    # -------------------------------------------------

    print("\nRecalculating all 10 features...")
    print("Using backend/predict.py lexical_features()")

    extracted_features = []

    total = len(df)

    for index, url in enumerate(df["url"]):

        features = lexical_features(url)

        extracted_features.append(features)

        if (index + 1) % 10000 == 0:
            print(
                f"Processed {index + 1:,} / {total:,} URLs"
            )

    feature_df = pd.DataFrame(
        extracted_features,
        columns=FEATURE_COLUMNS
    )

    # -------------------------------------------------
    # BUILD CORRECTED DATASET
    # -------------------------------------------------

    corrected = df.copy()

    for column in FEATURE_COLUMNS:
        corrected[column] = feature_df[column]

    # Verify labels have not changed.
    if not corrected["label"].equals(original_labels):
        raise ValueError(
            "Label verification failed."
        )

    # -------------------------------------------------
    # VALIDATION
    # -------------------------------------------------

    if corrected[FEATURE_COLUMNS].isnull().any().any():
        raise ValueError(
            "Missing feature values found."
        )

    print("\nFEATURE REBUILD SUMMARY")
    print("-" * 60)

    print("Total records:", len(corrected))
    print("Feature columns rebuilt:", len(FEATURE_COLUMNS))
    print("Labels preserved: YES")
    print("Missing feature values:",
          int(corrected[FEATURE_COLUMNS].isnull().sum().sum()))

    print("\nClass distribution:")
    print(corrected["label"].value_counts().sort_index())

    # -------------------------------------------------
    # SAVE
    # -------------------------------------------------

    corrected.to_csv(
        OUTPUT_PATH,
        index=False
    )

    print("\n" + "=" * 60)
    print("CORRECTED DATASET SAVED")
    print("=" * 60)

    print(OUTPUT_PATH)

    print("\nOriginal Kaggle dataset remains unchanged.")
    print("Dataset rebuilding complete.")


if __name__ == "__main__":
    rebuild_dataset()

import os
import sys
import pandas as pd

# =====================================================
# PROJECT PATHS
# =====================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

BACKEND_DIR = os.path.join(BASE_DIR, "backend")

SOURCE_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features.csv"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features_corrected.csv"
)

sys.path.insert(0, BACKEND_DIR)

from predict import lexical_features


# =====================================================
# FEATURE COLUMNS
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
# MAIN
# =====================================================

def rebuild_dataset():

    print("\n" + "=" * 60)
    print("PHISHGUARD - DATASET FEATURE REBUILD")
    print("=" * 60)

    if not os.path.exists(SOURCE_PATH):
        raise FileNotFoundError(
            f"Original dataset not found: {SOURCE_PATH}"
        )

    print("\nLoading original Kaggle dataset...")

    df = pd.read_csv(SOURCE_PATH)

    required_columns = ["url", "label"]

    for column in required_columns:
        if column not in df.columns:
            raise ValueError(
                f"Missing required column: {column}"
            )

    print("Original records:", len(df))

    # Preserve original labels.
    original_labels = df["label"].copy()

    if original_labels.isna().any():
        raise ValueError(
            "Missing labels found. Resolve them before rebuilding."
        )

    if not original_labels.isin([0, 1]).all():
        raise ValueError(
            "Unexpected labels found. Expected 0 and 1."
        )

    if df["url"].isna().any():
        raise ValueError(
            "Missing URLs found. Resolve them before rebuilding."
        )

    # -------------------------------------------------
    # RECOMPUTE FEATURES
    # -------------------------------------------------

    print("\nRecalculating all 10 features...")
    print("Using backend/predict.py lexical_features()")

    extracted_features = []

    total = len(df)

    for index, url in enumerate(df["url"]):

        features = lexical_features(url)

        extracted_features.append(features)

        if (index + 1) % 10000 == 0:
            print(
                f"Processed {index + 1:,} / {total:,} URLs"
            )

    feature_df = pd.DataFrame(
        extracted_features,
        columns=FEATURE_COLUMNS
    )

    # -------------------------------------------------
    # BUILD CORRECTED DATASET
    # -------------------------------------------------

    corrected = df.copy()

    for column in FEATURE_COLUMNS:
        corrected[column] = feature_df[column]

    # Verify labels have not changed.
    if not corrected["label"].equals(original_labels):
        raise ValueError(
            "Label verification failed."
        )

    # -------------------------------------------------
    # VALIDATION
    # -------------------------------------------------

    if corrected[FEATURE_COLUMNS].isnull().any().any():
        raise ValueError(
            "Missing feature values found."
        )

    print("\nFEATURE REBUILD SUMMARY")
    print("-" * 60)

    print("Total records:", len(corrected))
    print("Feature columns rebuilt:", len(FEATURE_COLUMNS))
    print("Labels preserved: YES")
    print("Missing feature values:",
          int(corrected[FEATURE_COLUMNS].isnull().sum().sum()))

    print("\nClass distribution:")
    print(corrected["label"].value_counts().sort_index())

    # -------------------------------------------------
    # SAVE
    # -------------------------------------------------

    corrected.to_csv(
        OUTPUT_PATH,
        index=False
    )

    print("\n" + "=" * 60)
    print("CORRECTED DATASET SAVED")
    print("=" * 60)

    print(OUTPUT_PATH)

    print("\nOriginal Kaggle dataset remains unchanged.")
    print("Dataset rebuilding complete.")


if __name__ == "__main__":
    rebuild_dataset()
