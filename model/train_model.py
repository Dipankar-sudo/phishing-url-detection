import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATASET_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishingData.csv"
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "phishing_model.pkl"
)


# ============================================================
# LOAD DATASET
# ============================================================

print("\nLoading dataset...")

data = pd.read_csv(DATASET_PATH)

print("Dataset loaded successfully.")
print("Original dataset size:", data.shape)


# ============================================================
# REMOVE ACCIDENTAL INDEX COLUMNS
# ============================================================

# Some CSV files contain an extra column such as:
# Unnamed: 0
# index
# Index

unwanted_columns = []

for column in data.columns:
    column_lower = str(column).strip().lower()

    if column_lower.startswith("unnamed"):
        unwanted_columns.append(column)

    elif column_lower == "index":
        unwanted_columns.append(column)


if unwanted_columns:
    print("\nRemoving unnecessary columns:")
    print(unwanted_columns)

    data = data.drop(
        columns=unwanted_columns
    )


# ============================================================
# CHECK RESULT COLUMN
# ============================================================

if "Result" not in data.columns:
    raise ValueError(
        "The dataset does not contain a 'Result' column."
    )


# ============================================================
# SEPARATE FEATURES AND TARGET
# ============================================================

X = data.drop(
    "Result",
    axis=1
)

y = data["Result"]


print("\nDataset information")
print("-------------------")

print("Number of rows:", len(data))
print("Number of features:", X.shape[1])

print("\nFeature columns:")

for number, column in enumerate(X.columns, start=1):
    print(f"{number}. {column}")


# ============================================================
# SPLIT DATASET
# ============================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)


print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))


# ============================================================
# CREATE RANDOM FOREST MODEL
# ============================================================

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)


# ============================================================
# TRAIN MODEL
# ============================================================

print("\nTraining model...")

model.fit(
    X_train,
    y_train
)

print("Model training completed.")


# ============================================================
# TEST MODEL
# ============================================================

predictions = model.predict(
    X_test
)

accuracy = accuracy_score(
    y_test,
    predictions
)


# ============================================================
# DISPLAY RESULTS
# ============================================================

print("\n======================================")
print("     PHISHING URL DETECTION MODEL")
print("======================================")

print(
    f"\nAccuracy: {accuracy * 100:.2f}%"
)

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        predictions
    )
)


# ============================================================
# SAVE MODEL
# ============================================================

os.makedirs(
    os.path.dirname(MODEL_PATH),
    exist_ok=True
)

joblib.dump(
    model,
    MODEL_PATH
)


print("\n======================================")
print("MODEL SAVED SUCCESSFULLY")
print("======================================")

print("\nSaved at:")
print(MODEL_PATH)

print(
    "\nModel expects",
    model.n_features_in_,
    "features."
)

print("\nTraining complete.")