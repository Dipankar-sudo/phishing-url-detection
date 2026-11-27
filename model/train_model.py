import os
import joblib
import pandas as pd

from sklearn.model_selection import (
    train_test_split,
    RandomizedSearchCV,
    StratifiedKFold
)

from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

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

print("\n")
print("=" * 65)
print("        URL SHIELD - MODEL TRAINING")
print("=" * 65)

print("\nLoading dataset...")

data = pd.read_csv(
    DATASET_PATH
)

print("Dataset loaded successfully.")

print(
    f"Dataset shape: {data.shape[0]} rows x "
    f"{data.shape[1]} columns"
)


# ============================================================
# CLEAN COLUMN NAMES
# ============================================================

data.columns = [
    str(column).strip()
    for column in data.columns
]


# ============================================================
# REMOVE ACCIDENTAL INDEX COLUMNS
# ============================================================

unwanted_columns = []

for column in data.columns:

    column_lower = column.lower()

    if (
        column_lower.startswith("unnamed")
        or column_lower == "index"
    ):
        unwanted_columns.append(column)


if unwanted_columns:

    print("\nRemoving unnecessary columns:")

    for column in unwanted_columns:
        print(f"  - {column}")

    data = data.drop(
        columns=unwanted_columns
    )


# ============================================================
# CHECK TARGET COLUMN
# ============================================================

if "Result" not in data.columns:

    raise ValueError(
        "The dataset does not contain a 'Result' column."
    )


# ============================================================
# REMOVE DUPLICATE ROWS
# ============================================================

original_rows = len(data)

data = data.drop_duplicates()

removed_duplicates = (
    original_rows - len(data)
)

print(
    f"\nDuplicate rows removed: "
    f"{removed_duplicates}"
)

print(
    f"Final dataset size: "
    f"{len(data)} rows"
)


# ============================================================
# SEPARATE FEATURES AND TARGET
# ============================================================

X = data.drop(
    "Result",
    axis=1
)

y = data["Result"]


# ============================================================
# DATASET INFORMATION
# ============================================================

print("\n")
print("-" * 65)
print("DATASET INFORMATION")
print("-" * 65)

print(
    f"Samples:  {len(X)}"
)

print(
    f"Features: {X.shape[1]}"
)

print(
    f"Labels:   {sorted(y.unique().tolist())}"
)


# ============================================================
# CLASS DISTRIBUTION
# ============================================================

print("\nClass distribution:")

class_counts = y.value_counts()

for label, count in class_counts.items():

    percentage = (
        count / len(y)
    ) * 100

    if label == -1:
        name = "PHISHING"
    elif label == 1:
        name = "LEGITIMATE"
    else:
        name = str(label)

    print(
        f"  {name:<12} "
        f"{count:>6} "
        f"({percentage:.2f}%)"
    )


# ============================================================
# FEATURE INFORMATION
# ============================================================

print("\n")
print("-" * 65)
print("FEATURES")
print("-" * 65)

for number, column in enumerate(
    X.columns,
    start=1
):

    print(
        f"{number:02d}. {column}"
    )


# ============================================================
# TRAIN / TEST SPLIT
# ============================================================

print("\n")
print("-" * 65)
print("CREATING TRAIN / TEST SPLIT")
print("-" * 65)

X_train, X_test, y_train, y_test = train_test_split(

    X,
    y,

    test_size=0.20,

    random_state=42,

    stratify=y
)


print(
    f"Training samples: {len(X_train)}"
)

print(
    f"Testing samples:  {len(X_test)}"
)


# ============================================================
# BASE RANDOM FOREST
# ============================================================

base_model = RandomForestClassifier(

    random_state=42,

    n_jobs=-1
)


# ============================================================
# HYPERPARAMETER SEARCH
# ============================================================

print("\n")
print("-" * 65)
print("SEARCHING FOR A BETTER RANDOM FOREST")
print("-" * 65)

print(
    "\nThe model will test multiple configurations."
)

parameter_distribution = {

    "n_estimators": [
        200,
        300,
        400,
        500,
        600,
        700
    ],

    "max_depth": [
        None,
        10,
        15,
        20,
        25,
        30
    ],

    "min_samples_split": [
        2,
        5,
        10
    ],

    "min_samples_leaf": [
        1,
        2,
        4
    ],

    "max_features": [
        "sqrt",
        "log2",
        0.7
    ],

    "class_weight": [
        None,
        "balanced"
    ]

}


# ============================================================
# CROSS VALIDATION
# ============================================================

cross_validation = StratifiedKFold(

    n_splits=5,

    shuffle=True,

    random_state=42
)


# ============================================================
# RANDOMIZED SEARCH
# ============================================================

search = RandomizedSearchCV(

    estimator=base_model,

    param_distributions=parameter_distribution,

    n_iter=20,

    scoring="f1_macro",

    cv=cross_validation,

    verbose=1,

    random_state=42,

    n_jobs=-1,

    return_train_score=False
)


print(
    "\nStarting hyperparameter search..."
)

search.fit(
    X_train,
    y_train
)


# ============================================================
# BEST MODEL
# ============================================================

model = search.best_estimator_


print("\n")
print("-" * 65)
print("BEST MODEL FOUND")
print("-" * 65)

print(
    "\nBest parameters:"
)

for parameter, value in search.best_params_.items():

    print(
        f"  {parameter}: {value}"
    )

print(
    f"\nBest cross-validation "
    f"F1 score: "
    f"{search.best_score_ * 100:.2f}%"
)


# ============================================================
# TEST MODEL
# ============================================================

print("\n")
print("-" * 65)
print("FINAL MODEL EVALUATION")
print("-" * 65)

predictions = model.predict(
    X_test
)


# ============================================================
# METRICS
# ============================================================

accuracy = accuracy_score(
    y_test,
    predictions
)

precision = precision_score(
    y_test,
    predictions,
    pos_label=-1
)

recall = recall_score(
    y_test,
    predictions,
    pos_label=-1
)

f1 = f1_score(
    y_test,
    predictions,
    pos_label=-1
)


print(
    f"\nOverall Accuracy: "
    f"{accuracy * 100:.2f}%"
)

print(
    f"Phishing Precision: "
    f"{precision * 100:.2f}%"
)

print(
    f"Phishing Recall: "
    f"{recall * 100:.2f}%"
)

print(
    f"Phishing F1 Score: "
    f"{f1 * 100:.2f}%"
)


# ============================================================
# CLASSIFICATION REPORT
# ============================================================

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,

        target_names=[
            "Phishing",
            "Legitimate"
        ]
    )
)


# ============================================================
# CONFUSION MATRIX
# ============================================================

matrix = confusion_matrix(
    y_test,
    predictions
)


print("\nConfusion Matrix:")
print(matrix)


print("\n")
print(
    "Confusion Matrix:"
)

print(
    "                  Predicted"
)

print(
    "                  Phishing  Legitimate"
)

print(
    f"Actual Phishing   "
    f"{matrix[0][0]:>8} "
    f"{matrix[0][1]:>11}"
)

print(
    f"Actual Legitimate "
    f"{matrix[1][0]:>8} "
    f"{matrix[1][1]:>11}"
)


# ============================================================
# FEATURE IMPORTANCE
# ============================================================

print("\n")
print("-" * 65)
print("TOP FEATURE IMPORTANCE")
print("-" * 65)

feature_importance = pd.DataFrame({

    "Feature": X.columns,

    "Importance": model.feature_importances_

})


feature_importance = (
    feature_importance
    .sort_values(
        by="Importance",
        ascending=False
    )
)


for _, row in feature_importance.head(15).iterrows():

    print(
        f"{row['Feature']:<35} "
        f"{row['Importance']:.4f}"
    )


# ============================================================
# SAVE MODEL
# ============================================================

print("\n")
print("-" * 65)
print("SAVING MODEL")
print("-" * 65)

os.makedirs(
    os.path.dirname(MODEL_PATH),
    exist_ok=True
)


joblib.dump(
    model,
    MODEL_PATH
)


print(
    "\nMODEL SAVED SUCCESSFULLY"
)

print(
    f"\nLocation:\n{MODEL_PATH}"
)

print(
    f"\nNumber of features expected: "
    f"{model.n_features_in_}"
)

print(
    f"Number of trees: "
    f"{model.n_estimators}"
)


print("\n")
print("=" * 65)
print("              TRAINING COMPLETE")
print("=" * 65)
print("\n")