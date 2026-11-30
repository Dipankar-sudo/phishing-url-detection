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

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATASET_PATH = os.path.join(BASE_DIR, "dataset", "phishingData.csv")
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishing_model.pkl")

print("\n" + "=" * 60)
print("       URL SHIELD - ORIGINAL MODEL TRAINING")
print("=" * 60)

# Load dataset
data = pd.read_csv(DATASET_PATH)
data.columns = data.columns.str.strip()

# Remove accidental index columns
data = data.loc[
    :,
    [
        c for c in data.columns
        if not c.lower().startswith("unnamed")
        and c.lower() != "index"
    ]
]

# Remove duplicate rows
data = data.drop_duplicates()

# Validate target
if "Result" not in data.columns:
    raise ValueError("Result column not found.")

X = data.drop(columns=["Result"])
y = data["Result"]

# Original model requires exactly 30 features
if X.shape[1] != 30:
    raise ValueError(
        f"Expected 30 original features, but found {X.shape[1]}.\n"
        f"Columns found: {list(X.columns)}\n"
        "Resolve the extra or missing column before training."
    )

# Validate labels
if set(y.unique()) != {-1, 1}:
    raise ValueError("Expected labels -1 and 1.")

print("\nDataset:", data.shape)
print("Features:", X.shape[1])
print("\nClass distribution:")
print(y.value_counts())

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Random Forest
base_model = RandomForestClassifier(
    random_state=42,
    n_jobs=-1
)

parameters = {
    "n_estimators": [200, 300, 400, 500],
    "max_depth": [None, 10, 15, 20, 25],
    "min_samples_split": [2, 5, 10],
    "min_samples_leaf": [1, 2, 4],
    "max_features": ["sqrt", "log2"],
    "class_weight": [None, "balanced"]
}

cv = StratifiedKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

search = RandomizedSearchCV(
    estimator=base_model,
    param_distributions=parameters,
    n_iter=20,
    scoring="f1_macro",
    cv=cv,
    random_state=42,
    n_jobs=-1,
    verbose=1
)

print("\nStarting hyperparameter tuning...")
search.fit(X_train, y_train)

model = search.best_estimator_

# Evaluation
predictions = model.predict(X_test)

print("\nBEST PARAMETERS:")
print(search.best_params_)

print("\nBEST CROSS-VALIDATION SCORE:")
print(round(search.best_score_ * 100, 2), "%")

print("\nFINAL EVALUATION:")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
print("Phishing Precision:", round(
    precision_score(y_test, predictions, pos_label=-1) * 100, 2
), "%")
print("Phishing Recall:", round(
    recall_score(y_test, predictions, pos_label=-1) * 100, 2
), "%")
print("Phishing F1:", round(
    f1_score(y_test, predictions, pos_label=-1) * 100, 2
), "%")

print("\nCLASSIFICATION REPORT:")
print(classification_report(
    y_test,
    predictions,
    labels=[-1, 1],
    target_names=["Phishing", "Legitimate"]
))

print("\nCONFUSION MATRIX:")
print(confusion_matrix(y_test, predictions, labels=[-1, 1]))

# Feature importance
importance = pd.DataFrame({
    "Feature": X.columns,
    "Importance": model.feature_importances_
}).sort_values("Importance", ascending=False)

print("\nTOP 15 FEATURES:")
print(importance.head(15).to_string(index=False))

# Save model
os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nMODEL SAVED:", MODEL_PATH)
print("Expected features:", model.n_features_in_)
print("Number of trees:", model.n_estimators)

print("\n" + "=" * 60)
print("             TRAINING COMPLETE")
print("=" * 60)