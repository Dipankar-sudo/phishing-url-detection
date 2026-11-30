
import sys
import joblib
import pandas as pd

from pathlib import Path

# Project root
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.predict import lexical_features

MODEL_PATH = ROOT / "model" / "lexical_rf_corrected.pkl"
DATASET_PATH = ROOT / "dataset" / "phishing_features_corrected.csv"


def main():

    print("\nLoading corrected Random Forest model...")

    package = joblib.load(MODEL_PATH)
    model = package["model"]
    features = package["features"]

    # Extract Google URL features
    google = lexical_features("https://google.com")

    X = pd.DataFrame(
        [[google[f] for f in features]],
        columns=features
    )

    print("\n========== GOOGLE URL FEATURES ==========")
    print(X.to_string(index=False))

    print("\n========== MODEL CLASSES ==========")
    print("Classes:", model.classes_)

    print("\n========== GOOGLE PREDICTION ==========")
    print("Predicted class:", model.predict(X)[0])
    print("Probabilities:", model.predict_proba(X)[0])

    print("\n========== FEATURE IMPORTANCE ==========")

    importance = pd.DataFrame({
        "feature": features,
        "importance": model.feature_importances_
    }).sort_values("importance", ascending=False)

    print(importance.to_string(index=False))

    # Dataset inspection
    print("\nLoading corrected dataset...")

    df = pd.read_csv(DATASET_PATH)

    print("\n========== DATASET LABEL DISTRIBUTION ==========")
    print(df["label"].value_counts(dropna=False))

    # Exact feature matches
    print("\n========== EXACT FEATURE MATCHES ==========")

    matching = df.copy()

    for feature in features:
        matching = matching[
            matching[feature] == google[feature]
        ]

    print("Matching records:", len(matching))

    if len(matching) > 0:

        print("\nMatching label distribution:")
        print(matching["label"].value_counts())

        print("\nSample matching URLs:")
        print(
            matching[["url", "label"]]
            .head(15)
            .to_string(index=False)
        )


if __name__ == "__main__":
    main()
