
import os
import joblib
import pandas as pd

try:
    from .feature_extractor import extract_features
except ImportError:
    from feature_extractor import extract_features


# =========================================================
# PROJECT PATHS
# =========================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

MODEL_PATH = os.path.join(
    MODEL_DIR,
    "phishing_model.pkl"
)


# =========================================================
# LOAD ORIGINAL 30-FEATURE RANDOM FOREST
# =========================================================

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        f"Original Random Forest model not found: {MODEL_PATH}"
    )

model = joblib.load(MODEL_PATH)

if not hasattr(model, "feature_names_in_"):
    raise ValueError(
        "Original model does not contain feature_names_in_."
    )

MODEL_FEATURES = list(model.feature_names_in_)

if len(MODEL_FEATURES) != 30:
    raise ValueError(
        f"Expected 30 model features, found {len(MODEL_FEATURES)}."
    )


# =========================================================
# PROBABILITY CALCULATION
# =========================================================

def get_probability(model, X, positive_label):

    probabilities = model.predict_proba(X)[0]

    classes = list(model.classes_)

    if positive_label not in classes:
        raise ValueError(
            f"Expected label {positive_label} "
            f"in model classes {classes}"
        )

    positive_index = classes.index(positive_label)

    return float(probabilities[positive_index])


# =========================================================
# MAIN PREDICTION FUNCTION
# =========================================================

def predict_url(url):

    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please provide a valid URL.")

    url = url.strip()

    # Extract original 30 features
    extracted_features = extract_features(url)

    if len(extracted_features) != 30:
        raise ValueError(
            f"Expected 30 features, "
            f"but feature extractor returned {len(extracted_features)}."
        )

    # Prepare model input
    X = pd.DataFrame(
        [extracted_features],
        columns=MODEL_FEATURES
    )

    # Original model labels:
    # -1 = PHISHING
    #  1 = LEGITIMATE

    phishing_probability = get_probability(
        model,
        X,
        -1
    )

    legitimate_probability = get_probability(
        model,
        X,
        1
    )

    phishing_percent = phishing_probability * 100
    legitimate_percent = legitimate_probability * 100

    # -----------------------------------------------------
    # FINAL CLASSIFICATION
    # -----------------------------------------------------

    if phishing_percent >= 60:
        status = "PHISHING"

    elif phishing_percent >= 40:
        status = "SUSPICIOUS"

    else:
        status = "LEGITIMATE"

    # -----------------------------------------------------
    # RETURN RESULTS
    # -----------------------------------------------------

    return {
        "url": url,

        "status": status,

        "phishing_probability": round(
            phishing_percent,
            2
        ),

        "legitimate_probability": round(
            legitimate_percent,
            2
        ),

        "model_details": {
            "model_name": "Original Random Forest",
            "feature_count": 30,
            "phishing_probability": round(
                phishing_percent,
                2
            ),
            "legitimate_probability": round(
                legitimate_percent,
                2
            ),
            "features": dict(zip(MODEL_FEATURES, extracted_features))
        }
    }
