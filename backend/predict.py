import os
import sys
import joblib
import pandas as pd


# ============================================================
# IMPORT FEATURE EXTRACTOR
# ============================================================

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))

if BACKEND_DIR not in sys.path:
    sys.path.append(BACKEND_DIR)

from feature_extractor import extract_features


# ============================================================
# LOAD MODEL
# ============================================================

BASE_DIR = os.path.dirname(BACKEND_DIR)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "phishing_model.pkl"
)

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        f"Model not found at: {MODEL_PATH}"
    )

model = joblib.load(MODEL_PATH)

FEATURE_NAMES = list(model.feature_names_in_)


# ============================================================
# PREDICT URL
# ============================================================

def predict_url(url):

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # --------------------------------------------------------
    # Extract features
    # --------------------------------------------------------

    features = extract_features(url)

    if len(features) != model.n_features_in_:
        raise ValueError(
            f"Extractor produced {len(features)} features, "
            f"but model expects {model.n_features_in_}."
        )

    # --------------------------------------------------------
    # Create DataFrame using same feature names as training
    # --------------------------------------------------------

    input_data = pd.DataFrame(
        [features],
        columns=FEATURE_NAMES
    )

    # --------------------------------------------------------
    # ML probabilities
    # --------------------------------------------------------

    probabilities = model.predict_proba(input_data)[0]

    probability_map = dict(
        zip(model.classes_, probabilities)
    )

    phishing_probability = (
        probability_map.get(-1, 0) * 100
    )

    legitimate_probability = (
        probability_map.get(1, 0) * 100
    )

    # ========================================================
    # COUNT STRONG PHISHING INDICATORS
    # ========================================================

    #
    # Feature positions:
    #
    # 0  = having_IP_Address
    # 1  = URLURL_Length
    # 2  = Shortining_Service
    # 3  = having_At_Symbol
    # 4  = double_slash_redirecting
    # 5  = Prefix_Suffix
    # 6  = having_Sub_Domain
    # 7  = SSLfinal_State
    # 11 = HTTPS_token
    # 16 = Submitting_to_email
    # 17 = Abnormal_URL
    # 24 = DNSRecord
    # 29 = Statistical_report
    #

    strong_feature_indexes = [
        0,
        2,
        3,
        5,
        6,
        7,
        11,
        16,
        17,
        24,
        29
    ]

    phishing_indicators = 0

    for index in strong_feature_indexes:

        if features[index] == -1:
            phishing_indicators += 1


    # ========================================================
    # FINAL CLASSIFICATION
    # ========================================================

    #
    # The ML model remains the main decision maker.
    #
    # Strong phishing indicators are used as additional
    # evidence when the model is uncertain.
    #

    if phishing_probability >= 50:

        status = "PHISHING"

    elif (
        phishing_probability >= 35
        and phishing_indicators >= 4
    ):

        status = "PHISHING"

    elif phishing_probability >= 25:

        status = "SUSPICIOUS"

    elif phishing_indicators >= 4:

        status = "SUSPICIOUS"

    else:

        status = "LEGITIMATE"


    return {

        "url": url,

        "status": status,

        "phishing_probability":
            phishing_probability,

        "legitimate_probability":
            legitimate_probability,

        "phishing_indicators":
            phishing_indicators,

        "features":
            features
    }


# ============================================================
# TERMINAL TEST
# ============================================================

if __name__ == "__main__":

    print("\n========================================")
    print("       PHISHING URL DETECTOR")
    print("========================================")

    url = input("\nEnter a URL: ")

    try:

        result = predict_url(url)

        print("\n========================================")
        print("              ANALYSIS")
        print("========================================")

        print("\nURL:")
        print(result["url"])

        print(
            f"\nPhishing probability: "
            f'{result["phishing_probability"]:.2f}%'
        )

        print(
            f"Legitimate probability: "
            f'{result["legitimate_probability"]:.2f}%'
        )

        print(
            "\nStrong phishing indicators:",
            result["phishing_indicators"]
        )

        print("\n========================================")
        print("               RESULT")
        print("========================================")

        if result["status"] == "PHISHING":

            print("\nPHISHING URL 🚨")

        elif result["status"] == "SUSPICIOUS":

            print("\nSUSPICIOUS URL ⚠️")

        else:

            print("\nLEGITIMATE URL ✅")

        print("\n========================================")

    except Exception as error:

        print("\nERROR ❌")
        print(error)