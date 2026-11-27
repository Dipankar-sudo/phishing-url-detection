import os
import re
import math
import joblib
import numpy as np
from urllib.parse import urlparse

from feature_extractor import extract_features


BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_DIR = os.path.join(BASE_DIR, "model")

OLD_MODEL_PATH = os.path.join(
    MODEL_DIR, "phishing_model.pkl"
)

LEXICAL_MODEL_PATH = os.path.join(
    MODEL_DIR, "lexical_phishing_model.pkl"
)


# ---------------------------------------------------------
# LOAD MODELS
# ---------------------------------------------------------

old_model = joblib.load(OLD_MODEL_PATH)

lexical_package = joblib.load(
    LEXICAL_MODEL_PATH
)

lexical_model = lexical_package["model"]

LEXICAL_FEATURES = lexical_package["features"]


# ---------------------------------------------------------
# LEXICAL FEATURE EXTRACTION
# ---------------------------------------------------------

SUSPICIOUS_WORDS = [
    "login",
    "log-in",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "confirmation",
    "password",
    "passwd",
    "credential",
    "wallet",
    "bank",
    "banking",
    "payment",
    "invoice",
    "billing",
    "recover",
    "unlock",
    "suspended",
    "webscr",
    "authenticate",
    "authentication",
    "gift",
    "bonus",
    "prize",
    "free",
    "claim",
]


def calculate_entropy(value):
    if not value:
        return 0.0

    length = len(value)

    frequencies = {
        character: value.count(character)
        for character in set(value)
    }

    entropy = 0.0

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def looks_like_ip(host):
    if not host:
        return 0

    ipv4_pattern = (
        r"^(25[0-5]|2[0-4]\d|"
        r"1\d\d|[1-9]?\d)"
        r"(\.(25[0-5]|2[0-4]\d|"
        r"1\d\d|[1-9]?\d)){3}$"
    )

    return int(bool(re.match(ipv4_pattern, host)))


def lexical_features(url):
    value = str(url).strip()

    normalized = value

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        normalized
    ):
        normalized = "http://" + normalized

    parsed = urlparse(normalized)

    host = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    lowered = normalized.lower()

    suspicious_count = sum(
        1
        for word in SUSPICIOUS_WORDS
        if word in lowered
    )

    return {
        "url_length": len(value),

        "num_dots": value.count("."),

        "has_https": int(
            parsed.scheme.lower() == "https"
        ),

        "has_ip": looks_like_ip(host),

        "num_subdirs": len(
            [
                part
                for part in path.split("/")
                if part
            ]
        ),

        "num_params": len(
            [
                part
                for part in query.split("&")
                if part
            ]
        ),

        "suspicious_words": suspicious_count,

        "special_char_count": sum(
            1
            for character in value
            if not character.isalnum()
        ),

        "digits_count": sum(
            1
            for character in value
            if character.isdigit()
        ),

        "entropy": calculate_entropy(value),
    }


def get_probability(
    model,
    X,
    positive_label
):
    probabilities = model.predict_proba(X)

    classes = list(model.classes_)

    if positive_label not in classes:
        raise ValueError(
            f"Expected label {positive_label} "
            f"in model classes {classes}"
        )

    positive_index = classes.index(
        positive_label
    )

    return float(
        probabilities[0][positive_index]
    )


# ---------------------------------------------------------
# MAIN PREDICTION
# ---------------------------------------------------------

def predict_url(url):

    # -----------------------------------------------------
    # EXISTING 30-FEATURE MODEL
    # -----------------------------------------------------

    old_features = extract_features(url)

    if len(old_features) != 30:
        raise ValueError(
            "Expected 30 features from "
            f"feature_extractor.py, got "
            f"{len(old_features)}"
        )

    old_X = np.array(
        old_features
    ).reshape(1, -1)

    # Existing model:
    # -1 = PHISHING
    #  1 = LEGITIMATE

    old_phishing_probability = get_probability(
        old_model,
        old_X,
        -1
    )

    old_legitimate_probability = get_probability(
        old_model,
        old_X,
        1
    )

    # -----------------------------------------------------
    # NEW LEXICAL MODEL
    # -----------------------------------------------------

    lexical = lexical_features(url)

    lexical_X = np.array(
        [
            [
                lexical[feature]
                for feature in LEXICAL_FEATURES
            ]
        ]
    )

    # New model:
    # 0 = LEGITIMATE
    # 1 = PHISHING

    lexical_phishing_probability = get_probability(
        lexical_model,
        lexical_X,
        1
    )

    lexical_legitimate_probability = get_probability(
        lexical_model,
        lexical_X,
        0
    )

    # -----------------------------------------------------
    # ENSEMBLE
    # -----------------------------------------------------

    # The lexical model receives 60% weight.
    # The existing 30-feature model receives 40%.

    phishing_probability = (
        0.60 * lexical_phishing_probability
        + 0.40 * old_phishing_probability
    )

    legitimate_probability = (
        0.60 * lexical_legitimate_probability
        + 0.40 * old_legitimate_probability
    )

    # Normalize probabilities for numerical safety.

    total = (
        phishing_probability
        + legitimate_probability
    )

    if total > 0:
        phishing_probability /= total
        legitimate_probability /= total

    phishing_percent = (
        phishing_probability * 100
    )

    legitimate_percent = (
        legitimate_probability * 100
    )

    # -----------------------------------------------------
    # URL WARNING INDICATORS
    # -----------------------------------------------------

    lexical_indicators = 0

    lexical_indicators += lexical["has_ip"]

    lexical_indicators += int(
        lexical["has_https"] == 0
    )

    lexical_indicators += int(
        lexical["suspicious_words"] >= 1
    )

    lexical_indicators += int(
        lexical["num_subdirs"] >= 3
    )

    lexical_indicators += int(
        lexical["num_params"] >= 2
    )

    lexical_indicators += int(
        lexical["url_length"] >= 75
    )

    lexical_indicators += int(
        lexical["digits_count"] >= 6
    )

    # -----------------------------------------------------
    # FINAL THREE-LEVEL CLASSIFICATION
    # -----------------------------------------------------
    #
    # 60%+  -> PHISHING
    # 40-59 -> SUSPICIOUS
    # <40   -> LEGITIMATE
    #
    # Multiple strong structural warnings can still make
    # a lower-probability URL suspicious.

    if phishing_percent >= 60:

        status = "PHISHING"

    elif (
        phishing_percent >= 40
        and lexical_indicators >= 2
    ):

        status = "SUSPICIOUS"

    elif (
        phishing_percent >= 40
        and lexical_indicators < 2
    ):

        status = "SUSPICIOUS"

    elif lexical_indicators >= 4:

        status = "SUSPICIOUS"

    else:

        status = "LEGITIMATE"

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
            "old_model_phishing": round(
                old_phishing_probability * 100,
                2
            ),

            "lexical_model_phishing": round(
                lexical_phishing_probability * 100,
                2
            ),

            "lexical_indicators": lexical_indicators,

            "lexical_features": lexical,
        }
    }
