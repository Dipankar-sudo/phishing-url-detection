
import os
import sys
import pandas as pd

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

sys.path.insert(
    0,
    os.path.join(BASE_DIR, "backend")
)

from predict import lexical_features

DATASET_PATH = os.path.join(
    BASE_DIR,
    "dataset",
    "phishing_features_corrected.csv"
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


def main():

    print("\nLoading corrected dataset...")

    df = pd.read_csv(DATASET_PATH)

    sample = df.sample(
        n=min(2000, len(df)),
        random_state=42
    ).reset_index(drop=True)

    mismatches = {feature: 0 for feature in FEATURES}

    print("Checking", len(sample), "URLs...")

    for _, row in sample.iterrows():

        live = lexical_features(row["url"])

        for feature in FEATURES:

            csv_value = float(row[feature])
            live_value = float(live[feature])

            if abs(csv_value - live_value) > 1e-6:
                mismatches[feature] += 1

    print("\nFEATURE CONSISTENCY RESULTS")
    print("=" * 50)

    for feature, count in mismatches.items():
        print(f"{feature:25s}: {count} mismatches")

    total = sum(mismatches.values())

    print("\nTotal mismatches:", total)

    if total == 0:
        print("\nSUCCESS: ALL FEATURES MATCH.")
    else:
        print("\nWARNING: FEATURE MISMATCHES STILL EXIST.")


if __name__ == "__main__":
    main()
