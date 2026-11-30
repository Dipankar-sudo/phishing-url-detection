
import os
import pandas as pd

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATASET_PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_features.csv"
)

data = pd.read_csv(DATASET_PATH)

print("=" * 60)
print("LEXICAL DATASET ANALYSIS")
print("=" * 60)

print("\nDATASET SIZE:")
print(data.shape)

print("\nCOLUMNS:")
print(data.columns.tolist())

print("\nMISSING VALUES:")
print(data.isnull().sum())

print("\nCLASS DISTRIBUTION:")
print(data["label"].value_counts())

print("\nCLASS DISTRIBUTION (%):")
print(
    data["label"].value_counts(normalize=True) * 100
)

print("\nDUPLICATE URLS:")
print(data["url"].duplicated().sum())

print("\nDUPLICATE FEATURE VECTORS:")
features = [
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

print(
    data.duplicated(subset=features).sum()
)

print("\nFEATURE STATISTICS:")
print(data[features].describe().round(3))

print("\nFEATURE CORRELATION WITH LABEL:")
print(
    data[features + ["label"]]
    .corr()["label"]
    .sort_values(ascending=False)
)

print("\nFIRST FIVE ROWS:")
print(data.head().to_string())

print("\nANALYSIS COMPLETE")
