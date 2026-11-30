import os
import pandas as pd

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_features.csv"
)

FEATURES = [
    "url_length", "num_dots", "has_https",
    "has_ip", "num_subdirs", "num_params",
    "suspicious_words", "special_char_count",
    "digits_count", "entropy"
]

df = pd.read_csv(PATH)

grouped = df.groupby(FEATURES)["label"].agg(
    count="size",
    unique_labels="nunique"
)

duplicates = grouped[grouped["count"] > 1]

conflicts = grouped[
    (grouped["count"] > 1) &
    (grouped["unique_labels"] > 1)
]

print("\n========== DATA LEAKAGE SUMMARY ==========")
print("Total records:", len(df))
print("Unique feature combinations:", len(grouped))
print("Repeated feature combinations:", len(duplicates))
print("Conflicting label combinations:", len(conflicts))

print("\n========== CONFLICT SUMMARY ==========")

if len(conflicts) == 0:
    print("No conflicting labels found.")
else:
    print("Conflicting groups:", len(conflicts))
    print("Records involved:", int(conflicts["count"].sum()))

print("\n========== COMPLETE ==========")