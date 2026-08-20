import pandas as pd

# Load the phishing dataset
data = pd.read_csv("./dataset/phishingData.csv")

print("FIRST 5 ROWS:")
print(data.head())

print("\nDATASET SIZE:")
print(data.shape)

print("\nCOLUMNS:")
print(data.columns.tolist())

print("\nMISSING VALUES:")
print(data.isnull().sum())

print("\nFEATURE COLUMNS:")
print(data.columns.tolist())

