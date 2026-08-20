# Phishing URL Detection System

A machine learning based system that analyzes URLs and predicts whether a URL is legitimate, suspicious, or phishing.

## Project Overview

This project uses machine learning techniques to identify potentially malicious URLs.

The system extracts different features from a given URL and uses a trained Random Forest model to classify the URL.

## Features

- URL feature extraction
- Machine learning based classification
- Random Forest algorithm
- Phishing probability
- Legitimate probability
- Three-level result:
  - Legitimate
  - Suspicious
  - Phishing

## Project Structure

```text
phishing-url-detection/
│
├── backend/
│   ├── feature_extractor.py
│   └── predict.py
│
├── dataset/
│   └── PhishingData.csv
│
├── frontend/
│
├── model/
│   ├── explore_dataset.py
│   ├── train_model.py
│   └── phishing_model.pkl
│
├── .gitignore
└── README.md
Technologies Used

* Python
* Pandas
* Scikit-learn
* Joblib
* Random Forest
* React
* Git & GitHub

How It Works

1. User enters a URL.
2. The system extracts features from the URL.
3. The extracted features are passed to the trained machine learning model.
4. The Random Forest model calculates the probability of the URL being phishing or legitimate.
5. The system displays the final classification.

Machine Learning Model

The project currently uses a Random Forest classifier.

The model is trained using URL-based features and produces two classes:

* 1 → Legitimate
* -1 → Phishing

A probability-based threshold is then used to provide three levels of classification.

Current Status

The core URL feature extraction and machine learning prediction system has been implemented and tested.

Further development will include improving the dataset, model evaluation, frontend integration, and overall system performance.

Disclaimer

This project is developed for educational and research purposes.