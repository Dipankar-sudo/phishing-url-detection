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

## Accounts and personal scan history

The Flask API initializes a SQLite database at `backend/instance/urlshield.sqlite3` the first time it starts. User passwords are stored as Werkzeug password hashes. Authenticated scans, their original Random Forest model details, and all 30 extracted feature values are stored per account. Guest scans remain in browser storage.

For local development, start Flask on `127.0.0.1:5000` and Vite on its default port. The Vite `/api` proxy keeps account requests and session cookies on the frontend origin. The development server creates a random session signing key in the ignored `backend/instance/session.key` file when `URLSHIELD_SECRET_KEY` is not set.

For production, set a stable, private `URLSHIELD_SECRET_KEY` and `URLSHIELD_ENV=production`. Serve the frontend and proxy `/api` to Flask on the same site. Secure session cookies are enabled by default in production. If hosting the API on a separate origin, set `URLSHIELD_FRONTEND_ORIGINS` to the exact frontend origin and configure `URLSHIELD_COOKIE_SAMESITE=None` with HTTPS and `URLSHIELD_COOKIE_SECURE=1`.

Available account endpoints include registration, login, logout, current session, dashboard summary, personal scan history, history deletion, and owner-checked PDF report data. Mutating requests require the session CSRF token in the `X-CSRF-Token` header.
