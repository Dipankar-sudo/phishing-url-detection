PhishGuard – AI-Assisted Phishing URL Detection System

PhishGuard is a machine learning-based web application designed to identify and classify potentially malicious URLs. It uses a Random Forest classification model to distinguish between legitimate, suspicious, and phishing URLs.

The system combines URL feature extraction, machine learning predictions, authentication, and feature-based explainability to help users assess potentially dangerous URLs.

Project Overview

PhishGuard analyzes the characteristics of a submitted URL and processes the extracted features through a trained Random Forest model.

The application provides prediction results, probability scores, and indicators of suspicious URL characteristics to help users understand why a URL may be considered unsafe.

Key Features

* URL Detection: Classifies URLs as Legitimate, Suspicious, or Phishing.
* Random Forest Model: Uses a supervised machine learning classifier for URL classification.
* Feature Extraction: Extracts URL-based characteristics such as URL length, IP address usage, special characters, domain information, and other suspicious patterns.
* Explainable AI (XAI): Displays suspicious URL characteristics and feature-based indicators associated with predictions.
* Probability Scores: Provides phishing and legitimate probability scores.
* User Authentication: Includes an authentication system for user access.
* PDF Reports: Supports generating PDF reports containing URL analysis and prediction results.
* Web Interface: Provides a React-based frontend connected to a Flask backend.

Technology Stack

Frontend

* React.js
* JavaScript
* HTML5
* CSS3
* Vite

Backend

* Python
* Flask
* Flask-CORS

Machine Learning

* Scikit-learn
* Random Forest Classifier
* Pandas
* NumPy

Feature Extraction

* Regular Expressions
* Python Socket
* IP Address Processing
* Requests
* BeautifulSoup
* WHOIS

Development Tools

* Visual Studio Code
* Git
* GitHub

System Architecture

The application follows a frontend-backend architecture.

1. The user submits a URL through the React interface.
2. The Flask backend receives the URL.
3. The feature extraction module analyzes the URL and extracts relevant characteristics.
4. The trained Random Forest model processes the extracted features.
5. The system generates a classification result and probability scores.
6. The XAI component displays relevant suspicious characteristics.
7. The user can generate a PDF report containing the analysis results.

Explainable AI (XAI)

PhishGuard includes a feature-based explainability component to make classification results easier to understand.

Instead of displaying only a prediction, the system identifies suspicious characteristics found during URL analysis.

Examples include:

* Unusually long URLs.
* Suspicious URL structures.
* IP address usage.
* Abnormal domain characteristics.
* Suspicious DNS-related indicators.

These indicators provide additional context about the detected URL patterns.

Project Structure

phishing-url-detection/
│
├── backend/
│   ├── app.py
│   ├── predict.py
│   ├── feature_extractor.py
│   └── test_auth.py
│
├── dataset/
│   ├── phishing_features.csv
│   ├── phishing_features_corrected.csv
│   └── PhishingData.csv
│
├── frontend/
│   ├── public/
│   ├── src/
│   ├── package.json
│   └── vite.config.js
│
├── model/
│   └── trained model files
│
├── .gitignore
└── README.md

Installation and Setup

1. Clone the Repository

git clone https://github.com/Dipankar-sudo/phishing-url-detection.git

2. Navigate to the Project

cd phishing-url-detection

3. Set Up the Backend

cd backend

Create a virtual environment:

python -m venv venv

Activate it on Windows:

venv\Scripts\activate

Install the backend dependencies using the project’s requirements file:

pip install -r requirements.txt

Start the Flask server:

python app.py

4. Set Up the Frontend

Open another terminal:

cd frontend

Install dependencies:

npm install

Start the development server:

npm run dev

Open the local URL displayed by Vite in your browser.

Project Objectives

* Detect phishing URLs using machine learning.
* Identify suspicious URL characteristics through feature extraction.
* Provide understandable prediction indicators through XAI.
* Present classification results and probability scores.
* Generate PDF reports for URL analysis.
* Provide a web-based interface with user authentication.

Future Improvements

* More detailed natural-language explanations of suspicious URL characteristics.
* Improved detection accuracy through additional datasets and feature engineering.
* Enhanced reporting and analysis capabilities.
* Further improvements to the user interface and user experience.

Author

Dipankar Sudo

GitHub: https://github.com/Dipankar-sudo

Project: PhishGuard – AI-Assisted Phishing URL Detection System
