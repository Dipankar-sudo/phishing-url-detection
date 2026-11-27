from flask import Flask, request, jsonify
from flask_cors import CORS

from predict import predict_url


# Create Flask application
app = Flask(__name__)

# Allow frontend to communicate with backend
CORS(app)


# ==========================================
# HOME ROUTE
# ==========================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "message": "Phishing URL Detection API is running"
    })


# ==========================================
# PREDICTION ROUTE
# ==========================================

@app.route("/predict", methods=["POST"])
def predict():

    try:

        data = request.get_json()

        if not data or "url" not in data:

            return jsonify({
                "error": "URL is required"
            }), 400

        url = data["url"]

        result = predict_url(url)

        return jsonify({
            "url": result["url"],
            "status": result["status"],
            "phishing_probability": result["phishing_probability"],
            "legitimate_probability": result["legitimate_probability"]
        })

    except Exception as error:

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# START SERVER
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )