import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, request, session
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from .predict import predict_url
except ImportError:
    from predict import predict_url


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DATABASE_PATH = Path(
    os.environ.get("URLSHIELD_DATABASE", INSTANCE_DIR / "urlshield.sqlite3")
).expanduser().resolve()
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
NAME_MIN_LENGTH = 2
NAME_MAX_LENGTH = 100
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
EXPECTED_FEATURE_COUNT = 30
ALLOWED_CLASSIFICATIONS = {"PHISHING", "SUSPICIOUS", "LEGITIMATE"}


def _bool_env(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_user(row):
    return {"id": row["id"], "full_name": row["full_name"], "email": row["email"]}


def _get_db():
    if "db" not in g:
        DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(DATABASE_PATH, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        g.db = connection
    return g.db


def _close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def _init_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA busy_timeout = 10000")
        schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
        if schema_version > 1:
            raise RuntimeError("Database schema is newer than this URL Shield application.")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL
                    CHECK (length(full_name) BETWEEN 2 AND 100),
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                request_id TEXT,
                url TEXT NOT NULL CHECK (length(url) BETWEEN 1 AND 4096),
                classification TEXT NOT NULL
                    CHECK (classification IN ('PHISHING', 'SUSPICIOUS', 'LEGITIMATE')),
                phishing_probability REAL NOT NULL
                    CHECK (phishing_probability BETWEEN 0 AND 100),
                legitimate_probability REAL NOT NULL
                    CHECK (legitimate_probability BETWEEN 0 AND 100),
                scanned_at TEXT NOT NULL,
                model_details_json TEXT NOT NULL,
                features_json TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                UNIQUE (user_id, request_id)
            );

            CREATE INDEX IF NOT EXISTS scans_user_recent
                ON scans(user_id, scanned_at DESC, id DESC);
            PRAGMA user_version = 1;
            """
        )
        connection.commit()
    finally:
        connection.close()


def _development_secret():
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    secret_path = INSTANCE_DIR / "session.key"
    try:
        with secret_path.open("x", encoding="ascii") as secret_file:
            secret_file.write(secrets.token_hex(48))
    except FileExistsError:
        pass
    secret = secret_path.read_text(encoding="ascii").strip()
    if len(secret) < 64:
        raise RuntimeError("The local URL Shield session key is invalid.")
    if os.name != "nt":
        secret_path.chmod(0o600)
    return secret


def _csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _require_user(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({"error": "Sign in to access this account resource."}), 401
        user = _get_db().execute(
            "SELECT id, full_name, email FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            session.clear()
            return jsonify({"error": "Your session has expired. Sign in again."}), 401
        g.current_user = user
        return handler(*args, **kwargs)

    return wrapped


def _scan_payload(row):
    model_details = json.loads(row["model_details_json"])
    features = json.loads(row["features_json"])
    model_details["features"] = features
    return {
        "id": row["id"],
        "scan_id": row["id"],
        "url": row["url"],
        "status": row["classification"],
        "phishing_probability": row["phishing_probability"],
        "legitimate_probability": row["legitimate_probability"],
        "scanned_at": row["scanned_at"],
        "model_details": model_details,
    }


def _find_owned_scan(scan_id):
    return _get_db().execute(
        """
        SELECT id, url, classification, phishing_probability,
               legitimate_probability, scanned_at, model_details_json,
               features_json
        FROM scans
        WHERE id = ? AND user_id = ?
        """,
        (scan_id, g.current_user["id"]),
    ).fetchone()


app = Flask(__name__)
configured_secret = os.environ.get("URLSHIELD_SECRET_KEY")
is_production = os.environ.get("URLSHIELD_ENV", "development").lower() == "production"
if is_production and not configured_secret:
    raise RuntimeError("Set URLSHIELD_SECRET_KEY before starting in production.")
app.secret_key = configured_secret or _development_secret()
app.config.update(
    SESSION_COOKIE_NAME="urlshield_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=_bool_env("URLSHIELD_COOKIE_SECURE", is_production),
    SESSION_COOKIE_SAMESITE=os.environ.get("URLSHIELD_COOKIE_SAMESITE", "Lax"),
    PERMANENT_SESSION_LIFETIME=timedelta(days=14),
    MAX_CONTENT_LENGTH=1024 * 1024,
)
allowed_origins = [
    origin.strip()
    for origin in os.environ.get(
        "URLSHIELD_FRONTEND_ORIGINS",
        "http://127.0.0.1:5173,http://localhost:5173",
    ).split(",")
    if origin.strip()
]
CORS(
    app,
    resources={r"/api/*": {"origins": allowed_origins}},
    supports_credentials=True,
    allow_headers=["Content-Type", "X-CSRF-Token"],
    methods=["GET", "POST", "DELETE", "OPTIONS"],
)
app.teardown_appcontext(_close_db)


@app.before_request
def protect_mutating_requests():
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return None
    expected = session.get("csrf_token", "")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return jsonify({"error": "Request verification failed. Refresh and try again."}), 403
    return None


@app.get("/")
@app.get("/api/")
def home():
    return jsonify({"message": "URL Shield API is running", "status": "OPERATIONAL"})


@app.get("/api/auth/csrf")
def csrf_token():
    return jsonify({"csrf_token": _csrf_token()})


@app.get("/api/auth/me")
def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"user": None})
    row = _get_db().execute(
        "SELECT id, full_name, email FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None:
        session.clear()
        return jsonify({"user": None})
    return jsonify({"user": _load_user(row)})


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Provide registration details as JSON."}), 400

    full_name = data.get("full_name")
    email = data.get("email")
    password = data.get("password")
    confirmation = data.get("confirm_password")
    if not all(isinstance(value, str) for value in (full_name, email, password, confirmation)):
        return jsonify({"error": "Complete every registration field."}), 400

    full_name = " ".join(full_name.split())
    email = email.strip().lower()
    if not NAME_MIN_LENGTH <= len(full_name) <= NAME_MAX_LENGTH:
        return jsonify({"error": "Full name must be between 2 and 100 characters."}), 400
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        return jsonify({"error": "Enter a valid email address."}), 400
    if len(password) < PASSWORD_MIN_LENGTH:
        return jsonify({"error": "Password must be at least 12 characters long."}), 400
    if len(password) > PASSWORD_MAX_LENGTH:
        return jsonify({"error": "Password must be 128 characters or fewer."}), 400
    if password != confirmation:
        return jsonify({"error": "Passwords do not match."}), 400

    connection = _get_db()
    try:
        cursor = connection.execute(
            "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (full_name, email, generate_password_hash(password), _utc_now()),
        )
        connection.commit()
    except sqlite3.IntegrityError:
        connection.rollback()
        return jsonify({"error": "An account with this email already exists."}), 409

    session.clear()
    session.permanent = True
    session["user_id"] = cursor.lastrowid
    token = _csrf_token()
    return jsonify(
        {
            "user": {"id": cursor.lastrowid, "full_name": full_name, "email": email},
            "csrf_token": token,
        }
    ), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Provide sign-in details as JSON."}), 400
    email = data.get("email")
    password = data.get("password")
    if (
        not isinstance(email, str)
        or not isinstance(password, str)
        or not email.strip()
        or not password
    ):
        return jsonify({"error": "Enter your email address and password."}), 400
    if len(email) > 254 or len(password) > PASSWORD_MAX_LENGTH:
        return jsonify({"error": "Email or password exceeds the allowed length."}), 400

    row = _get_db().execute(
        "SELECT id, full_name, email, password_hash FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Email or password is incorrect."}), 401

    session.clear()
    session.permanent = True
    session["user_id"] = row["id"]
    token = _csrf_token()
    return jsonify({"user": _load_user(row), "csrf_token": token})


@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify({"message": "Signed out."})


@app.get("/api/dashboard")
@_require_user
def dashboard():
    connection = _get_db()
    counts = connection.execute(
        """
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN classification = 'PHISHING' THEN 1 ELSE 0 END) AS phishing,
               SUM(CASE WHEN classification = 'LEGITIMATE' THEN 1 ELSE 0 END) AS legitimate
        FROM scans WHERE user_id = ?
        """,
        (g.current_user["id"],),
    ).fetchone()
    recent = connection.execute(
        """
        SELECT id, url, classification, phishing_probability,
               legitimate_probability, scanned_at, model_details_json, features_json
        FROM scans WHERE user_id = ? ORDER BY scanned_at DESC, id DESC LIMIT 5
        """,
        (g.current_user["id"],),
    ).fetchall()
    return jsonify(
        {
            "user": _load_user(g.current_user),
            "stats": {
                "total": counts["total"] or 0,
                "phishing": counts["phishing"] or 0,
                "legitimate": counts["legitimate"] or 0,
            },
            "recent_scans": [_scan_payload(row) for row in recent],
        }
    )


@app.get("/api/history")
@_require_user
def scan_history():
    try:
        limit = min(max(int(request.args.get("limit", "100")), 1), 200)
        offset = max(int(request.args.get("offset", "0")), 0)
    except ValueError:
        return jsonify({"error": "History limit and offset must be numbers."}), 400
    connection = _get_db()
    total = connection.execute(
        "SELECT COUNT(*) AS total FROM scans WHERE user_id = ?",
        (g.current_user["id"],),
    ).fetchone()["total"]
    rows = connection.execute(
        """
        SELECT id, url, classification, phishing_probability,
               legitimate_probability, scanned_at, model_details_json, features_json
        FROM scans WHERE user_id = ? ORDER BY scanned_at DESC, id DESC LIMIT ? OFFSET ?
        """,
        (g.current_user["id"], limit, offset),
    ).fetchall()
    return jsonify(
        {
            "scans": [_scan_payload(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(rows) < total,
        }
    )


@app.delete("/api/history")
@_require_user
def clear_scan_history():
    _get_db().execute("DELETE FROM scans WHERE user_id = ?", (g.current_user["id"],))
    _get_db().commit()
    return jsonify({"message": "Your scan history was cleared."})


@app.get("/api/history/<int:scan_id>/report")
@_require_user
def scan_report(scan_id):
    row = _find_owned_scan(scan_id)
    if row is None:
        return jsonify({"error": "Scan report not found."}), 404
    report = _scan_payload(row)
    if len(report["model_details"].get("features", {})) != EXPECTED_FEATURE_COUNT:
        app.logger.error("Stored scan %s does not contain 30 model features", scan_id)
        return jsonify({"error": "This scan does not have a complete feature report."}), 409
    return jsonify({"report": report})


@app.post("/api/predict")
@app.post("/predict")
def predict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Provide the URL as JSON."}), 400
    url = data.get("url")
    if not isinstance(url, str) or not url.strip() or len(url.strip()) > 4096:
        return jsonify({"error": "Please provide a valid URL (up to 4096 characters)."}), 400
    url = url.strip()

    client_scan_id = data.get("scan_id")
    if client_scan_id is not None:
        try:
            client_scan_id = str(uuid.UUID(str(client_scan_id)))
        except (ValueError, AttributeError, TypeError):
            return jsonify({"error": "Invalid scan request identifier."}), 400
    elif session.get("user_id"):
        return jsonify({"error": "A scan request identifier is required for account history."}), 400

    try:
        result = predict_url(url)
        response_payload = {
            "url": result["url"],
            "status": result["status"],
            "phishing_probability": result["phishing_probability"],
            "legitimate_probability": result["legitimate_probability"],
            "model_details": result.get("model_details", {}),
            "scan_id": None,
            "scanned_at": _utc_now(),
        }

        user_id = session.get("user_id")
        if not user_id:
            return jsonify(response_payload), 200

        model_details = response_payload["model_details"]
        features = model_details.get("features")
        if not isinstance(features, dict) or len(features) != EXPECTED_FEATURE_COUNT:
            app.logger.error("Prediction did not produce all 30 Random Forest features")
            return jsonify({"error": "The prediction did not include all 30 model features."}), 500
        if response_payload["status"] not in ALLOWED_CLASSIFICATIONS:
            return jsonify({"error": "Prediction returned an unsupported classification."}), 500

        connection = _get_db()
        if client_scan_id:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT id, url, classification, phishing_probability,
                       legitimate_probability, scanned_at, model_details_json, features_json
                FROM scans WHERE user_id = ? AND request_id = ?
                """,
                (user_id, client_scan_id),
            ).fetchone()
            if existing is not None:
                connection.commit()
                if existing["url"] != url:
                    return jsonify({"error": "This scan request identifier was already used."}), 409
                return jsonify(_scan_payload(existing)), 200

        connection.execute(
            """
            INSERT INTO scans (
                user_id, request_id, url, classification,
                phishing_probability, legitimate_probability, scanned_at,
                model_details_json, features_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                client_scan_id,
                response_payload["url"],
                response_payload["status"],
                response_payload["phishing_probability"],
                response_payload["legitimate_probability"],
                response_payload["scanned_at"],
                json.dumps(model_details, allow_nan=False),
                json.dumps(features, allow_nan=False),
            ),
        )
        connection.commit()
        saved = connection.execute(
            """
            SELECT id, url, classification, phishing_probability,
                   legitimate_probability, scanned_at, model_details_json, features_json
            FROM scans WHERE id = last_insert_rowid()
            """
        ).fetchone()
        return jsonify(_scan_payload(saved)), 200
    except (TypeError, ValueError) as error:
        app.logger.exception("Prediction data could not be saved")
        return jsonify({"error": str(error)}), 500
    except Exception:
        app.logger.exception("Prediction failed")
        return jsonify({"error": "Unable to analyze this URL right now."}), 500


with app.app_context():
    _init_db()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
