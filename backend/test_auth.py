import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from backend import app as app_module


class AccountHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="urlshield-auth-")
        app_module.DATABASE_PATH = Path(self.temp_dir.name) / "test.sqlite3"
        app_module._init_db()
        app_module.app.config.update(TESTING=True)
        self.client_a = app_module.app.test_client()
        self.client_b = app_module.app.test_client()
        self.email_a = f"user-a-{uuid.uuid4().hex}@example.test"
        self.email_b = f"user-b-{uuid.uuid4().hex}@example.test"
        self.password = "Unit-Test-Account-Password-43!"

    def tearDown(self):
        self.temp_dir.cleanup()

    @staticmethod
    def csrf(client):
        response = client.get("/api/auth/csrf")
        if response.status_code != 200:
            raise AssertionError(response.get_json())
        return response.get_json()["csrf_token"]

    def post(self, client, path, data):
        return client.post(
            path,
            json=data,
            headers={"X-CSRF-Token": self.csrf(client)},
        )

    def register(self, client, email, name):
        return self.post(
            client,
            "/api/auth/register",
            {
                "full_name": name,
                "email": email,
                "password": self.password,
                "confirm_password": self.password,
            },
        )

    def test_registration_scan_history_report_and_isolation(self):
        self.assertEqual(self.client_b.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.client_b.get("/api/history").status_code, 401)

        registration = self.register(self.client_a, self.email_a, "Test User A")
        self.assertEqual(registration.status_code, 201, registration.get_json())
        self.assertNotIn("password", registration.get_json())

        app_module._init_db()

        connection = sqlite3.connect(app_module.DATABASE_PATH)
        try:
            account_row = connection.execute(
                "SELECT password_hash FROM users WHERE email = ?", (self.email_a,)
            ).fetchone()
        finally:
            connection.close()
        self.assertNotEqual(account_row[0], self.password)

        missing_request_id = self.post(
            self.client_a,
            "/api/predict",
            {"url": "http://127.0.0.1:5000/"},
        )
        self.assertEqual(missing_request_id.status_code, 400)

        scan_request_id = str(uuid.uuid4())
        scan = self.post(
            self.client_a,
            "/api/predict",
            {"url": "http://127.0.0.1:5000/", "scan_id": scan_request_id},
        )
        self.assertEqual(scan.status_code, 200, scan.get_json())
        scan_data = scan.get_json()
        scan_id = scan_data["scan_id"]
        self.assertIsNotNone(scan_id)
        self.assertEqual(len(scan_data["model_details"]["features"]), 30)

        duplicate_scan = self.post(
            self.client_a,
            "/api/predict",
            {"url": "http://127.0.0.1:5000/", "scan_id": scan_request_id},
        )
        self.assertEqual(duplicate_scan.status_code, 200)
        self.assertEqual(duplicate_scan.get_json()["scan_id"], scan_id)

        history_a = self.client_a.get("/api/history?limit=200&offset=0").get_json()
        self.assertEqual(history_a["total"], 1)
        self.assertFalse(history_a["has_more"])
        self.assertEqual(history_a["scans"][0]["scan_id"], scan_id)

        report_a = self.client_a.get(f"/api/history/{scan_id}/report")
        self.assertEqual(report_a.status_code, 200, report_a.get_json())
        self.assertEqual(len(report_a.get_json()["report"]["model_details"]["features"]), 30)
        self.assertEqual(
            report_a.get_json()["report"]["model_details"]["features"],
            scan_data["model_details"]["features"],
        )

        logout = self.post(self.client_a, "/api/auth/logout", {})
        self.assertEqual(logout.status_code, 200)
        self.assertIsNone(self.client_a.get("/api/auth/me").get_json()["user"])

        login = self.post(
            self.client_a,
            "/api/auth/login",
            {"email": self.email_a, "password": self.password},
        )
        self.assertEqual(login.status_code, 200, login.get_json())
        self.assertEqual(self.client_a.get("/api/history").get_json()["total"], 1)
        report_after_login = self.client_a.get(f"/api/history/{scan_id}/report")
        self.assertEqual(report_after_login.status_code, 200)
        self.assertEqual(
            len(report_after_login.get_json()["report"]["model_details"]["features"]),
            30,
        )

        registration_b = self.register(self.client_b, self.email_b, "Test User B")
        self.assertEqual(registration_b.status_code, 201, registration_b.get_json())
        self.assertEqual(self.client_b.get("/api/history").get_json()["total"], 0)
        self.assertEqual(self.client_b.get(f"/api/history/{scan_id}/report").status_code, 404)

        duplicate_email = self.register(self.client_b, self.email_a, "Duplicate User")
        self.assertEqual(duplicate_email.status_code, 409)

        csrf_required = self.client_b.post("/api/auth/logout", json={})
        self.assertEqual(csrf_required.status_code, 403)


if __name__ == "__main__":
    unittest.main()
