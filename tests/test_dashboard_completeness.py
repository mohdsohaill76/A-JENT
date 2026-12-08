"""
Automated Tests for Task 2: Dashboard Completeness & API Endpoints
------------------------------------------------------------------
Verifies:
1. /api/profile GET and POST with authenticated persistent storage.
2. /api/profile unauthenticated access returns HTTP 401.
3. User profile updates are strictly isolated between accounts.
4. /api/settings GET and POST for genuinely supported application preferences.
5. /api/settings unauthenticated access returns HTTP 401.
6. /api/settings user isolation (preferences do not leak between users).
7. /api/notifications/status reports accurate delivery channel configuration.
8. /api/coaching is completely removed and returns 404.
"""

import json
import os
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import db
from dashboard.app import app, limiter


class TestDashboardCompleteness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = True

    def setUp(self):
        limiter.reset()
        self.client = app.test_client()

    def tearDown(self):
        limiter.reset()

    def _get_csrf_token(self, client):
        res = client.get("/api/csrf-token")
        data = json.loads(res.data.decode("utf-8"))
        return data["csrf_token"]

    def _register_and_login(self, client, email, password="Password123!", name="Test User"):
        users = db.load_users()
        if email in users:
            users.pop(email, None)
            try:
                with open(db.USERS_FILE, "w", encoding="utf-8") as f:
                    json.dump(users, f, indent=2, ensure_ascii=False)
            except Exception:
                pass

        token = self._get_csrf_token(client)
        res = client.post(
            "/api/auth/register",
            data=json.dumps({"name": name, "email": email, "password": password}),
            headers={"Content-Type": "application/json", "X-CSRFToken": token},
        )
        self.assertEqual(res.status_code, 200)
        return json.loads(res.data.decode("utf-8"))

    def test_unauthenticated_access_returns_401(self):
        """Unauthenticated requests to profile, settings, coaching, and notifications return 401."""
        token = self._get_csrf_token(self.client)

        res_prof = self.client.get("/api/profile")
        self.assertEqual(res_prof.status_code, 401)

        res_sett = self.client.get("/api/settings")
        self.assertEqual(res_sett.status_code, 401)

        res_notif = self.client.get("/api/notifications/status")
        self.assertEqual(res_notif.status_code, 401)

    def test_profile_get_and_post_persistence(self):
        """Profile can be retrieved and updated with persistence."""
        email = "profile_user@example.com"
        self._register_and_login(self.client, email, name="Initial Name")
        token = self._get_csrf_token(self.client)

        # GET initial profile
        res_get = self.client.get("/api/profile")
        self.assertEqual(res_get.status_code, 200)
        data = json.loads(res_get.data.decode("utf-8"))
        self.assertTrue(data.get("success"))
        self.assertEqual(data["profile"]["name"], "Initial Name")
        self.assertEqual(data["profile"]["email"], email)

        # POST profile updates
        update_payload = {
            "name": "Updated Engineer",
            "headline": "Full-Stack Software Engineer",
            "location": "Bangalore, India",
            "skills": ["Python", "React", "TypeScript", "Docker"],
            "target_roles": ["Software Engineer Intern", "Junior Backend Developer"],
            "experience_years": 1.5,
            "github_url": "https://github.com/example",
            "linkedin_url": "https://linkedin.com/in/example",
            "bio": "Building scalable web tools.",
        }
        res_post = self.client.post(
            "/api/profile",
            data=json.dumps(update_payload),
            headers={"Content-Type": "application/json", "X-CSRFToken": token},
        )
        self.assertEqual(res_post.status_code, 200)
        post_data = json.loads(res_post.data.decode("utf-8"))
        self.assertTrue(post_data.get("success"))

        # Verify persistent read
        res_verify = self.client.get("/api/profile")
        self.assertEqual(res_verify.status_code, 200)
        verify_data = json.loads(res_verify.data.decode("utf-8"))["profile"]
        self.assertEqual(verify_data["name"], "Updated Engineer")
        self.assertEqual(verify_data["headline"], "Full-Stack Software Engineer")
        self.assertEqual(verify_data["skills"], ["Python", "React", "TypeScript", "Docker"])
        self.assertEqual(verify_data["experience_years"], 1.5)

    def test_profile_and_settings_user_isolation(self):
        """User A's profile and settings updates are completely isolated from User B."""
        user_a = "user_a_iso@example.com"
        user_b = "user_b_iso@example.com"

        # User A updates profile and settings
        self._register_and_login(self.client, user_a, name="User A")
        token_a = self._get_csrf_token(self.client)
        self.client.post(
            "/api/profile",
            data=json.dumps({"name": "User A Updated", "headline": "A's Headline", "skills": ["Python"]}),
            headers={"Content-Type": "application/json", "X-CSRFToken": token_a},
        )
        self.client.post(
            "/api/settings",
            data=json.dumps({"similarity_threshold": 0.45, "prefer_remote": False}),
            headers={"Content-Type": "application/json", "X-CSRFToken": token_a},
        )

        # User B logs in
        client_b = app.test_client()
        self._register_and_login(client_b, user_b, name="User B")
        token_b = self._get_csrf_token(client_b)

        # Check User B's profile: should NOT have User A's data
        res_prof_b = client_b.get("/api/profile")
        prof_b = json.loads(res_prof_b.data.decode("utf-8"))["profile"]
        self.assertEqual(prof_b["name"], "User B")
        self.assertEqual(prof_b["headline"], "")
        self.assertEqual(prof_b["skills"], [])

        # Check User B's settings: should have default settings, not User A's custom 0.45
        res_sett_b = client_b.get("/api/settings")
        sett_b = json.loads(res_sett_b.data.decode("utf-8"))["settings"]
        self.assertNotEqual(sett_b["similarity_threshold"], 0.45)
        self.assertTrue(sett_b["prefer_remote"])

    def test_settings_get_and_post_persistence(self):
        """Settings can be retrieved with defaults and updated persistently."""
        email = "settings_user@example.com"
        self._register_and_login(self.client, email)
        token = self._get_csrf_token(self.client)

        # GET defaults
        res_get = self.client.get("/api/settings")
        self.assertEqual(res_get.status_code, 200)
        data = json.loads(res_get.data.decode("utf-8"))
        self.assertTrue(data.get("success"))
        defaults = data["settings"]
        self.assertIn("similarity_threshold", defaults)
        self.assertIn("prefer_remote", defaults)
        self.assertIn("level_filters", defaults)
        self.assertIn("check_interval_hours", defaults)

        # POST update
        updates = {
            "similarity_threshold": 0.20,
            "prefer_remote": False,
            "preferred_locations": ["Mumbai", "Pune"],
            "level_filters": ["junior", "entry level"],
            "check_interval_hours": 4,
            "auto_apply_threshold": 0.35,
            "auto_apply_enabled": False,
        }
        res_post = self.client.post(
            "/api/settings",
            data=json.dumps(updates),
            headers={"Content-Type": "application/json", "X-CSRFToken": token},
        )
        self.assertEqual(res_post.status_code, 200)

        # Verify persistence
        res_verify = self.client.get("/api/settings")
        verify_sett = json.loads(res_verify.data.decode("utf-8"))["settings"]
        self.assertEqual(verify_sett["similarity_threshold"], 0.20)
        self.assertFalse(verify_sett["prefer_remote"])
        self.assertEqual(verify_sett["preferred_locations"], ["Mumbai", "Pune"])
        self.assertEqual(verify_sett["check_interval_hours"], 4)

    def test_notifications_status_reports_accurate_channels(self):
        """Notifications status endpoint returns channel breakdown and delivery verification guarantee."""
        email = "notif_user@example.com"
        self._register_and_login(self.client, email)

        res = self.client.get("/api/notifications/status")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data.decode("utf-8"))
        self.assertTrue(data.get("success"))
        self.assertIn("channels", data)
        channel_ids = [c["id"] for c in data["channels"]]
        self.assertIn("sendgrid", channel_ids)
        self.assertIn("gmail", channel_ids)
        self.assertIn("telegram", channel_ids)
        self.assertIn("discord", channel_ids)
        self.assertIn("zapier", channel_ids)
        self.assertIn("delivery_guarantee", data)
        self.assertIn("confirmed", data["delivery_guarantee"].lower())

    def test_coaching_endpoint_removed(self):
        """Coaching endpoint has been completely removed from application and returns 404."""
        email = "coach_user@example.com"
        self._register_and_login(self.client, email)
        res = self.client.get("/api/coaching")
        self.assertEqual(res.status_code, 404)


if __name__ == "__main__":
    unittest.main()
