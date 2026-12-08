"""
Automated Regression Tests for Task 3: Database Reliability & User Isolation
----------------------------------------------------------------------------
Verifies:
1. MongoDB update documents use valid operators ($set) across all write paths.
2. Local JSON fallback isolates user data for seen jobs, applied jobs, profiles, and settings.
3. Legacy JSON format without user isolation remains backward-compatible for default_user.
4. Order persistence and retrieval work properly in both MongoDB and JSON fallback.
5. Updates for one user cannot corrupt or overwrite data belonging to another user.
"""

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import db


class TestDatabaseReliability(unittest.TestCase):
    def setUp(self):
        self.test_user_1 = "usr_test_rel_user_1"
        self.test_user_2 = "usr_test_rel_user_2"

        # Backup files
        self._backups = {}
        for fpath in [
            db.SEEN_JOBS_FILE,
            db.APPLIED_JOBS_FILE,
            db.USER_PROFILES_FILE,
            db.USER_SETTINGS_FILE,
            db.ORDERS_FILE,
        ]:
            if fpath.exists():
                try:
                    self._backups[fpath] = fpath.read_text(encoding="utf-8")
                except Exception:
                    pass

    def tearDown(self):
        # Restore backed up files
        for fpath, content in self._backups.items():
            try:
                fpath.write_text(content, encoding="utf-8")
            except Exception:
                pass
        # Remove any newly created test files that didn't exist before
        for fpath in [
            db.USER_PROFILES_FILE,
            db.USER_SETTINGS_FILE,
            db.ORDERS_FILE,
        ]:
            if fpath not in self._backups and fpath.exists():
                try:
                    fpath.unlink()
                except Exception:
                    pass

    # ── 1. MongoDB Operator Validation Tests ─────────────────────────────────

    def test_save_cycle_stats_uses_valid_set_operator(self):
        """save_cycle_stats must use '$set' operator in MongoDB update_one, never empty string."""
        mock_db = MagicMock()
        with patch.object(db, "_connected", True), patch.object(db, "_db", mock_db):
            stats = [{"timestamp": "2026-10-28T12:00:00Z", "total_fetched": 10}]
            db.save_cycle_stats(stats)

            mock_db.cycle_stats.update_one.assert_called_once()
            args, kwargs = mock_db.cycle_stats.update_one.call_args
            filter_doc, update_doc = args[0], args[1]
            self.assertEqual(filter_doc, {"timestamp": "2026-10-28T12:00:00Z"})
            self.assertIn("$set", update_doc)
            self.assertNotIn("", update_doc)
            self.assertEqual(update_doc["$set"]["total_fetched"], 10)
            self.assertTrue(kwargs.get("upsert"))

    def test_save_raw_jobs_uses_valid_set_operator(self):
        """save_raw_jobs must use '$set' operator in pymongo.UpdateOne ops, never empty string."""
        mock_db = MagicMock()
        with patch.object(db, "_connected", True), patch.object(db, "_db", mock_db):
            jobs = [{
                "id": "job_123",
                "title": "Backend Engineer",
                "company": "Test Co",
                "url": "https://example.com/job1",
                "location": "Remote",
                "description": "Python dev",
                "source": "RemoteOK",
            }]
            db.save_raw_jobs(jobs)

            mock_db.jobs.bulk_write.assert_called_once()
            ops = mock_db.jobs.bulk_write.call_args[0][0]
            self.assertEqual(len(ops), 1)
            op = ops[0]
            # Verify update document in UpdateOne
            update_doc = op._doc
            self.assertIn("$set", update_doc)
            self.assertNotIn("", update_doc)
            self.assertEqual(update_doc["$set"]["title"], "Backend Engineer")

    def test_save_order_mongodb_uses_valid_set_operator(self):
        """save_order must use '$set' in MongoDB update_one."""
        mock_db = MagicMock()
        with patch.object(db, "_connected", True), patch.object(db, "_db", mock_db):
            order = {
                "order_id": "ord_test_001",
                "user_id": self.test_user_1,
                "amount": 75,
                "currency": "INR",
            }
            db.save_order(order)
            mock_db.orders.update_one.assert_called_once()
            filter_doc, update_doc = mock_db.orders.update_one.call_args[0][:2]
            self.assertEqual(filter_doc, {"order_id": "ord_test_001"})
            self.assertIn("$set", update_doc)
            self.assertEqual(update_doc["$set"]["user_id"], self.test_user_1)

    # ── 2. Local JSON Fallback & User Isolation Tests ─────────────────────────

    def test_seen_jobs_json_user_isolation(self):
        """Updates to user 1 seen jobs cannot be read or overwritten by user 2 in JSON fallback."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            # User 1 saves seen jobs
            user1_jobs = {
                "job_u1_1": {"score": 0.85, "title": "U1 Role", "company": "Co 1"},
                "job_u1_2": {"score": 0.72, "title": "U1 Role 2", "company": "Co 1"},
            }
            db.save_seen(user1_jobs, user_id=self.test_user_1)

            # User 2 saves different seen jobs
            user2_jobs = {
                "job_u2_1": {"score": 0.90, "title": "U2 Role", "company": "Co 2"},
            }
            db.save_seen(user2_jobs, user_id=self.test_user_2)

            # Verify User 1 sees only their jobs
            loaded_u1 = db.load_seen(user_id=self.test_user_1)
            self.assertEqual(set(loaded_u1.keys()), {"job_u1_1", "job_u1_2"})
            self.assertEqual(loaded_u1["job_u1_1"]["title"], "U1 Role")

            # Verify User 2 sees only their jobs
            loaded_u2 = db.load_seen(user_id=self.test_user_2)
            self.assertEqual(set(loaded_u2.keys()), {"job_u2_1"})
            self.assertEqual(loaded_u2["job_u2_1"]["title"], "U2 Role")

            # User 3 (unrelated) sees empty dict
            loaded_u3 = db.load_seen(user_id="usr_unrelated_3")
            self.assertEqual(loaded_u3, {})

    def test_applied_jobs_json_user_isolation(self):
        """Updates to user 1 applied jobs cannot affect user 2 in JSON fallback."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            u1_applied = {
                "job_app_1": {"title": "App 1", "status": "submitted", "company": "A Corp"},
            }
            db.save_applied(u1_applied, user_id=self.test_user_1)

            u2_applied = {
                "job_app_2": {"title": "App 2", "status": "failed", "company": "B Corp"},
            }
            db.save_applied(u2_applied, user_id=self.test_user_2)

            res_u1 = db.load_applied(user_id=self.test_user_1)
            self.assertEqual(set(res_u1.keys()), {"job_app_1"})
            self.assertEqual(res_u1["job_app_1"]["status"], "submitted")

            res_u2 = db.load_applied(user_id=self.test_user_2)
            self.assertEqual(set(res_u2.keys()), {"job_app_2"})
            self.assertEqual(res_u2["job_app_2"]["status"], "failed")

    def test_user_profiles_json_fallback_persistence(self):
        """User profile updates persist and remain isolated across users in JSON fallback."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            profile_1 = {
                "name": "Candidate Alpha",
                "headline": "Full Stack Dev",
                "skills": ["python", "react"],
            }
            db.save_user_profile(profile_1, user_id=self.test_user_1)

            profile_2 = {
                "name": "Candidate Beta",
                "headline": "Data Scientist",
                "skills": ["pytorch", "pandas"],
            }
            db.save_user_profile(profile_2, user_id=self.test_user_2)

            loaded_p1 = db.get_user_profile(self.test_user_1)
            self.assertEqual(loaded_p1["name"], "Candidate Alpha")
            self.assertEqual(loaded_p1["headline"], "Full Stack Dev")
            self.assertEqual(loaded_p1["skills"], ["python", "react"])

            loaded_p2 = db.get_user_profile(self.test_user_2)
            self.assertEqual(loaded_p2["name"], "Candidate Beta")
            self.assertEqual(loaded_p2["headline"], "Data Scientist")

            # Check nonexistent user
            loaded_p3 = db.get_user_profile("usr_nonexistent")
            self.assertEqual(loaded_p3.get("user_id"), "usr_nonexistent")
            self.assertNotIn("name", loaded_p3)

    def test_user_settings_json_fallback_persistence(self):
        """User settings updates persist and remain isolated across users in JSON fallback."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            settings_1 = {
                "similarity_threshold": 0.15,
                "prefer_remote": True,
                "preferred_locations": ["Bangalore", "Remote"],
            }
            db.save_user_settings(settings_1, user_id=self.test_user_1)

            settings_2 = {
                "similarity_threshold": 0.25,
                "prefer_remote": False,
                "preferred_locations": ["Mumbai"],
            }
            db.save_user_settings(settings_2, user_id=self.test_user_2)

            loaded_s1 = db.get_user_settings(self.test_user_1)
            self.assertEqual(loaded_s1["similarity_threshold"], 0.15)
            self.assertTrue(loaded_s1["prefer_remote"])

            loaded_s2 = db.get_user_settings(self.test_user_2)
            self.assertEqual(loaded_s2["similarity_threshold"], 0.25)
            self.assertFalse(loaded_s2["prefer_remote"])

    def test_orders_persistence_and_retrieval(self):
        """save_order and get_order store and retrieve bound orders in JSON fallback."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            order = {
                "order_id": "ord_unit_test_99",
                "user_id": self.test_user_1,
                "email": "test@example.com",
                "expected_amount": 75,
                "currency": "INR",
                "plan": "monthly",
                "status": "ACTIVE",
            }
            db.save_order(order)

            retrieved = db.get_order("ord_unit_test_99")
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved["order_id"], "ord_unit_test_99")
            self.assertEqual(retrieved["user_id"], self.test_user_1)
            self.assertEqual(retrieved["expected_amount"], 75)
            self.assertEqual(retrieved["currency"], "INR")

            # Non-existent order returns None
            self.assertIsNone(db.get_order("ord_non_existent"))

    def test_legacy_seen_jobs_backward_compatibility(self):
        """A legacy flat seen_jobs.json file continues to be readable for default_user."""
        with patch.object(db, "is_mongodb_connected", return_value=False):
            legacy_data = {
                "legacy_job_1": {"score": 0.5, "title": "Legacy Role"}
            }
            with open(db.SEEN_JOBS_FILE, "w", encoding="utf-8") as f:
                json.dump(legacy_data, f)

            # default_user reads legacy data
            loaded = db.load_seen(db.DEFAULT_USER_ID)
            self.assertIn("legacy_job_1", loaded)

            # But another user gets empty dict and does not leak default_user data
            loaded_other = db.load_seen("usr_distinct_other")
            self.assertEqual(loaded_other, {})


if __name__ == "__main__":
    unittest.main()
