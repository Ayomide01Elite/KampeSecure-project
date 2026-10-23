"""
Unit test suite for Flask Benchmark App (Tier A - Instrumented).
Tests verify standard baseline application functionality.
All tests must pass.
"""

import os
import sys
import unittest

# Ensure app module can be imported regardless of execution working directory
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(CURRENT_DIR)
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from app import create_app


class FlaskBenchmarkTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def test_index_route(self):
        """Test the home page returns 200 OK and expected text."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("KampeSecure Tier A Benchmark Flask App", str(response.data))

    def test_health_check_route(self):
        """Test health endpoint returns 200 OK."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

    def test_user_lookup_existing(self):
        """Test looking up an existing user returns 200 and user data."""
        response = self.client.get("/api/user?username=alice")
        self.assertEqual(response.status_code, 200)

    def test_notes_search_normal(self):
        """Test notes search endpoint returns 200 and search results."""
        response = self.client.get("/api/notes?q=welcome")
        self.assertEqual(response.status_code, 200)

    def test_profile_page_normal(self):
        """Test profile page returns 200 for normal user input."""
        response = self.client.get("/profile?name=Alice")
        self.assertEqual(response.status_code, 200)
        self.assertIn("User Profile", str(response.data))

    def test_search_page_normal(self):
        """Test search page returns 200 for normal query input."""
        response = self.client.get("/search?q=security")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Showing results for", str(response.data))


if __name__ == "__main__":
    unittest.main()
