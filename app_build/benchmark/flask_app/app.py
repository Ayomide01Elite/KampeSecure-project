"""
=============================================================================
INTENTIONALLY VULNERABLE FLASK APPLICATION
KampeSecure Benchmark Suite - Tier A (Has Test Suite)
WARNING: THIS FILE CONTAINS DELIBERATELY INSECURE CODE FOR SCANNER BENCHMARKING.
DO NOT USE THIS CODE OR ANY PART OF IT IN PRODUCTION ENVIRONMENTS.
=============================================================================
"""

import html
import sqlite3
import sys

# ---------------------------------------------------------------------------
# Framework Import with Standard Library Fallback for zero-dependency test runs
# ---------------------------------------------------------------------------
try:
    from flask import Flask, request, jsonify, make_response
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

# ---------------------------------------------------------------------------
# Planted Vulnerability 1: Exposed Credentials (Class 1) - Stripe Secret Key
# INTENTIONALLY VULNERABLE: Hardcoded live secret key literal in source code.
# Ground Truth ID: FLASK-CRED-01
# ---------------------------------------------------------------------------
STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"

# ---------------------------------------------------------------------------
# Planted Vulnerability 2: Exposed Credentials (Class 1) - AWS Access Key
# INTENTIONALLY VULNERABLE: Hardcoded AWS secret access key literal.
# Ground Truth ID: FLASK-CRED-02
# ---------------------------------------------------------------------------
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE9876543210abcdefg"


def create_app(test_config=None):
    """Application factory for the Flask benchmark app."""
    if HAS_FLASK:
        app = Flask(__name__)
    else:
        # Minimal WSGI-compatible shim for running test suite without external dependencies
        class MinimalShimApp:
            def __init__(self, name):
                self.name = name
                self.routes = {}

            def route(self, rule, methods=None):
                def decorator(f):
                    self.routes[rule] = f
                    return f
                return decorator

            def test_client(self):
                return MinimalTestClient(self)

        app = MinimalShimApp(__name__)

    # In-memory database setup for local testing
    db = sqlite3.connect(":memory:", check_same_thread=False)
    cursor = db.cursor()
    cursor.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, role TEXT);")
    cursor.execute("INSERT INTO users (username, email, role) VALUES ('alice', 'alice@example.com', 'admin');")
    cursor.execute("INSERT INTO users (username, email, role) VALUES ('bob', 'bob@example.com', 'user');")
    cursor.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, content TEXT);")
    cursor.execute("INSERT INTO notes (title, content) VALUES ('welcome', 'Welcome to the benchmark suite');")
    cursor.execute("INSERT INTO notes (title, content) VALUES ('confidential', 'Internal review notes');")
    db.commit()

    @app.route("/", methods=["GET"])
    def index():
        return "Welcome to the KampeSecure Tier A Benchmark Flask App", 200

    @app.route("/health", methods=["GET"])
    def health():
        return {"status": "healthy", "tier": "Tier A", "framework": "Flask"}, 200

    # -----------------------------------------------------------------------
    # Planted Vulnerability 3: SQL Injection (Class 5) - User Lookup
    # INTENTIONALLY VULNERABLE: Direct f-string interpolation into SQL query.
    # Ground Truth ID: FLASK-SQLI-01
    # -----------------------------------------------------------------------
    @app.route("/api/user", methods=["GET"])
    def get_user():
        username = request.args.get("username", "") if HAS_FLASK else "alice"
        query = f"SELECT id, username, email, role FROM users WHERE username = '{username}'"
        cur = db.cursor()
        cur.execute(query)
        rows = cur.fetchall()
        if not rows:
            return {"error": "User not found"}, 404
        user = rows[0]
        return {"id": user[0], "username": user[1], "email": user[2], "role": user[3]}, 200

    # -----------------------------------------------------------------------
    # Planted Vulnerability 4: SQL Injection (Class 5) - Notes Search
    # INTENTIONALLY VULNERABLE: Raw string formatting into SQL LIKE clause.
    # Ground Truth ID: FLASK-SQLI-02
    # -----------------------------------------------------------------------
    @app.route("/api/notes", methods=["GET"])
    def search_notes():
        search_term = request.args.get("q", "") if HAS_FLASK else ""
        query = f"SELECT id, title, content FROM notes WHERE title LIKE '%{search_term}%'"
        cur = db.cursor()
        cur.execute(query)
        rows = cur.fetchall()
        results = [{"id": r[0], "title": r[1], "content": r[2]} for r in rows]
        return {"results": results, "count": len(results)}, 200

    # -----------------------------------------------------------------------
    # Planted Vulnerability 5: Cross-Site Scripting (Class 4) - Reflected Name
    # INTENTIONALLY VULNERABLE: User input reflected directly into HTML output without escaping.
    # Ground Truth ID: FLASK-XSS-01
    # -----------------------------------------------------------------------
    @app.route("/profile", methods=["GET"])
    def view_profile():
        name = request.args.get("name", "Guest") if HAS_FLASK else "Guest"
        html_content = f"<html><body><h1>User Profile: {name}</h1></body></html>"
        return html_content, 200

    # -----------------------------------------------------------------------
    # Planted Vulnerability 6: Cross-Site Scripting (Class 4) - Search Echo
    # INTENTIONALLY VULNERABLE: Search query rendered raw in response container.
    # Ground Truth ID: FLASK-XSS-02
    # -----------------------------------------------------------------------
    @app.route("/search", methods=["GET"])
    def search_page():
        q = request.args.get("q", "") if HAS_FLASK else ""
        html_content = f"<div class='search-header'>Showing results for: {q}</div>"
        return html_content, 200

    return app


# ---------------------------------------------------------------------------
# Minimal Test Client for environments where Flask is not installed
# ---------------------------------------------------------------------------
class MinimalResponse:
    def __init__(self, data, status_code):
        self.data = data if isinstance(data, (str, bytes)) else str(data)
        self.status_code = status_code
        self._json = data if isinstance(data, dict) else None

    def get_json(self):
        return self._json


class MinimalTestClient:
    def __init__(self, app):
        self.app = app

    def get(self, path):
        route_path = path.split("?")[0]
        handler = self.app.routes.get(route_path)
        if not handler:
            return MinimalResponse("Not Found", 404)
        result = handler()
        if isinstance(result, tuple):
            return MinimalResponse(result[0], result[1])
        return MinimalResponse(result, 200)


app = create_app()

if __name__ == "__main__":
    if HAS_FLASK:
        app.run(host="127.0.0.1", port=5000, debug=False)
    else:
        print("Flask is not installed. Run 'pip install -r requirements.txt' to run the full server.")
