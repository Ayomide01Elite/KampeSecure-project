"""Tests for Credentials and CI/CD Fixers."""

import tempfile
from pathlib import Path

from kampe.engine.fixers.cicd import CICDFixer
from kampe.engine.fixers.credentials import CredentialsFixer
from kampe.models import Finding, Severity, VulnerabilityClass
from kampe.sandbox import Sandbox


def test_credentials_fixer_python_flask_stripe():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text(
            '"""Flask Application."""\n\n'
            'STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n',
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            fixer = CredentialsFixer(sandbox)
            finding = Finding(
                file="app.py",
                line=3,
                vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                description="Hardcoded Stripe key",
                detector="gitleaks",
                raw_secret="sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC",
            )
            plan = fixer.fix(finding)
            assert plan is not None

            # Verify patched code in sandbox
            patched = sandbox.read_text("app.py")
            assert 'import os' in patched
            assert 'STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")' in patched
            assert "sk_live_" not in patched

            # Verify .env.example was created
            assert sandbox.file_exists(".env.example")
            env_example = sandbox.read_text(".env.example")
            assert "STRIPE_SECRET_KEY=" in env_example

            # Verify .gitignore contains .env
            assert sandbox.file_exists(".gitignore")
            gitignore = sandbox.read_text(".gitignore")
            assert ".env" in gitignore

        # Verify original file was NEVER modified
        assert "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC" in py_file.read_text(encoding="utf-8")


def test_credentials_fixer_javascript_express_jwt():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        js_file = src_path / "server.js"
        js_file.write_text(
            'const express = require("express");\n'
            'const JWT_SECRET = "sk_live_supersecret_jwt_signing_token_987654321";\n'
            'const SENDGRID_API_KEY = "SG.deliberately_vulnerable_benchmark_token_abcdef1234567890";\n',
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            fixer = CredentialsFixer(sandbox)
            finding1 = Finding(
                file="server.js",
                line=2,
                vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                description="Hardcoded JWT secret",
                detector="custom_generic_rules",
                raw_secret="sk_live_supersecret_jwt_signing_token_987654321",
            )
            plan1 = fixer.fix(finding1)
            assert plan1 is not None

            finding2 = Finding(
                file="server.js",
                line=3,
                vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                description="Hardcoded SendGrid token",
                detector="custom_generic_rules",
                raw_secret="SG.deliberately_vulnerable_benchmark_token_abcdef1234567890",
            )
            plan2 = fixer.fix(finding2)
            assert plan2 is not None

            patched = sandbox.read_text("server.js")
            assert 'const JWT_SECRET = process.env.JWT_SECRET || "";' in patched
            assert 'const SENDGRID_API_KEY = process.env.SENDGRID_API_KEY || "";' in patched
            assert "sk_live_" not in patched
            assert "SG." not in patched

            env_example = sandbox.read_text(".env.example")
            assert "JWT_SECRET=" in env_example
            assert "SENDGRID_API_KEY=" in env_example


def test_cicd_fixer_write_all_permissions():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        wf_dir = src_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_file = wf_dir / "ci.yml"
        wf_file.write_text(
            "name: Test Pipeline\n\n"
            "permissions: write-all\n\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n",
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            fixer = CICDFixer(sandbox)
            finding = Finding(
                file=".github/workflows/ci.yml",
                line=3,
                vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                description="Global write-all permissions",
                detector="semgrep",
                rule_id="github-actions-write-all-permissions",
            )
            plan = fixer.fix(finding)
            assert plan is not None

            patched = sandbox.read_text(".github/workflows/ci.yml")
            assert "permissions: write-all" not in patched
            assert "permissions:\n  contents: read" in patched


def test_cicd_fixer_unpinned_action():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        wf_dir = src_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_file = wf_dir / "ci.yml"
        wf_file.write_text(
            "name: Deploy\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Checkout\n"
            "        uses: actions/checkout@main\n",
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            fixer = CICDFixer(sandbox)
            finding = Finding(
                file=".github/workflows/ci.yml",
                line=7,
                vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                description="Unpinned action using mutable main branch tag",
                detector="actionlint",
                rule_id="github-actions-unpinned-action",
            )
            plan = fixer.fix(finding)
            assert plan is not None

            patched = sandbox.read_text(".github/workflows/ci.yml")
            assert "@main" not in patched
            assert "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1" in patched


def test_cicd_fixer_script_injection():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        wf_dir = src_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_file = wf_dir / "ci.yml"
        wf_file.write_text(
            "name: PR Summary\n"
            "jobs:\n"
            "  summary:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Echo title\n"
            "        run: |\n"
            '          echo "Processing PR: ${{ github.event.pull_request.title }}"\n',
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            fixer = CICDFixer(sandbox)
            finding = Finding(
                file=".github/workflows/ci.yml",
                line=7,
                vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                description="Script injection via github.event.pull_request.title",
                detector="actionlint",
                rule_id="github-actions-script-injection",
            )
            plan = fixer.fix(finding)
            assert plan is not None

            patched = sandbox.read_text(".github/workflows/ci.yml")
            assert "${{ github.event.pull_request.title }}" not in patched.split("run:")[1]
            assert "PR_TITLE: ${{ github.event.pull_request.title }}" in patched
            assert "$PR_TITLE" in patched
