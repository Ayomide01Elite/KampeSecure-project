"""Tests for Static Verifier (Tier C)."""

import tempfile
from pathlib import Path

from kampe.engine.fixers.cicd import CICDFixer
from kampe.engine.fixers.credentials import CredentialsFixer
from kampe.engine.verifier import StaticVerifier, TIER_C_LABEL
from kampe.models import Finding, VulnerabilityClass
from kampe.sandbox import Sandbox


def test_verifier_credentials_success():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text(
            'STRIPE_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n',
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            verifier = StaticVerifier(sandbox)
            finding = Finding(
                file="app.py",
                line=1,
                vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                description="Hardcoded Stripe key",
                detector="gitleaks",
                raw_secret="sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC",
            )

            # Before fixing, verification fails
            is_ok, reason, label = verifier.verify(finding)
            assert not is_ok

            # Apply fix
            fixer = CredentialsFixer(sandbox)
            fixer.fix(finding)

            # After fixing, verification succeeds
            is_ok, reason, label = verifier.verify(finding)
            assert is_ok
            assert label == TIER_C_LABEL
            assert label == "Tier C: limited verification, review carefully"


def test_verifier_cicd_success():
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
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo 'test'\n",
            encoding="utf-8",
        )

        with Sandbox(str(src_path)) as sandbox:
            verifier = StaticVerifier(sandbox)
            finding = Finding(
                file=".github/workflows/ci.yml",
                line=3,
                vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                description="Global write-all permissions",
                detector="semgrep",
                rule_id="github-actions-write-all-permissions",
            )

            # Before fixing, verification fails
            is_ok, reason, label = verifier.verify(finding)
            assert not is_ok

            # Apply fix
            fixer = CICDFixer(sandbox)
            fixer.fix(finding)

            # After fixing, verification succeeds
            is_ok, reason, label = verifier.verify(finding)
            assert is_ok
            assert label == "Tier C: limited verification, review carefully"
