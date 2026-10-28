"""Tests for security detectors (Credentials & CI/CD)."""

from pathlib import Path
from kampe.detectors.base import is_target_file
from kampe.detectors.credentials import CredentialsDetector, shannon_entropy
from kampe.detectors.cicd import CICDDetector
from kampe.models import VulnerabilityClass


def test_file_filtering():
    """Verify target file filtering includes only app source and workflows."""
    # Allowed targets
    assert is_target_file("flask_app/app.py") is True
    assert is_target_file("express_app/server.js") is True
    assert is_target_file("express_app/package.json") is True
    assert is_target_file(".github/workflows/ci.yml") is True
    assert is_target_file(".github/workflows/deploy.yaml") is True

    # Strictly excluded files
    assert is_target_file("ground_truth.json") is False
    assert is_target_file("app_build/benchmark/ground_truth.json") is False
    assert is_target_file("README.md") is False
    assert is_target_file("sample_findings_full.json") is False
    assert is_target_file("sample_findings_empty.json") is False
    assert is_target_file(".env") is False
    assert is_target_file(".env.local") is False
    assert is_target_file("app_build/benchmark/.venv/lib/python3.12/site-packages/pkg.py") is False


def test_shannon_entropy():
    """Verify entropy calculation for low vs high entropy strings."""
    assert shannon_entropy("aaaaaaaaaaaaaaaa") < 1.0
    assert shannon_entropy("sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC") > 4.5
    assert shannon_entropy("SG.deliberately_vulnerable_benchmark_token_abcdef1234567890") > 4.0


def test_gitleaks_default_vs_custom_rules(flask_app_dir: Path, express_app_dir: Path):
    """Verify detection differences between Gitleaks default rules and custom rules.
    
    Demonstrates what custom generic rules contribute beyond Gitleaks defaults.
    """
    gitleaks_only_detector = CredentialsDetector(use_custom_rules=False)
    custom_rules_detector = CredentialsDetector(use_custom_rules=True)

    # 1. Flask App
    flask_default = gitleaks_only_detector.scan(str(flask_app_dir))
    flask_custom = custom_rules_detector.scan(str(flask_app_dir))

    # Gitleaks default finds Stripe key at line 28
    assert len(flask_default) >= 1
    assert any(f.line == 28 for f in flask_default)

    # Custom rules also catch AWS key at line 35
    assert len(flask_custom) >= 2
    assert any(f.line == 28 for f in flask_custom)
    assert any(f.line == 35 for f in flask_custom)

    # 2. Express App
    express_default = gitleaks_only_detector.scan(str(express_app_dir))
    express_custom = custom_rules_detector.scan(str(express_app_dir))

    # Gitleaks default misses the non-standard benchmark JWT & SendGrid synthetic formats
    assert len(express_default) == 0

    # Custom rules catch both JWT secret (line 28) and SendGrid key (line 35)
    assert len(express_custom) == 2
    express_lines = {f.line for f in express_custom}
    assert 28 in express_lines
    assert 35 in express_lines


def test_cicd_detector_flask(flask_app_dir: Path):
    """Verify CI/CD detector finds all planted workflow misconfigurations in Flask app."""
    detector = CICDDetector()
    findings = detector.scan(str(flask_app_dir))

    assert len(findings) >= 3
    for f in findings:
        assert f.vulnerability_class == VulnerabilityClass.CICD_MISCONFIGURATION

    lines = {f.line for f in findings}
    assert 15 in lines  # pull_request_target
    assert 21 in lines  # permissions: write-all
    assert 47 in lines  # script injection via pull_request.title


def test_cicd_detector_express(express_app_dir: Path):
    """Verify CI/CD detector finds all planted workflow misconfigurations in Express app."""
    detector = CICDDetector()
    findings = detector.scan(str(express_app_dir))

    assert len(findings) >= 3
    for f in findings:
        assert f.vulnerability_class == VulnerabilityClass.CICD_MISCONFIGURATION

    lines = {f.line for f in findings}
    assert 19 in lines  # permissions: write-all
    assert 29 in lines  # unpinned actions/checkout@main
    assert 44 in lines  # script injection via github.head_ref
