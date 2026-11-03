"""Tests for KampeSecure Engine Loop and Retry Policy."""

import tempfile
from pathlib import Path

from kampe.engine.coordinator import EngineLoop
from kampe.engine.llm.mock import MockLLMProvider
from kampe.engine.verifier import TIER_C_LABEL
from kampe.models import Finding, VulnerabilityClass


def test_engine_loop_credentials_success():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text(
            '"""Sample app."""\n'
            'STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n',
            encoding="utf-8",
        )

        mock_llm = MockLLMProvider()
        engine = EngineLoop(llm_provider=mock_llm, max_attempts=3)
        result = engine.run(str(src_path))

        assert result.total_findings >= 1
        assert len(result.verified_fixes) >= 1
        assert len(result.report_only_findings) == 0

        pkg = result.verified_fixes[0]
        assert pkg.tier_label == "Tier C: limited verification, review carefully"
        assert pkg.tier_label == TIER_C_LABEL
        assert "STRIPE_SECRET_KEY" in pkg.body
        # Guarantee no raw secret leaked into PR body or title
        assert "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC" not in pkg.body
        assert "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC" not in pkg.title

        # Original source directory was NEVER modified
        assert "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC" in py_file.read_text(encoding="utf-8")


def test_engine_loop_cicd_success():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        wf_dir = src_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_file = wf_dir / "ci.yml"
        wf_file.write_text(
            "name: CI\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo 'hello'\n",
            encoding="utf-8",
        )

        mock_llm = MockLLMProvider()
        engine = EngineLoop(llm_provider=mock_llm, max_attempts=3)
        result = engine.run(str(src_path))

        assert result.total_findings >= 1
        assert len(result.verified_fixes) >= 1

        pkg = result.verified_fixes[0]
        assert pkg.tier_label == "Tier C: limited verification, review carefully"
        assert "contents: read" in result.sandbox_diff

        # Original workflow untouched
        assert "permissions: write-all" in wf_file.read_text(encoding="utf-8")


def test_engine_retry_policy_becomes_report_only_after_3_attempts(monkeypatch):
    """A fix that fails verification after 3 attempts becomes a report-only finding and never reaches the PR stage."""
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text('STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n')

        mock_llm = MockLLMProvider()
        engine = EngineLoop(llm_provider=mock_llm, max_attempts=3)

        # Force verifier to always report failure
        from kampe.engine.verifier import StaticVerifier
        monkeypatch.setattr(
            StaticVerifier,
            "verify",
            lambda self, finding: (False, "Simulated stubborn verification failure", ""),
        )

        result = engine.run(str(src_path))

        # Must NOT reach PR stage
        assert len(result.verified_fixes) == 0
        # Must become report-only
        assert len(result.report_only_findings) >= 1
        f, reason = result.report_only_findings[0]
        assert "Failed static verification after 3 attempts" in reason
