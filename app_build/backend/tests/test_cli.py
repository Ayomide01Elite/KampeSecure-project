"""Tests for Kampe CLI."""

import tempfile
from pathlib import Path
from click.testing import CliRunner

from kampe.cli import cli


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "KampeSecure" in result.output
    assert "scan" in result.output


def test_cli_scan_dry_run_default():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text('STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n')

        runner = CliRunner()
        # Run scan without --create-pr
        result = runner.invoke(cli, ["scan", str(src_path)])
        assert result.exit_code == 0
        assert "DRY RUN (PR creation disabled)" in result.output
        assert "Verified Remediation Packages (Tier C)" in result.output
        assert "Tier C: limited verification, review carefully" in result.output

        # Verify target file was NEVER modified in place
        assert "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC" in py_file.read_text()


def test_cli_scan_output_json():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        py_file = src_path / "app.py"
        py_file.write_text('STRIPE_SECRET_KEY = "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC"\n')
        out_json = src_path / "report.json"

        runner = CliRunner()
        result = runner.invoke(cli, ["scan", str(src_path), "-o", str(out_json)])
        assert result.exit_code == 0
        assert out_json.exists()
        content = out_json.read_text()
        assert "verified_packages" in content
        assert "Tier C: limited verification, review carefully" in content
