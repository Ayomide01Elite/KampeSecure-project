"""End-to-End Test for Benchmark Scanning and Remediation.

Asserts:
1. Scans a temporary copy of the entire benchmark suite without modifying the original.
2. All 4 planted credential fixes are verified (Tier C).
3. The original benchmark files remain completely unchanged.
4. No secret appears in the scan report, CLI output, or PR package bodies.
"""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

from click.testing import CliRunner

from kampe.cli import cli
from kampe.engine.coordinator import EngineLoop
from kampe.models import VulnerabilityClass


KNOWN_SECRETS = [
    "sk_live_51Abcdefghijklmnopqrstuvwx9876543210ABC",
    "AKIAIOSFODNN7EXAMPLE9876543210abcdefg",
    "sk_live_supersecret_jwt_signing_token_987654321",
    "SG.deliberately_vulnerable_benchmark_token_abcdef1234567890",
]


def _hash_directory(dir_path: Path) -> dict:
    """Compute sha256 checksums for all files in directory tree, ignoring caches/venvs."""
    hashes = {}
    skip = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
    for root, dirs, files in os.walk(dir_path):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            full_path = Path(root) / f
            try:
                content = full_path.read_bytes()
                rel = full_path.relative_to(dir_path)
                hashes[str(rel)] = hashlib.sha256(content).hexdigest()
            except Exception:
                pass
    return hashes


def test_benchmark_e2e_scan_and_remediation():
    """Scan a temporary copy of the whole benchmark and assert verification, file integrity, and secret redaction."""
    backend_dir = Path(__file__).parent.parent.resolve()
    benchmark_orig = (backend_dir.parent / "benchmark").resolve()

    assert benchmark_orig.exists(), f"Benchmark directory not found: {benchmark_orig}"

    # 1. Snapshot original benchmark files
    orig_hashes = _hash_directory(benchmark_orig)
    assert len(orig_hashes) > 0, "No files found in original benchmark directory"

    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_benchmark = Path(tmp_dir) / "benchmark"
        shutil.copytree(
            benchmark_orig,
            temp_benchmark,
            ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"),
        )

        report_file = Path(tmp_dir) / "report.json"

        # 2. Execute scan via CLI on the temp copy
        runner = CliRunner()
        res = runner.invoke(
            cli,
            ["scan", str(temp_benchmark), "-o", str(report_file)],
            catch_exceptions=False,
        )

        assert res.exit_code == 0, f"Scan CLI failed:\n{res.output}"
        assert report_file.exists(), "Scan report JSON was not generated"

        report_content = report_file.read_text(encoding="utf-8")
        report_data = json.loads(report_content)

        # 3. Assert all 4 credential fixes are verified
        verified_packages = report_data.get("verified_packages", [])
        cred_fixes = [
            pkg for pkg in verified_packages
            if pkg.get("finding", {}).get("class") == "exposed_credentials"
            or "exposed_credentials" in pkg.get("title", "").lower()
        ]
        assert len(cred_fixes) == 4, (
            f"Expected 4 verified credential fixes, got {len(cred_fixes)}: "
            f"{[p.get('title') for p in cred_fixes]}"
        )

        # 4. Assert original files are completely unchanged
        post_scan_hashes = _hash_directory(benchmark_orig)
        assert orig_hashes == post_scan_hashes, "Original benchmark files were modified during scan!"

        # 5. Assert no secret appears in the report, CLI output, or PR bodies
        for secret in KNOWN_SECRETS:
            assert secret not in res.output, f"Secret leaked in CLI output: {secret}"
            assert secret not in report_content, f"Secret leaked in report JSON: {secret}"
            for pkg in verified_packages:
                assert secret not in pkg.get("title", ""), f"Secret in package title: {pkg.get('title')}"
                assert secret not in pkg.get("body", ""), f"Secret in package body: {secret}"
                assert secret not in pkg.get("diff", ""), f"Secret in package diff: {secret}"
                assert secret not in pkg.get("rollback_notes", ""), f"Secret in rollback notes: {secret}"

        # Check report-only findings as well
        report_only = report_data.get("report_only", [])
        for item in report_only:
            reason = item.get("reason", "")
            for secret in KNOWN_SECRETS:
                assert secret not in reason, f"Secret leaked in report-only reason: {secret}"

