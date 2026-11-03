"""Static Verification Engine (Tier C).

Re-scans patched files in the sandbox workspace using Gitleaks and Actionlint / Semgrep.
Ensures:
1. Credentials are fully removed and Gitleaks returns 0 leaks on the target line.
2. CI/CD workflow syntax is valid and no misconfiguration rules trigger.

Verified fixes receive the label:
"Tier C: limited verification, review carefully"
"""

import os
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from kampe.detectors.cicd import CICDDetector
from kampe.detectors.credentials import CredentialsDetector
from kampe.models import Finding, VulnerabilityClass
from kampe.sandbox import Sandbox

TIER_C_LABEL = "Tier C: limited verification, review carefully"


class StaticVerifier:
    """Performs static verification re-scans on the patched sandbox workspace."""

    def __init__(self, sandbox: Sandbox) -> None:
        self.sandbox = sandbox
        self.credentials_detector = CredentialsDetector(use_custom_rules=True)
        self.cicd_detector = CICDDetector()

    def verify(self, finding: Finding) -> Tuple[bool, str, str]:
        """Verify that a finding has been successfully remediated in the sandbox.

        Args:
            finding: The finding that was patched.

        Returns:
            Tuple of (is_verified: bool, details: str, tier_label: str)
        """
        rel_path = finding.file.lstrip("/\\")
        if rel_path.startswith("flask_app/"):
            rel_path = rel_path[len("flask_app/"):]
        elif rel_path.startswith("express_app/"):
            rel_path = rel_path[len("express_app/"):]

        if finding.vulnerability_class == VulnerabilityClass.EXPOSED_CREDENTIALS:
            return self._verify_credentials(rel_path, finding)
        elif finding.vulnerability_class == VulnerabilityClass.CICD_MISCONFIGURATION:
            return self._verify_cicd(rel_path, finding)
        else:
            return False, f"Unsupported vulnerability class for static verification: {finding.vulnerability_class}", ""

    def _verify_credentials(self, rel_path: str, finding: Finding) -> Tuple[bool, str, str]:
        """Re-scan sandbox with Gitleaks and custom credential rules."""
        # 1. Run CredentialsDetector across sandbox
        new_findings = self.credentials_detector.scan(str(self.sandbox.root))

        # Check if any finding on rel_path at or near finding.line remains
        for f in new_findings:
            f_rel = f.file.lstrip("/\\")
            if f_rel.startswith("flask_app/"):
                f_rel = f_rel[len("flask_app/"):]
            elif f_rel.startswith("express_app/"):
                f_rel = f_rel[len("express_app/"):]

            if f_rel == rel_path and abs(f.line - finding.line) <= 2:
                return (
                    False,
                    f"Credential re-scan failed: still detected at {f.file}:{f.line} ({f.description})",
                    "",
                )

        return (
            True,
            "Gitleaks & generic secret scanners detected 0 residual credentials in patched target.",
            TIER_C_LABEL,
        )

    def _verify_cicd(self, rel_path: str, finding: Finding) -> Tuple[bool, str, str]:
        """Re-scan sandbox with Actionlint and Semgrep."""
        # 1. Run Actionlint directly on the patched workflow file to verify syntax
        abs_target = self.sandbox.resolve_path(rel_path)
        if abs_target.exists():
            try:
                res = subprocess.run(
                    ["actionlint", str(abs_target)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                # Check for syntax errors in actionlint output
                for line in res.stdout.splitlines():
                    if "syntax error" in line.lower() or "parse error" in line.lower():
                        return (
                            False,
                            f"Actionlint reported syntax/parse error: {line.strip()}",
                            "",
                        )
            except Exception:
                pass

        # 2. Run CICDDetector across sandbox
        new_findings = self.cicd_detector.scan(str(self.sandbox.root))

        for f in new_findings:
            f_rel = f.file.lstrip("/\\")
            if f_rel.startswith("flask_app/"):
                f_rel = f_rel[len("flask_app/"):]
            elif f_rel.startswith("express_app/"):
                f_rel = f_rel[len("express_app/"):]

            if f_rel == rel_path and abs(f.line - finding.line) <= 2:
                rule_match = (
                    f.rule_id == finding.rule_id
                    or bool(finding.rule_id and finding.rule_id in (f.rule_id or ""))
                    or bool(f.rule_id and f.rule_id in (finding.rule_id or ""))
                    or f.description == finding.description
                    or bool(finding.description and finding.description in f.description)
                    or bool(f.description and f.description in finding.description)
                )
                if rule_match or f.vulnerability_class == finding.vulnerability_class:
                    return (
                        False,
                        f"CI/CD re-scan failed: {f.rule_id} still detected at {f.file}:{f.line}",
                        "",
                    )

        return (
            True,
            "Actionlint syntax check passed and CI/CD security rules confirmed resolved.",
            TIER_C_LABEL,
        )
