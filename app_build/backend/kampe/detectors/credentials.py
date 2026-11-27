"""Exposed Credentials Detector.

Supports:
1. Gitleaks default rules execution.
2. Custom generic structural and entropy-based credential rules.

CONSTRAINTS:
- No exact planted string matching. Generic structural regexes and Shannon entropy only.
- Raw secrets are stored only in volatile memory for masking; never logged.
- Only source code files are scanned (ground_truth.json and READMEs are excluded).
"""

import json
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from kampe.detectors.base import BaseDetector, collect_target_files, deduplicate_cross_tool_findings, is_target_file
from kampe.models import Finding, Severity, VulnerabilityClass


def shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy of a string (in bits per symbol)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts = Counter(data)
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


# Generic structural credential regex patterns (without benchmark-specific literals)
GENERIC_CREDENTIAL_PATTERNS: List[Tuple[str, str, re.Pattern, float]] = [
    # 1. SendGrid API key prefix: SG.<token>
    (
        "generic-sendgrid-token",
        "Generic SendGrid API key detected by prefix format",
        re.compile(r'\b(SG\.[A-Za-z0-9_\-\.]{16,64})\b'),
        3.0,
    ),
    # 2. Stripe or generic live secret key prefix: sk_live_<token>
    (
        "generic-live-secret-key",
        "Generic live secret API key (sk_live_...) detected by format",
        re.compile(r'\b(sk_live_[0-9a-zA-Z]{16,64})\b'),
        3.2,
    ),
    # 3. AWS Access Key prefix: AKIA... (alphanumeric 16+ chars)
    (
        "generic-aws-key",
        "Generic AWS access key format detected",
        re.compile(r'\b(AKIA[0-9A-Za-z]{16,40})\b'),
        3.0,
    ),
    # 4. Generic credential variable assignment with high entropy
    (
        "generic-secret-assignment",
        "Hardcoded credential or key literal assigned to variable in source code",
        re.compile(
            r'(?i)(?:[a-z0-9_]*(?:secret|key|token|password|auth|credential)[a-z0-9_]*)\s*[:=]\s*["\']([A-Za-z0-9_\-\.+=/]{16,})["\']'
        ),
        3.2,
    ),
]


class CredentialsDetector(BaseDetector):
    """Detects exposed credentials using Gitleaks and generic structural rules."""

    def __init__(self, use_custom_rules: bool = True) -> None:
        super().__init__(name="credentials_detector")
        self.use_custom_rules = use_custom_rules

    def _run_gitleaks(self, target_dir: str) -> List[Finding]:
        """Execute Gitleaks with default rules and parse JSON report."""
        findings: List[Finding] = []
        target_path = Path(target_dir).resolve()
        if not target_path.exists():
            return findings

        cmd = [
            "gitleaks",
            "dir",
            str(target_path),
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--no-banner",
        ]

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
            raw_output = res.stdout.strip()
            if not raw_output:
                return findings

            # Extract JSON block from output (gitleaks logs info before JSON)
            json_start = raw_output.find("[")
            if json_start == -1:
                return findings

            json_text = raw_output[json_start:]
            entries = json.loads(json_text)

            for item in entries:
                rel_file = item.get("File", "")
                if os.path.isabs(rel_file):
                    rel_file = os.path.relpath(rel_file, target_path)

                full_p = target_path / rel_file
                if full_p.is_symlink():
                    continue

                # Skip non-target files (README, ground_truth, .env, etc.)
                if not is_target_file(rel_file):
                    continue

                secret = item.get("Secret", "")
                findings.append(
                    Finding(
                        file=rel_file,
                        line=int(item.get("StartLine", 1)),
                        col=int(item.get("StartColumn", 1)),
                        vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                        description=item.get("Description", "Exposed credential detected by Gitleaks"),
                        severity=Severity.CRITICAL,
                        detector="gitleaks",
                        rule_id=item.get("RuleID", "gitleaks"),
                        snippet=item.get("Match", ""),
                        raw_secret=secret,
                        evidence=["gitleaks"],
                    )
                )
        except Exception:
            pass

        return findings

    def _run_custom_rules(self, target_dir: str, existing_findings: List[Finding]) -> List[Finding]:
        """Apply generic structural regexes and Shannon entropy checks to target files."""
        findings: List[Finding] = []
        target_path = Path(target_dir).resolve()
        
        existing_locs: Set[Tuple[str, int]] = {
            (f.file, f.line) for f in existing_findings
        }

        files_to_scan = collect_target_files(str(target_path))

        for file_path in files_to_scan:
            rel_file = os.path.relpath(file_path, target_path)
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as fp:
                    lines = fp.readlines()
            except OSError:
                continue

            for line_no, line_content in enumerate(lines, start=1):
                if (rel_file, line_no) in existing_locs:
                    continue

                for rule_id, rule_desc, pattern, min_entropy in GENERIC_CREDENTIAL_PATTERNS:
                    match = pattern.search(line_content)
                    if match:
                        secret_candidate = match.group(1)
                        entropy = shannon_entropy(secret_candidate)
                        if entropy >= min_entropy:
                            finding = Finding(
                                file=rel_file,
                                line=line_no,
                                vulnerability_class=VulnerabilityClass.EXPOSED_CREDENTIALS,
                                description=rule_desc,
                                severity=Severity.CRITICAL,
                                detector="custom_generic_rules",
                                rule_id=rule_id,
                                snippet=line_content.strip(),
                                raw_secret=secret_candidate,
                                evidence=["custom_generic_rules"],
                            )
                            findings.append(finding)
                            existing_locs.add((rel_file, line_no))
                            break

        return findings

    def scan(self, target_dir: str) -> List[Finding]:
        """Scan directory for exposed credentials.
        
        If use_custom_rules is True, runs Gitleaks default + custom generic rules.
        If use_custom_rules is False, runs Gitleaks default rules only.
        """
        gitleaks_findings = self._run_gitleaks(target_dir)
        if not self.use_custom_rules:
            return deduplicate_cross_tool_findings(gitleaks_findings)

        custom_findings = self._run_custom_rules(target_dir, gitleaks_findings)
        return deduplicate_cross_tool_findings(gitleaks_findings + custom_findings)
