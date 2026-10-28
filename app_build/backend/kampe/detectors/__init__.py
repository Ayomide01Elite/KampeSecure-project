"""Detectors registry and coordinator."""

from typing import List
from kampe.detectors.base import BaseDetector
from kampe.detectors.credentials import CredentialsDetector
from kampe.detectors.cicd import CICDDetector
from kampe.models import Finding


def run_all_detectors(target_dir: str, use_custom_credential_rules: bool = True) -> List[Finding]:
    """Run exposed credentials and CI/CD misconfiguration detectors on target_dir."""
    cred_detector = CredentialsDetector(use_custom_rules=use_custom_credential_rules)
    cicd_detector = CICDDetector()

    cred_findings = cred_detector.scan(target_dir)
    cicd_findings = cicd_detector.scan(target_dir)

    return cred_findings + cicd_findings
