"""Patch execution engine for KampeSecure."""

from typing import Optional

from kampe.engine.fixers.cicd import CICDFixer
from kampe.engine.fixers.credentials import CredentialsFixer
from kampe.engine.llm.base import LLMProvider
from kampe.models import Finding, FixPlan, VulnerabilityClass
from kampe.sandbox import Sandbox


class Patcher:
    """Applies surgical fixes to files inside an ephemeral sandbox."""

    def __init__(self, sandbox: Sandbox, llm_provider: Optional[LLMProvider] = None) -> None:
        self.sandbox = sandbox
        self.llm = llm_provider
        self.credentials_fixer = CredentialsFixer(sandbox)
        self.cicd_fixer = CICDFixer(sandbox)

    def apply_patch(self, finding: Finding) -> Optional[FixPlan]:
        """Apply patch for a given finding inside the sandbox workspace."""
        if self.sandbox.is_symlink(finding.file):
            return None
        if finding.vulnerability_class == VulnerabilityClass.EXPOSED_CREDENTIALS:
            return self.credentials_fixer.fix(finding)
        elif finding.vulnerability_class == VulnerabilityClass.CICD_MISCONFIGURATION:
            return self.cicd_fixer.fix(finding)
        else:
            return None
