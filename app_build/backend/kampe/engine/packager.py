"""PR Packaging Engine for KampeSecure.

Packages verified fixes into pull request descriptions:
- Concise, descriptive title.
- 2-3 sentence explanation of vulnerability and remediation.
- Verification evidence.
- Rollback instructions.
- Strict Tier C label: "Tier C: limited verification, review carefully".
- Zero secret leakage: all content is sanitized through SecretMasker.
"""

from typing import Optional
from kampe.engine.masker import SecretMasker
from kampe.engine.verifier import TIER_C_LABEL
from kampe.models import Finding, FixPlan, PRPackage


class Packager:
    """Constructs safe, well-structured PR packages for verified fixes."""

    def __init__(self, masker: Optional[SecretMasker] = None) -> None:
        self.masker = masker or SecretMasker()

    def package(
        self,
        repo: str,
        finding: Finding,
        plan: FixPlan,
        verification_evidence: str,
        attempt: int = 1,
    ) -> PRPackage:
        """Create PRPackage for a verified fix."""
        clean_file = finding.file.replace("/", "-").replace(".", "-")
        branch_name = f"kampe/fix-{clean_file}-L{finding.line}"

        raw_title = f"fix(security): remediate {finding.vulnerability_class.value} in {finding.file}"
        safe_title = self.masker.mask_text(raw_title)

        body_lines = [
            f"## Security Remediation: {finding.vulnerability_class.value.replace('_', ' ').title()}",
            "",
            f"**Target File:** `{finding.file}:{finding.line}`  ",
            f"**Verification Label:** `{TIER_C_LABEL}`  ",
            f"**Verification Status:** Passed static re-scan (attempt {attempt}/3)  ",
            "",
            "### Summary of Changes",
            plan.description,
            "",
            "### Verification Evidence",
            verification_evidence,
            "",
            "### Rollback Instructions",
            f"If this change causes regressions, revert the commit or run:",
            f"```bash",
            f"git checkout main -- {finding.file}",
            f"```",
        ]

        if plan.env_vars_needed:
            body_lines.extend([
                "",
                "### Required Environment Variables",
                "Ensure the following variables are configured in your deployment environment:",
            ])
            for var in plan.env_vars_needed:
                body_lines.append(f"- `{var}`")

        raw_body = "\n".join(body_lines)
        # Guarantee that no raw secret can appear in the PR body or diff
        safe_body = self.masker.mask_text(raw_body)
        safe_diff = self.masker.mask_text(plan.patch_diff)

        return PRPackage(
            repo=repo,
            branch=branch_name,
            title=safe_title,
            body=safe_body,
            diff=safe_diff,
            tier_label=TIER_C_LABEL,
            rollback_notes=f"Revert branch {branch_name} or checkout original {finding.file}.",
        )
