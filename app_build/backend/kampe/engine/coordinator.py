"""Engine loop coordinator for KampeSecure.

Coordinates:
1. Safe ephemeral sandbox copying (original repo is never modified in place).
2. Detection & secret registration with SecretMasker.
3. Triage (filtering false positives).
4. Patch planning and execution.
5. Static verification re-scan with Gitleaks & Actionlint.
   - Up to 3 attempts.
   - If verified: packages with "Tier C: limited verification, review carefully".
   - If fails 3 attempts: becomes report-only finding; NEVER reaches PR stage.
6. Packaging.
"""

from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path

from kampe.detectors import run_all_detectors
from kampe.engine.llm.base import LLMProvider
from kampe.engine.llm.factory import get_llm_provider
from kampe.engine.masker import SecretMasker
from kampe.engine.packager import Packager
from kampe.engine.patcher import Patcher
from kampe.engine.triage import TriageEngine
from kampe.engine.verifier import StaticVerifier, TIER_C_LABEL
from kampe.models import Finding, PRPackage, TriageVerdict
from kampe.sandbox import Sandbox


@dataclass
class EngineResult:
    """Outcome of running the engine loop on a repository."""
    target_repo: str
    total_findings: int
    triaged_true_positives: int
    verified_fixes: List[PRPackage] = field(default_factory=list)
    report_only_findings: List[Tuple[Finding, str]] = field(default_factory=list)
    skipped_findings: List[Finding] = field(default_factory=list)
    sandbox_diff: str = ""


class EngineLoop:
    """Executes the autonomous security scan, triage, patch, verify, and package loop."""

    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        live_llm: bool = False,
        max_attempts: int = 3,
    ) -> None:
        self.llm = llm_provider or get_llm_provider(live_llm=live_llm)
        self.masker = SecretMasker()
        self.max_attempts = max_attempts

    def run(
        self,
        target_dir: str,
        repo_name: str = "Ayomide01Elite/kampe-test-repo",
        existing_findings: Optional[List[Finding]] = None,
    ) -> EngineResult:
        """Execute the complete engine loop inside an isolated sandbox."""
        # 1. Ephemeral Sandbox Workspace: NEVER modify target_dir in place
        with Sandbox(target_dir) as sandbox:
            # 2. Run detectors if findings not provided
            if existing_findings is not None:
                findings = list(existing_findings)
            else:
                findings = run_all_detectors(str(sandbox.root), use_custom_credential_rules=True)

            # Register secrets in masker
            for f in findings:
                if f.raw_secret:
                    f.mask_label = self.masker.register_secret(f.raw_secret)

            triage_engine = TriageEngine(self.llm, self.masker)
            patcher = Patcher(sandbox, self.llm)
            verifier = StaticVerifier(sandbox)
            packager = Packager(self.masker)

            verified_packages: List[PRPackage] = []
            report_only: List[Tuple[Finding, str]] = []
            skipped: List[Finding] = []
            true_positives_count = 0

            for finding in findings:
                # 3. Triage
                triage_res = triage_engine.triage(finding)
                if triage_res.verdict == TriageVerdict.FALSE_POSITIVE:
                    skipped.append(finding)
                    continue

                if triage_res.verdict == TriageVerdict.NEEDS_HUMAN:
                    report_only.append((finding, f"Triage verdict: {triage_res.reasoning}"))
                    continue

                true_positives_count += 1

                # 4. Patch and Verification Loop (up to 3 attempts)
                verified = False
                last_failure_reason = "Remediation could not be generated."

                for attempt in range(1, self.max_attempts + 1):
                    # Snapshot current sandbox state before this patch attempt
                    sandbox._snapshot_state()

                    # Apply patch
                    fix_plan = patcher.apply_patch(finding)
                    if not fix_plan:
                        last_failure_reason = "No patch plan generated for finding."
                        sandbox.rollback_all()
                        continue

                    # Static verify
                    is_verified, evidence, tier_label = verifier.verify(finding)

                    if is_verified:
                        # Success: package for PR
                        package = packager.package(
                            repo=repo_name,
                            finding=finding,
                            plan=fix_plan,
                            verification_evidence=evidence,
                            attempt=attempt,
                        )
                        verified_packages.append(package)
                        verified = True
                        break
                    else:
                        # Verification failed: rollback attempt
                        last_failure_reason = evidence
                        sandbox.rollback_all()

                # If failed after max attempts: report-only finding, never reaches PR stage
                if not verified:
                    report_only.append((finding, f"Failed static verification after {self.max_attempts} attempts: {last_failure_reason}"))

            overall_diff = sandbox.get_diff()

            return EngineResult(
                target_repo=repo_name,
                total_findings=len(findings),
                triaged_true_positives=true_positives_count,
                verified_fixes=verified_packages,
                report_only_findings=report_only,
                skipped_findings=skipped,
                sandbox_diff=overall_diff,
            )
