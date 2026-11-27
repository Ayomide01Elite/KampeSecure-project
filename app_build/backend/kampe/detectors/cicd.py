"""CI/CD Workflow Misconfiguration Detector.

CONSTRAINTS:
- Runs Semgrep with --metrics=off and local rule files only. Never --config auto.
- Runs Actionlint for GitHub Actions syntax and security checks.
- Targets only workflow files (.github/workflows/*.yml, *.yaml).
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from kampe.detectors.base import BaseDetector, deduplicate_cross_tool_findings, is_target_file
from kampe.models import Finding, MaintenanceAdvisory, Severity, VulnerabilityClass


RULES_DIR = Path(__file__).parent / "rules"
DEFAULT_CICD_RULES = RULES_DIR / "cicd_rules.yaml"


class CICDDetector(BaseDetector):
    """Detects CI/CD workflow security misconfigurations via Actionlint and local Semgrep rules."""

    def __init__(self, rules_path: Optional[str] = None) -> None:
        super().__init__(name="cicd_detector")
        self.rules_path = rules_path or str(DEFAULT_CICD_RULES)
        self.maintenance_advisories: List[MaintenanceAdvisory] = []

    def _collect_workflows(self, target_dir: str) -> List[str]:
        """Find workflow YAML files in every .github/workflows folder under target_dir."""
        skip = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
        workflows: List[str] = []
        target = Path(target_dir).resolve()
        for dirpath, dirnames, _files in os.walk(target):
            dirnames[:] = [
                d for d in dirnames
                if d not in skip and not os.path.islink(os.path.join(dirpath, d))
            ]
            here = Path(dirpath)
            if here.name == "workflows" and here.parent.name == ".github":
                for entry in here.iterdir():
                    if entry.is_symlink():
                        continue
                    if entry.is_file() and entry.suffix.lower() in (".yml", ".yaml"):
                        workflows.append(str(entry))
        return sorted(workflows)

    def _run_semgrep(self, target_dir: str, workflows: List[str]) -> List[Finding]:
        """Run Semgrep with local rules and --metrics=off.
        
        CRITICAL: Never uses --config auto.
        """
        findings: List[Finding] = []
        if not workflows:
            return findings

        target_path = Path(target_dir).resolve()
        semgrep_bin = shutil.which("semgrep") or str(Path(sys.executable).parent / "semgrep")

        cmd = [
            semgrep_bin,
            "--metrics=off",
            "--disable-version-check",
            "--config",
            self.rules_path,
            "--json",
        ] + workflows

        env = dict(os.environ)
        env["HOME"] = "/tmp"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        env["SEMGREP_SEND_METRICS"] = "0"

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            raw_stdout = res.stdout.strip()
            if not raw_stdout:
                return findings

            # Semgrep may output banner text before JSON; find start of JSON
            json_start = raw_stdout.find("{")
            if json_start == -1:
                return findings

            data = json.loads(raw_stdout[json_start:])
            results = data.get("results", [])

            for item in results:
                file_path = item.get("path", "")
                if os.path.isabs(file_path):
                    rel_file = os.path.relpath(file_path, target_path)
                else:
                    rel_file = os.path.relpath(Path(file_path).resolve(), target_path)

                start_info = item.get("start", {})
                line_no = int(start_info.get("line", 1))
                col_no = int(start_info.get("col", 1))

                extra = item.get("extra", {})
                message = extra.get("message", "CI/CD workflow misconfiguration detected")
                raw_severity = extra.get("severity", "ERROR").upper()
                sev = Severity.HIGH if raw_severity == "ERROR" else Severity.MEDIUM

                findings.append(
                    Finding(
                        file=rel_file,
                        line=line_no,
                        col=col_no,
                        vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                        description=message,
                        severity=sev,
                        detector="semgrep",
                        rule_id=item.get("check_id", "semgrep-cicd"),
                        evidence=["semgrep"],
                    )
                )
        except Exception:
            pass

        return findings

    def _run_actionlint(self, target_dir: str, workflows: List[str]) -> List[Finding]:
        """Run Actionlint on workflow files."""
        findings: List[Finding] = []
        if not workflows:
            return findings

        target_path = Path(target_dir).resolve()

        # Actionlint output format: file:line:col: message [kind]
        actionlint_re = re.compile(r"^([^:]+):(\d+):(\d+):\s*(.*?)\s*\[([^\]]+)\]$")

        for wf in workflows:
            cmd = ["actionlint", "-format", "{{range $err := .}}{{$err.Filepath}}:{{$err.Line}}:{{$err.Column}}: {{$err.Message}} [{{$err.Kind}}]\n{{end}}", wf]
            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                output = res.stdout.strip()
                for line in output.splitlines():
                    match = actionlint_re.match(line.strip())
                    if match:
                        file_p, l_str, c_str, msg, kind = match.groups()
                        rel_file = os.path.relpath(Path(file_p).resolve(), target_path)

                        # Move runner too old warnings out to maintenance advisories
                        if ("runner" in msg.lower() and "too old" in msg.lower()) or kind == "runner":
                            self.maintenance_advisories.append(
                                MaintenanceAdvisory(
                                    file=rel_file,
                                    line=int(l_str),
                                    col=int(c_str),
                                    description=f"{msg} [{kind}]",
                                    tool="actionlint",
                                    category="maintenance_advisory",
                                )
                            )
                            continue

                        # We specifically track security relevant kinds (expression, action)
                        if kind in ("expression", "action") or "untrusted" in msg.lower():
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    line=int(l_str),
                                    col=int(c_str),
                                    vulnerability_class=VulnerabilityClass.CICD_MISCONFIGURATION,
                                    description=f"{msg} [{kind}]",
                                    severity=Severity.HIGH if "untrusted" in msg.lower() else Severity.MEDIUM,
                                    detector="actionlint",
                                    rule_id=f"actionlint-{kind}",
                                    evidence=["actionlint"],
                                )
                            )
            except Exception:
                pass

        return findings

    def scan(self, target_dir: str) -> List[Finding]:
        """Scan all workflow files in target_dir using Actionlint and local Semgrep."""
        self.maintenance_advisories.clear()
        workflows = self._collect_workflows(target_dir)
        if not workflows:
            return []

        semgrep_findings = self._run_semgrep(target_dir, workflows)
        actionlint_findings = self._run_actionlint(target_dir, workflows)

        raw_findings = semgrep_findings + actionlint_findings
        return deduplicate_cross_tool_findings(raw_findings)
