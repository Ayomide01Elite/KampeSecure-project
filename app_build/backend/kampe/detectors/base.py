"""Base detector interface and file filtering logic.

CONSTRAINTS:
- Benchmark scoring: Scan only application source code and workflow files.
- Strictly ignore ground_truth.json, READMEs, markdown docs, and sample findings.
- Never inspect or open .env files.
"""

from abc import ABC, abstractmethod
import os
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set
from kampe.models import Finding, Severity, VulnerabilityClass

# Allowed source and workflow extensions
ALLOWED_EXTENSIONS: Set[str] = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".json",
    ".yml",
    ".yaml",
}

# Explicitly excluded filenames and substrings
EXCLUDED_NAMES: Set[str] = {
    "ground_truth.json",
    "README.md",
    "readme.md",
    "PRD.md",
    "ROADMAP.md",
}

EXCLUDED_DIR_PARTS: Set[str] = {
    ".venv",
    "venv",
    ".git",
    "node_modules",
    ".pytest_cache",
    "__pycache__",
    ".system_generated",
}


def is_target_file(file_path: str) -> bool:
    """Return True if the file is an application source or workflow file."""
    p = Path(file_path)
    
    # Exclude any .env files or markdown files
    name = p.name
    if name.startswith(".env") or name.endswith(".md"):
        return False

    # Exclude explicitly barred files
    if name in EXCLUDED_NAMES or "sample_findings" in name:
        return False

    # Exclude excluded directories
    for part in p.parts:
        if part in EXCLUDED_DIR_PARTS:
            return False

    # Check extension
    if p.suffix.lower() not in ALLOWED_EXTENSIONS:
        return False

    return True


def collect_target_files(root_dir: str) -> List[str]:
    """Recursively collect all target application and workflow files from root_dir."""
    target_files: List[str] = []
    root = Path(root_dir).resolve()
    
    if not root.exists():
        return target_files

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune excluded directories and directory symlinks in-place
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIR_PARTS and not os.path.islink(os.path.join(dirpath, d))
        ]
        for f in filenames:
            full_path = os.path.join(dirpath, f)
            if os.path.islink(full_path):
                continue
            rel_path = os.path.relpath(full_path, root)
            if is_target_file(rel_path):
                target_files.append(full_path)

    return sorted(target_files)


class BaseDetector(ABC):
    """Abstract base class for all security detectors."""

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def scan(self, target_dir: str) -> List[Finding]:
        """Scan target directory and return findings."""
        pass


def normalize_path(path_str: str) -> str:
    """Normalize file path for cross-platform and relative matching."""
    if not path_str:
        return ""
    p = str(path_str).replace("\\", "/").strip()
    if p.startswith("./"):
        p = p[2:]
    return p


def is_same_flaw_or_expression(f1: Finding, f2: Finding) -> bool:
    """Check if two findings reference the same expression or flaw."""
    desc1 = f1.description.lower()
    desc2 = f2.description.lower()
    rule1 = (f1.rule_id or "").lower()
    rule2 = (f2.rule_id or "").lower()

    # 1. CI/CD Script Injection / Expression Injection
    is_inj1 = any(k in desc1 for k in ["script injection", "unescaped", "injection", "command injection"]) or "injection" in rule1
    is_inj2 = any(k in desc2 for k in ["script injection", "unescaped", "injection", "command injection"]) or "injection" in rule2
    is_untrusted1 = any(k in desc1 for k in ["untrusted", "expression"]) or "expression" in rule1
    is_untrusted2 = any(k in desc2 for k in ["untrusted", "expression"]) or "expression" in rule2

    if (is_inj1 or is_untrusted1) and (is_inj2 or is_untrusted2):
        # Extract quoted expressions if present, e.g. "github.event.pull_request.title"
        expr1 = re.findall(r'["\']([^"\']+)["\']', f1.description)
        expr2 = re.findall(r'["\']([^"\']+)["\']', f2.description)
        if expr1 and expr2:
            if any(e1 in e2 or e2 in e1 for e1 in expr1 for e2 in expr2):
                return True
        return True

    # 2. Permissions flaw
    is_perm1 = "permission" in desc1 or "write-all" in desc1
    is_perm2 = "permission" in desc2 or "write-all" in desc2
    if is_perm1 and is_perm2:
        return True

    # 3. Action version / unpinned action
    is_action1 = "unpinned" in desc1 or "mutable" in desc1 or "action" in desc1
    is_action2 = "unpinned" in desc2 or "mutable" in desc2 or "action" in desc2
    if is_action1 and is_action2:
        return True

    # 4. Exposed credentials (same credential variable or pattern)
    if f1.vulnerability_class == VulnerabilityClass.EXPOSED_CREDENTIALS:
        return True

    # 5. Overlapping significant tokens
    words1 = set(re.findall(r'[a-zA-Z0-9_\.\-]{4,}', desc1))
    words2 = set(re.findall(r'[a-zA-Z0-9_\.\-]{4,}', desc2))
    stopwords = {"this", "that", "with", "from", "into", "more", "details", "issue", "action", "github", "actions", "detected"}
    overlap = (words1 & words2) - stopwords
    return len(overlap) >= 2


def deduplicate_cross_tool_findings(findings: List[Finding]) -> List[Finding]:
    """Deduplicate across tools: findings in the same file and class, within 2 lines
    of each other, referencing the same expression or flaw, merge into one finding
    that lists both tool names as evidence.
    """
    if not findings:
        return []

    merged_findings: List[Finding] = []
    used = [False] * len(findings)

    def _clean_tool_name(detector_name: str) -> str:
        name = (detector_name or "").lower()
        if "semgrep" in name:
            return "semgrep"
        if "actionlint" in name:
            return "actionlint"
        if "gitleaks" in name:
            return "gitleaks"
        return detector_name

    for i in range(len(findings)):
        if used[i]:
            continue

        cluster = [findings[i]]
        used[i] = True

        for j in range(i + 1, len(findings)):
            if used[j]:
                continue
            cand = findings[j]
            # Must be same file and class
            if normalize_path(cluster[0].file) != normalize_path(cand.file):
                continue
            if cluster[0].vulnerability_class != cand.vulnerability_class:
                continue

            # Within 2 lines of any finding currently in cluster
            if any(abs(cand.line - c.line) <= 2 for c in cluster):
                # Referencing the same expression or flaw
                if any(is_same_flaw_or_expression(c, cand) for c in cluster):
                    cluster.append(cand)
                    used[j] = True

        if len(cluster) == 1:
            item = cluster[0]
            tools = list(item.evidence) if item.evidence else [_clean_tool_name(item.detector)]
            item.evidence = tools
            merged_findings.append(item)
        else:
            # Gather all tool names
            all_tools: List[str] = []
            for item in cluster:
                item_tools = list(item.evidence) if item.evidence else [_clean_tool_name(item.detector)]
                for t in item_tools:
                    clean_t = _clean_tool_name(t)
                    if clean_t not in all_tools:
                        all_tools.append(clean_t)

            # Choose line: prefer semgrep line as semgrep points directly to the line of the expression
            semgrep_item = next((item for item in cluster if "semgrep" in (item.detector or "").lower()), None)
            if semgrep_item:
                best_line = semgrep_item.line
                best_desc = semgrep_item.description
                best_sev = semgrep_item.severity
            else:
                best_line = max(item.line for item in cluster)
                best_desc = cluster[0].description
                best_sev = cluster[0].severity

            # Combine rule IDs
            rules = [item.rule_id for item in cluster if item.rule_id]
            merged_rule = ", ".join(dict.fromkeys(rules)) if rules else None

            merged = Finding(
                file=cluster[0].file,
                line=best_line,
                col=cluster[0].col,
                vulnerability_class=cluster[0].vulnerability_class,
                description=best_desc,
                severity=best_sev,
                detector=", ".join(all_tools),
                rule_id=merged_rule,
                snippet=cluster[0].snippet,
                evidence=all_tools,
            )
            merged_findings.append(merged)

    return merged_findings
