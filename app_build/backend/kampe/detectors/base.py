"""Base detector interface and file filtering logic.

CONSTRAINTS:
- Benchmark scoring: Scan only application source code and workflow files.
- Strictly ignore ground_truth.json, READMEs, markdown docs, and sample findings.
- Never inspect or open .env files.
"""

from abc import ABC, abstractmethod
import os
from pathlib import Path
from typing import Iterable, List, Set
from kampe.models import Finding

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
        # Prune excluded directories in-place
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIR_PARTS]
        for f in filenames:
            full_path = os.path.join(dirpath, f)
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
