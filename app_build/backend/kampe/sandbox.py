"""Ephemeral sandbox workspace manager for KampeSecure.

Ensures all triage, planning, patching, and verification operate strictly
on a temporary isolated copy of the target repository. The original
target directory is NEVER modified in place.
"""

import difflib
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set


class Sandbox:
    """Manages an isolated temporary copy of a target codebase."""

    def __init__(self, source_dir: str) -> None:
        self.source_dir = Path(source_dir).resolve()
        if not self.source_dir.exists():
            raise FileNotFoundError(f"Source directory does not exist: {self.source_dir}")

        self.temp_dir: Optional[Path] = None
        self._initial_snapshots: Dict[str, str] = {}

    def __enter__(self) -> "Sandbox":
        self.create()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()

    def create(self) -> Path:
        """Create a temporary sandbox copy of the source repository."""
        if self.temp_dir is not None and self.temp_dir.exists():
            return self.temp_dir

        if self.source_dir.is_symlink():
            raise ValueError(f"Source directory given to copytree must not be a symlink: {self.source_dir}")

        prefix = f"kampe_sandbox_{self.source_dir.name}_"
        temp_path = Path(tempfile.mkdtemp(prefix=prefix))

        def _ignore(directory: str, files: List[str]) -> Set[str]:
            ignored = set()
            for f in files:
                if f in {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules"}:
                    ignored.add(f)
            return ignored

        shutil.copytree(
            self.source_dir,
            temp_path,
            symlinks=True,
            dirs_exist_ok=True,
            ignore=_ignore,
        )

        self.temp_dir = temp_path
        self._snapshot_state()
        return self.temp_dir

    @property
    def root(self) -> Path:
        """Get the root path of the sandbox workspace."""
        if self.temp_dir is None or not self.temp_dir.exists():
            raise RuntimeError("Sandbox is not created or already cleaned up.")
        return self.temp_dir

    def resolve_path(self, rel_path: str) -> Path:
        """Resolve a relative path inside the sandbox, rejecting any escape."""
        root = self.root.resolve()
        path = Path(rel_path)

        if path.is_absolute():
            resolved = path.resolve()
        else:
            resolved = (root / path).resolve()

        try:
            resolved.relative_to(root)
        except ValueError:
            raise ValueError(
                f"Path traversal detected: '{rel_path}' escapes sandbox root '{root}'."
            )

        return resolved

    def is_symlink(self, rel_path: str) -> bool:
        """Check if a path inside the sandbox is a symbolic link."""
        clean_rel = rel_path.lstrip("/\\")
        p = self.root / clean_rel
        return p.is_symlink()

    def read_text(self, rel_path: str) -> str:
        """Read file content from the sandbox. Rejects symlinks."""
        if self.is_symlink(rel_path):
            raise ValueError(f"Cannot read through symlink in sandbox: {rel_path}")
        target = self.resolve_path(rel_path)
        if target.is_symlink():
            raise ValueError(f"Cannot read through symlink in sandbox: {rel_path}")
        if not target.exists():
            raise FileNotFoundError(f"File not found in sandbox: {rel_path}")
        return target.read_text(encoding="utf-8", errors="replace")

    def write_text(self, rel_path: str, content: str) -> None:
        """Write file content to the sandbox, creating parent dirs if needed. Rejects symlinks."""
        if self.is_symlink(rel_path):
            raise ValueError(f"Cannot write through symlink in sandbox: {rel_path}")
        target = self.resolve_path(rel_path)
        if target.is_symlink():
            raise ValueError(f"Cannot write through symlink in sandbox: {rel_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def file_exists(self, rel_path: str) -> bool:
        """Check if a regular non-symlink file exists in the sandbox."""
        if self.is_symlink(rel_path):
            return False
        try:
            target = self.resolve_path(rel_path)
            return target.exists() and not target.is_symlink()
        except ValueError:
            return False

    def _snapshot_state(self) -> None:
        """Record initial content of all files in the sandbox to allow rollback."""
        self._initial_snapshots.clear()
        for p in self.root.rglob("*"):
            if p.is_symlink():
                continue
            if p.is_file():
                rel = str(p.relative_to(self.root))
                try:
                    self._initial_snapshots[rel] = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass

    def rollback_file(self, rel_path: str) -> None:
        """Rollback a single file to its initial sandbox snapshot."""
        if self.is_symlink(rel_path):
            return
        target = self.resolve_path(rel_path)
        if target.is_symlink():
            return
        clean_rel = rel_path.lstrip("/\\")
        if clean_rel in self._initial_snapshots:
            target.write_text(self._initial_snapshots[clean_rel], encoding="utf-8")
        elif target.exists():
            target.unlink()

    def rollback_all(self) -> None:
        """Rollback all files in the sandbox to initial snapshot."""
        # Remove newly created files
        for p in list(self.root.rglob("*")):
            if p.is_symlink():
                continue
            if p.is_file():
                rel = str(p.relative_to(self.root))
                if rel not in self._initial_snapshots:
                    p.unlink()

        # Restore modified or deleted files
        for rel, content in self._initial_snapshots.items():
            if self.is_symlink(rel):
                continue
            target = self.resolve_path(rel)
            if target.is_symlink():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def get_diff(self, rel_path: Optional[str] = None) -> str:
        """Generate unified diff between original source and sandbox."""
        diff_lines: List[str] = []

        if rel_path:
            if self.is_symlink(rel_path):
                return ""
            files_to_check = [rel_path.lstrip("/\\")]
        else:
            # Check all files in snapshot plus any newly created files
            all_files: Set[str] = set(self._initial_snapshots.keys())
            for p in self.root.rglob("*"):
                if p.is_symlink():
                    continue
                if p.is_file():
                    all_files.add(str(p.relative_to(self.root)))
            files_to_check = sorted(all_files)

        for rel in files_to_check:
            orig_text = self._initial_snapshots.get(rel, "")
            orig_lines = orig_text.splitlines(keepends=True)

            sandbox_file = self.resolve_path(rel)
            if sandbox_file.exists():
                curr_text = sandbox_file.read_text(encoding="utf-8", errors="replace")
                curr_lines = curr_text.splitlines(keepends=True)
            else:
                curr_lines = []

            if orig_lines != curr_lines:
                file_diff = difflib.unified_diff(
                    orig_lines,
                    curr_lines,
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                )
                diff_lines.extend(file_diff)

        return "".join(diff_lines)

    def cleanup(self) -> None:
        """Delete the sandbox directory."""
        if self.temp_dir is not None and self.temp_dir.exists():
            shutil.rmtree(self.temp_dir, ignore_errors=True)
            self.temp_dir = None
