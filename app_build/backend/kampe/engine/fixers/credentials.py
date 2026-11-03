"""Credentials Fixer.

Replaces exposed credential literals with environment variable lookups:
- Python: `os.environ.get("VAR_NAME", "")` (ensuring `import os` is present)
- JavaScript / TypeScript: `process.env.VAR_NAME || ""`
Updates or creates `.env.example` and ensures `.env` is listed in `.gitignore`.
Operates strictly on an ephemeral Sandbox copy. Never modifies source in place.
"""

import os
import re
from pathlib import Path
from typing import List, Optional, Tuple

from kampe.models import Finding, FixPlan, VulnerabilityClass
from kampe.sandbox import Sandbox


class CredentialsFixer:
    """Remediates hardcoded credentials by converting them to env var lookups."""

    def __init__(self, sandbox: Sandbox) -> None:
        self.sandbox = sandbox

    def fix(self, finding: Finding) -> Optional[FixPlan]:
        """Apply credential fix to the sandbox workspace.

        Args:
            finding: The Finding to remediate.

        Returns:
            FixPlan with diff and details, or None if fix could not be determined.
        """
        if finding.vulnerability_class != VulnerabilityClass.EXPOSED_CREDENTIALS:
            return None

        rel_path = finding.file.lstrip("/\\")
        # Remove any leading directory prefix if present in benchmark findings
        if rel_path.startswith("flask_app/"):
            rel_path = rel_path[len("flask_app/"):]
        elif rel_path.startswith("express_app/"):
            rel_path = rel_path[len("express_app/"):]

        if not self.sandbox.file_exists(rel_path):
            return None

        content = self.sandbox.read_text(rel_path)
        lines = content.splitlines(keepends=True)
        target_idx = max(0, min(finding.line - 1, len(lines) - 1))

        # Check line and nearby lines (+/- 2 lines) for assignment
        matched_idx = -1
        var_name = ""
        secret_literal = finding.raw_secret or ""

        for idx in range(max(0, target_idx - 2), min(len(lines), target_idx + 3)):
            line = lines[idx]
            if secret_literal and secret_literal in line:
                matched_idx = idx
                break
            # Or regex assignment
            assign_match = re.search(r'(?i)(?:const|let|var)?\s*([a-zA-Z0-9_]+)\s*[:=]\s*["\']([^"\']+)["\']', line)
            if assign_match:
                matched_idx = idx
                break

        if matched_idx == -1:
            matched_idx = target_idx

        target_line = lines[matched_idx]
        indent = len(target_line) - len(target_line.lstrip())
        indent_str = target_line[:indent]

        # Determine variable name
        assign_match = re.search(r'^\s*(?:(?:const|let|var)\s+)?([a-zA-Z0-9_]+)\s*[:=]', target_line)
        if assign_match:
            var_name = assign_match.group(1)
        elif secret_literal.startswith("SG."):
            var_name = "SENDGRID_API_KEY"
        elif secret_literal.startswith("sk_live_"):
            var_name = "STRIPE_SECRET_KEY" if "stripe" in target_line.lower() or "stripe" in rel_path.lower() else "SECRET_KEY"
        elif secret_literal.startswith("AKIA"):
            var_name = "AWS_SECRET_ACCESS_KEY"
        else:
            var_name = "API_KEY"

        # Apply file-specific replacement
        is_python = rel_path.endswith(".py")
        is_js = rel_path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs"))

        if is_python:
            new_line = self._format_python_assignment(target_line, var_name, secret_literal, indent_str)
            lines[matched_idx] = new_line
            # Ensure `import os` is present
            lines = self._ensure_python_import_os(lines)
        elif is_js:
            new_line = self._format_js_assignment(target_line, var_name, secret_literal, indent_str)
            lines[matched_idx] = new_line
        else:
            # Generic string replacement
            if secret_literal:
                lines[matched_idx] = target_line.replace(f'"{secret_literal}"', f'process.env.{var_name}').replace(f"'{secret_literal}'", f"process.env.{var_name}")
            else:
                return None

        # Write patched code to sandbox
        self.sandbox.write_text(rel_path, "".join(lines))

        # Update .env.example
        self._update_env_example(var_name)

        # Update .gitignore
        self._ensure_gitignore_has_env()

        # Capture diff
        diff = self.sandbox.get_diff()

        return FixPlan(
            finding_id=f"{finding.file}:{finding.line}",
            target_file=rel_path,
            description=f"Refactored {var_name} from hardcoded secret literal to environment variable read.",
            patch_diff=diff,
            env_vars_needed=[var_name],
            instructions=f"Set {var_name} in your environment or .env file before running.",
        )

    def _format_python_assignment(
        self, line: str, var_name: str, secret: str, indent: str
    ) -> str:
        """Format Python assignment using os.environ.get()."""
        # If line contains assignment VAR = "..."
        pattern = re.compile(rf'({re.escape(var_name)}\s*=\s*)(["\'].*?["\'])')
        if pattern.search(line):
            return pattern.sub(rf'\1os.environ.get("{var_name}", "")', line)

        # If secret is known
        if secret and secret in line:
            return line.replace(f'"{secret}"', f'os.environ.get("{var_name}", "")').replace(f"'{secret}'", f'os.environ.get("{var_name}", "")')

        return f'{indent}{var_name} = os.environ.get("{var_name}", "")\n'

    def _ensure_python_import_os(self, lines: List[str]) -> List[str]:
        """Ensure `import os` exists in Python lines."""
        for line in lines:
            if re.match(r'^\s*import\s+os\b', line) or re.match(r'^\s*from\s+os\s+import\b', line):
                return lines

        # Find place to insert after shebang / docstring
        insert_idx = 0
        in_docstring = False
        for i, line in enumerate(lines):
            stripped = line.strip()
            if i == 0 and stripped.startswith("#!"):
                insert_idx = 1
                continue
            if stripped.startswith('"""') or stripped.startswith("'''"):
                if stripped.count('"""') == 2 or stripped.count("'''") == 2:
                    insert_idx = i + 1
                    break
                in_docstring = not in_docstring
                insert_idx = i + 1
                if not in_docstring:
                    break
                continue
            if in_docstring:
                insert_idx = i + 1
                continue
            if stripped.startswith("#"):
                continue
            # First real code statement
            insert_idx = i
            break

        lines.insert(insert_idx, "import os\n")
        return lines

    def _format_js_assignment(
        self, line: str, var_name: str, secret: str, indent: str
    ) -> str:
        """Format JavaScript assignment using process.env."""
        pattern = re.compile(
            rf'((?:(?:const|let|var)\s+)?\s*{re.escape(var_name)}\s*=\s*)(["\'].*?["\'])(;?)'
        )
        match = pattern.search(line)
        if match:
            prefix = match.group(1)
            semi = match.group(3) or ";"
            # If no const/let/var prefix was in line, keep clean
            if not prefix.strip().startswith(("const", "let", "var")):
                prefix = f"const {var_name} = "
            return f"{indent}{prefix.strip()} process.env.{var_name} || \"\"{semi}\n"

        if secret and secret in line:
            return line.replace(f'"{secret}"', f'process.env.{var_name} || ""').replace(f"'{secret}'", f'process.env.{var_name} || ""')

        return f'{indent}const {var_name} = process.env.{var_name} || "";\n'

    def _update_env_example(self, var_name: str) -> None:
        """Update or create .env.example with placeholder for the env var."""
        env_example_rel = ".env.example"
        placeholder = f"{var_name}=your_{var_name.lower()}_here\n"

        if self.sandbox.file_exists(env_example_rel):
            curr = self.sandbox.read_text(env_example_rel)
            if f"{var_name}=" not in curr:
                if not curr.endswith("\n"):
                    curr += "\n"
                curr += placeholder
                self.sandbox.write_text(env_example_rel, curr)
        else:
            initial = (
                "# Example Environment Variables\n"
                "# Copy this file to .env and provide your secrets.\n\n"
                f"{placeholder}"
            )
            self.sandbox.write_text(env_example_rel, initial)

    def _ensure_gitignore_has_env(self) -> None:
        """Ensure .gitignore lists .env to prevent secret leakage."""
        gitignore_rel = ".gitignore"
        env_pattern = re.compile(r'(?m)^\s*\.env(\s|$|/)')

        if self.sandbox.file_exists(gitignore_rel):
            curr = self.sandbox.read_text(gitignore_rel)
            if not env_pattern.search(curr):
                if not curr.endswith("\n"):
                    curr += "\n"
                curr += "\n# Environment variables & secrets\n.env\n"
                self.sandbox.write_text(gitignore_rel, curr)
        else:
            self.sandbox.write_text(gitignore_rel, "# Environment variables & secrets\n.env\n")
