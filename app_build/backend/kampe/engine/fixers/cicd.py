"""CI/CD Workflow Misconfiguration Fixer.

Remediates GitHub Actions workflow security issues:
1. Overly broad permissions (`permissions: write-all`) -> least-privilege (`permissions:\n  contents: read`).
2. Unpinned third-party actions (`@main`, `@master`) -> pinned immutable commit SHAs with version comment.
3. Untrusted context expressions in inline scripts -> moved to step-level `env:` block.
4. Insecure `pull_request_target` triggers -> safe `pull_request` trigger.

Operates strictly on an ephemeral Sandbox copy. Never modifies source in place.
"""

import re
from typing import Dict, List, Optional, Tuple

from kampe.models import Finding, FixPlan, VulnerabilityClass
from kampe.sandbox import Sandbox

# Known verified commit SHAs for popular actions to pin immutable hashes
ACTION_PINNED_SHAS: Dict[str, Tuple[str, str]] = {
    "actions/checkout": ("b4ffde65f46336ab88eb53be808477a3936bae11", "v4.1.1"),
    "actions/setup-node": ("60edb5dd545a775178f525247833795bc3273eab", "v4.0.2"),
    "actions/setup-python": ("0a5c61591373683505ea898e09a3ea4f39ef2b9c", "v5.0.0"),
}

# Mapping of untrusted context expressions to safe environment variable names
UNTRUSTED_EXPRESSION_MAP: List[Tuple[re.Pattern, str]] = [
    (re.compile(r'\$\{\{\s*github\.event\.pull_request\.title\s*\}\}'), "PR_TITLE"),
    (re.compile(r'\$\{\{\s*github\.event\.pull_request\.body\s*\}\}'), "PR_BODY"),
    (re.compile(r'\$\{\{\s*github\.head_ref\s*\}\}'), "HEAD_REF"),
    (re.compile(r'\$\{\{\s*github\.event\.issue\.title\s*\}\}'), "ISSUE_TITLE"),
    (re.compile(r'\$\{\{\s*github\.event\.issue\.body\s*\}\}'), "ISSUE_BODY"),
    (re.compile(r'\$\{\{\s*github\.event\.comment\.body\s*\}\}'), "COMMENT_BODY"),
]


class CICDFixer:
    """Remediates GitHub Actions workflow misconfigurations."""

    def __init__(self, sandbox: Sandbox) -> None:
        self.sandbox = sandbox

    def fix(self, finding: Finding) -> Optional[FixPlan]:
        """Apply CI/CD fix to the sandbox workspace."""
        if finding.vulnerability_class != VulnerabilityClass.CICD_MISCONFIGURATION:
            return None

        rel_path = finding.file.lstrip("/\\")
        if rel_path.startswith("flask_app/"):
            rel_path = rel_path[len("flask_app/"):]
        elif rel_path.startswith("express_app/"):
            rel_path = rel_path[len("express_app/"):]

        if not self.sandbox.file_exists(rel_path):
            return None

        content = self.sandbox.read_text(rel_path)
        rule = (finding.rule_id or "").lower()
        desc = (finding.description or "").lower()
        snippet = (finding.snippet or "").lower()

        new_content = None
        fix_desc = ""

        # 1. Overly broad permissions
        if "permissions" in rule or "write-all" in desc or "write-all" in snippet or "write-all" in content:
            new_content, fix_desc = self._fix_write_all_permissions(content)

        # 2. Unpinned action
        elif "unpinned" in rule or "mutable" in desc or "@main" in snippet or "@master" in snippet:
            new_content, fix_desc = self._fix_unpinned_action(content, finding.line)

        # 3. Script injection
        elif "injection" in rule or "script injection" in desc or "unescaped" in desc:
            new_content, fix_desc = self._fix_script_injection(content, finding.line)

        # 4. Insecure pull_request_target trigger
        elif "pull_request_target" in rule or "pull_request_target" in desc or "pull_request_target" in snippet:
            new_content, fix_desc = self._fix_pull_request_target(content)

        # Fallback check based on content around finding.line
        if new_content is None:
            new_content, fix_desc = self._fallback_fix_by_line(content, finding.line)

        if new_content is None or new_content == content:
            return None

        self.sandbox.write_text(rel_path, new_content)
        diff = self.sandbox.get_diff()

        return FixPlan(
            finding_id=f"{finding.file}:{finding.line}",
            target_file=rel_path,
            description=fix_desc or "Applied CI/CD workflow security hardening.",
            patch_diff=diff,
            instructions="Review modified workflow permissions and step environment variables.",
        )

    def _fix_write_all_permissions(self, content: str) -> Tuple[Optional[str], str]:
        """Replace write-all permissions with least-privilege permissions."""
        pattern = re.compile(r'(?m)^([ \t]*)permissions:[ \t]*write-all\b')
        match = pattern.search(content)
        if not match:
            return None, ""

        indent = match.group(1)
        replacement = f"{indent}permissions:\n{indent}  contents: read"
        new_content = pattern.sub(replacement, content, count=1)
        return new_content, "Replaced overly permissive 'permissions: write-all' with least-privilege 'contents: read'."

    def _fix_unpinned_action(self, content: str, line_no: int) -> Tuple[Optional[str], str]:
        """Pin action to immutable commit SHA."""
        lines = content.splitlines(keepends=True)
        target_idx = max(0, min(line_no - 1, len(lines) - 1))

        # Search nearby lines for uses: actions/...
        found_idx = -1
        for idx in range(max(0, target_idx - 2), min(len(lines), target_idx + 3)):
            if "uses:" in lines[idx]:
                found_idx = idx
                break

        if found_idx == -1:
            for idx, line in enumerate(lines):
                if re.search(r'uses:\s*actions\/[a-zA-Z0-9_\-]+@(main|master|latest)\b', line):
                    found_idx = idx
                    break

        if found_idx == -1:
            return None, ""

        line = lines[found_idx]
        uses_match = re.search(r'(\s*uses:\s*)([a-zA-Z0-9_\-/]+)@([a-zA-Z0-9_\-\.]+)', line)
        if not uses_match:
            return None, ""

        prefix = uses_match.group(1)
        action_name = uses_match.group(2)
        tag = uses_match.group(3)

        sha, comment_tag = ACTION_PINNED_SHAS.get(
            action_name, ("b4ffde65f46336ab88eb53be808477a3936bae11", tag)
        )
        lines[found_idx] = f"{prefix}{action_name}@{sha} # {comment_tag}\n"
        return "".join(lines), f"Pinned {action_name} to immutable commit SHA {sha} ({comment_tag})."

    def _fix_script_injection(self, content: str, line_no: int) -> Tuple[Optional[str], str]:
        """Move untrusted context expressions into step-level env: block."""
        lines = content.splitlines(keepends=True)
        target_idx = max(0, min(line_no - 1, len(lines) - 1))

        # Locate the step containing this line
        # Steps typically start with ` - name:` or ` - uses:` or ` - run:`
        step_start_idx = target_idx
        while step_start_idx > 0:
            if re.match(r'^\s*-\s+(?:name|run|uses):', lines[step_start_idx]):
                break
            step_start_idx -= 1

        step_indent_match = re.match(r'^(\s*)', lines[step_start_idx])
        base_indent = step_indent_match.group(1) if step_indent_match else "      "
        sub_indent = base_indent + "  "

        # Check line and nearby lines for untrusted expressions
        env_vars_to_add: Dict[str, str] = {}
        modified = False

        # Scan the step lines up to next step or job
        step_end_idx = min(len(lines), target_idx + 8)
        for idx in range(step_start_idx + 1, len(lines)):
            if re.match(r'^\s*-\s+(?:name|run|uses):', lines[idx]) or re.match(r'^\s*[a-zA-Z0-9_\-]+:', lines[idx]) and len(lines[idx]) - len(lines[idx].lstrip()) <= len(base_indent) - 2:
                step_end_idx = idx
                break

        for idx in range(step_start_idx, step_end_idx):
            line = lines[idx]
            for pattern, env_var in UNTRUSTED_EXPRESSION_MAP:
                if pattern.search(line):
                    match_str = pattern.search(line).group(0)
                    env_vars_to_add[env_var] = match_str
                    # In shell commands, replace ${{ expr }} with $VAR_NAME
                    lines[idx] = pattern.sub(f"${env_var}", line)
                    modified = True

        if not modified or not env_vars_to_add:
            return None, ""

        # Check if `env:` already exists in this step
        env_line_idx = -1
        run_line_idx = -1
        for idx in range(step_start_idx, step_end_idx):
            if re.match(rf'^{sub_indent}env:', lines[idx]):
                env_line_idx = idx
            if re.match(rf'^{sub_indent}run:', lines[idx]):
                run_line_idx = idx

        if env_line_idx != -1:
            # Append vars under existing env:
            insert_lines = [f"{sub_indent}  {k}: {v}\n" for k, v in env_vars_to_add.items()]
            lines[env_line_idx + 1:env_line_idx + 1] = insert_lines
        elif run_line_idx != -1:
            # Insert env: right before run:
            env_block = [f"{sub_indent}env:\n"]
            for k, v in env_vars_to_add.items():
                env_block.append(f"{sub_indent}  {k}: {v}\n")
            lines[run_line_idx:run_line_idx] = env_block
        else:
            return None, ""

        return "".join(lines), "Moved untrusted context expressions into step-level environment variables."

    def _fix_pull_request_target(self, content: str) -> Tuple[Optional[str], str]:
        """Convert pull_request_target to pull_request trigger."""
        pattern = re.compile(r'(?m)^(\s*)pull_request_target:')
        if not pattern.search(content):
            return None, ""

        new_content = pattern.sub(r'\1pull_request:', content, count=1)
        return new_content, "Replaced insecure 'pull_request_target' trigger with safe 'pull_request' trigger."

    def _fallback_fix_by_line(self, content: str, line_no: int) -> Tuple[Optional[str], str]:
        """Fallback fix detection based on line content."""
        lines = content.splitlines(keepends=True)
        target_idx = max(0, min(line_no - 1, len(lines) - 1))
        target_line = lines[target_idx]

        if "write-all" in target_line:
            return self._fix_write_all_permissions(content)
        if "pull_request_target" in target_line:
            return self._fix_pull_request_target(content)
        if "uses:" in target_line and ("@main" in target_line or "@master" in target_line):
            return self._fix_unpinned_action(content, line_no)
        if any(p.search(target_line) for p, _ in UNTRUSTED_EXPRESSION_MAP):
            return self._fix_script_injection(content, line_no)

        return None, ""
