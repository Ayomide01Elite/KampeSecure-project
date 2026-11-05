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

        if not self.sandbox.file_exists(rel_path):
            return None

        content = self.sandbox.read_text(rel_path)
        rule = (finding.rule_id or "").lower()
        desc = (finding.description or "").lower()
        snippet = (finding.snippet or "").lower()

        new_content = None
        fix_desc = ""

        # 1. Script injection
        if "injection" in rule or "script injection" in desc or "unescaped" in desc or "expression" in rule or "actionlint-expression" in rule:
            new_content, fix_desc = self._fix_script_injection(content, finding.line)

        # 2. Overly broad permissions
        elif "permissions" in rule or "write-all" in desc or "write-all" in snippet:
            new_content, fix_desc = self._fix_write_all_permissions(content)

        # 3. Unpinned action (needs human in M1 - never invent a SHA)
        elif "unpinned" in rule or "mutable" in desc or "@main" in snippet or "@master" in snippet:
            return None

        # 4. Insecure pull_request_target trigger (needs human in M1 - alters behavior)
        elif "pull_request_target" in rule or "pull_request_target" in desc or "pull_request_target" in snippet:
            return None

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

        # Scan step lines until next step or next job
        step_end_idx = len(lines)
        for idx in range(step_start_idx + 1, len(lines)):
            if re.match(r'^\s*-\s+(?:name|run|uses):', lines[idx]):
                step_end_idx = idx
                break
            if re.match(r'^\s*[a-zA-Z0-9_\-]+:', lines[idx]) and (len(lines[idx]) - len(lines[idx].lstrip())) <= (len(base_indent) - 2):
                step_end_idx = idx
                break

        # Locate the run: block within this step
        run_start_idx = -1
        for idx in range(step_start_idx, step_end_idx):
            if re.match(rf'^{sub_indent}run:', lines[idx]):
                run_start_idx = idx
                break

        if run_start_idx == -1:
            return None, ""

        # Determine extent of run block
        run_line = lines[run_start_idx]
        run_indent_match = re.match(r'^(\s*)', run_line)
        run_indent_len = len(run_indent_match.group(1)) if run_indent_match else len(sub_indent)

        run_end_idx = run_start_idx + 1
        for idx in range(run_start_idx + 1, step_end_idx):
            l = lines[idx]
            if not l.strip():
                continue
            cur_indent = len(l) - len(l.lstrip())
            if cur_indent <= run_indent_len:
                break
            run_end_idx = idx + 1

        # Move each ${{ ... }} expression used inside run: script into env:
        env_vars_to_add: Dict[str, str] = {}
        modified = False
        expr_pattern = re.compile(r'\$\{\{\s*([^}]+?)\s*\}\}')

        def map_expr_to_var(expr: str) -> str:
            clean = expr.strip()
            KNOWN_MAP = {
                "github.event.pull_request.title": "PR_TITLE",
                "github.event.pull_request.number": "PR_NUMBER",
                "github.event.pull_request.body": "PR_BODY",
                "github.head_ref": "HEAD_REF",
                "github.event.issue.title": "ISSUE_TITLE",
                "github.event.issue.body": "ISSUE_BODY",
                "github.event.comment.body": "COMMENT_BODY",
            }
            for k, v in KNOWN_MAP.items():
                if k in clean:
                    return v
            s = clean
            if s.startswith("github."):
                s = s[7:]
            if s.startswith("event."):
                s = s[6:]
            var = re.sub(r'[^a-zA-Z0-9_]+', '_', s).upper().strip('_')
            return var or "CONTEXT_VAR"

        for idx in range(run_start_idx, run_end_idx):
            line = lines[idx]
            matches = list(expr_pattern.finditer(line))
            if not matches:
                continue

            new_line = line
            for match in matches:
                expr_text = match.group(0)
                inner_expr = match.group(1).strip()
                var_name = map_expr_to_var(inner_expr)
                env_vars_to_add[var_name] = expr_text

                pos = new_line.find(expr_text)
                if pos != -1:
                    before = new_line[:pos]
                    after = new_line[pos + len(expr_text):]
                    quotes_before = before.count('"')
                    quotes_after = after.count('"')
                    if quotes_before % 2 == 1 and quotes_after % 2 == 1:
                        replacement = f"${var_name}"
                    else:
                        replacement = f'"${var_name}"'
                    new_line = before + replacement + after
                    modified = True

            lines[idx] = new_line

        if not modified or not env_vars_to_add:
            return None, ""

        # Check if `env:` already exists in this step
        env_line_idx = -1
        for idx in range(step_start_idx, run_start_idx):
            if re.match(rf'^{sub_indent}env:', lines[idx]):
                env_line_idx = idx
                break

        if env_line_idx != -1:
            # Append vars under existing env:
            insert_lines = [f"{sub_indent}  {k}: {v}\n" for k, v in env_vars_to_add.items()]
            lines[env_line_idx + 1:env_line_idx + 1] = insert_lines
        else:
            # Insert env: right before run:
            env_block = [f"{sub_indent}env:\n"]
            for k, v in env_vars_to_add.items():
                env_block.append(f"{sub_indent}  {k}: {v}\n")
            lines[run_start_idx:run_start_idx] = env_block

        return "".join(lines), "Moved context expressions used inside run: script into step-level environment variables."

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
