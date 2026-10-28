"""Configuration module for KampeSecure.

IMPORTANT SECURITY CONSTRAINTS:
1. PR target allowlist: Only 'Ayomide01Elite/kampe-test-repo' is permitted for remote PR operations.
2. Zero .env file loading: All environment variables come exclusively from the active shell.
3. --dry-run is the default mode; opening a real PR requires explicit opt-in.
4. --live-llm is disabled by default; real API calls require explicit flag.
"""

import os
from typing import List, Optional

# Approved repository allowlist for PR submissions
ALLOWED_REPOS: List[str] = [
    "Ayomide01Elite/kampe-test-repo",
]

# Operational Defaults
DEFAULT_DRY_RUN: bool = True
DEFAULT_LIVE_PR: bool = False
DEFAULT_LIVE_LLM: bool = False
DEFAULT_TOKEN_BUDGET: int = 20_000

# Canonical model configuration (loaded dynamically from environment, no hardcoded defaults)
def get_triage_model() -> str:
    """Return configured model for triage."""
    return os.environ.get("KAMPE_TRIAGE_MODEL", "")


def get_patch_model() -> str:
    """Return configured model for fix planning and patching."""
    return os.environ.get("KAMPE_PATCH_MODEL", "")


def get_llm_provider() -> str:
    """Return configured LLM provider ('mock', 'anthropic', 'gemini')."""
    return os.environ.get("KAMPE_LLM_PROVIDER", "mock").lower()


def get_github_token() -> Optional[str]:
    """Retrieve GITHUB_TOKEN from shell environment."""
    return os.environ.get("GITHUB_TOKEN")


def get_anthropic_api_key() -> Optional[str]:
    """Retrieve ANTHROPIC_API_KEY from shell environment."""
    return os.environ.get("ANTHROPIC_API_KEY")


def get_gemini_api_key() -> Optional[str]:
    """Retrieve GEMINI_API_KEY from shell environment."""
    return os.environ.get("GEMINI_API_KEY")


def normalize_repo_name(repo: str) -> str:
    """Normalize a GitHub repository identifier (strip URLs, trailing slashes, etc.)."""
    cleaned = repo.strip()
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if "github.com/" in cleaned:
        cleaned = cleaned.split("github.com/")[-1]
    return cleaned.strip("/")


def is_repo_allowed(repo: str) -> bool:
    """Check if the target repository is in the approved allowlist."""
    normalized = normalize_repo_name(repo)
    return normalized in ALLOWED_REPOS


def validate_repo_for_pr(repo: str) -> None:
    """Validate that repository is allowed for PR creation.
    
    Raises:
        ValueError: If repository is not in ALLOWED_REPOS.
    """
    normalized = normalize_repo_name(repo)
    if normalized not in ALLOWED_REPOS:
        raise ValueError(
            f"Repository '{normalized}' is not in the approved allowlist: {ALLOWED_REPOS}. "
            "PR creation is strictly refused."
        )
