"""Tests for configuration and repository allowlist enforcement."""

import os
import pytest
from kampe.config import (
    ALLOWED_REPOS,
    DEFAULT_DRY_RUN,
    DEFAULT_LIVE_LLM,
    DEFAULT_LIVE_PR,
    is_repo_allowed,
    normalize_repo_name,
    validate_repo_for_pr,
)


def test_allowlist_contains_only_approved_target():
    """Verify that only the approved test repo is in ALLOWED_REPOS."""
    assert ALLOWED_REPOS == ["Ayomide01Elite/kampe-test-repo"]


def test_normalize_repo_name():
    """Verify URL variations normalize cleanly."""
    assert normalize_repo_name("Ayomide01Elite/kampe-test-repo") == "Ayomide01Elite/kampe-test-repo"
    assert normalize_repo_name("https://github.com/Ayomide01Elite/kampe-test-repo.git") == "Ayomide01Elite/kampe-test-repo"
    assert normalize_repo_name("https://github.com/Ayomide01Elite/kampe-test-repo/") == "Ayomide01Elite/kampe-test-repo"
    assert normalize_repo_name("git@github.com:Ayomide01Elite/kampe-test-repo.git") == "git@github.com:Ayomide01Elite/kampe-test-repo"


def test_is_repo_allowed():
    """Verify that only approved repository returns True."""
    assert is_repo_allowed("Ayomide01Elite/kampe-test-repo") is True
    assert is_repo_allowed("https://github.com/Ayomide01Elite/kampe-test-repo.git") is True

    # Any other repository must return False
    assert is_repo_allowed("Ayomide01Elite/other-repo") is False
    assert is_repo_allowed("torvalds/linux") is False
    assert is_repo_allowed("attacker/kampe-test-repo") is False


def test_validate_repo_for_pr_raises_for_unauthorized_repo():
    """Verify that validate_repo_for_pr raises ValueError for unauthorized target."""
    with pytest.raises(ValueError, match="not in the approved allowlist"):
        validate_repo_for_pr("unauthorized/repo")

    # Should not raise for allowed repo
    validate_repo_for_pr("Ayomide01Elite/kampe-test-repo")


def test_defaults_are_safe():
    """Verify dry-run and live gating defaults."""
    assert DEFAULT_DRY_RUN is True
    assert DEFAULT_LIVE_PR is False
    assert DEFAULT_LIVE_LLM is False


def test_no_dotenv_loaded():
    """Verify that config does not define or load dotenv functions."""
    import kampe.config as config_mod
    assert not hasattr(config_mod, "load_dotenv")
    assert not hasattr(config_mod, "dotenv_values")
