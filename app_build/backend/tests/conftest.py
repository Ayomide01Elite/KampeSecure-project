"""Pytest test fixtures."""

import os
import sys
from pathlib import Path
import pytest

# Ensure kampe package is importable
BACKEND_ROOT = Path(__file__).parent.parent.resolve()
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

WORKSPACE_ROOT = BACKEND_ROOT.parent.parent.resolve()


@pytest.fixture
def workspace_root() -> Path:
    return WORKSPACE_ROOT


@pytest.fixture
def flask_app_dir(workspace_root: Path) -> Path:
    return workspace_root / "app_build" / "benchmark" / "flask_app"


@pytest.fixture
def express_app_dir(workspace_root: Path) -> Path:
    return workspace_root / "app_build" / "benchmark" / "express_app"
