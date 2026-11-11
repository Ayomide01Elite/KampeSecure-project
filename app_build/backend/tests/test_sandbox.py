"""Tests for safe ephemeral sandbox workspace manager."""

import os
import tempfile
from pathlib import Path
import pytest
from kampe.sandbox import Sandbox


def test_sandbox_copies_without_modifying_original():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        test_file = src_path / "hello.py"
        test_file.write_text("ORIGINAL = 'secret'\n", encoding="utf-8")

        with Sandbox(str(src_path)) as sandbox:
            temp_root = sandbox.root
            assert temp_root.exists()
            assert sandbox.file_exists("hello.py")
            assert sandbox.read_text("hello.py") == "ORIGINAL = 'secret'\n"

            # Modify in sandbox
            sandbox.write_text("hello.py", "MODIFIED = True\n")
            assert sandbox.read_text("hello.py") == "MODIFIED = True\n"

            # Check original is NOT modified
            assert test_file.read_text(encoding="utf-8") == "ORIGINAL = 'secret'\n"

            # Check diff
            diff = sandbox.get_diff("hello.py")
            assert "-ORIGINAL = 'secret'" in diff
            assert "+MODIFIED = True" in diff

        # Check sandbox directory was cleaned up
        assert not temp_root.exists()


def test_sandbox_rollback():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        (src_path / "app.py").write_text("KEY = 1\n", encoding="utf-8")

        with Sandbox(str(src_path)) as sandbox:
            sandbox.write_text("app.py", "KEY = 2\n")
            sandbox.write_text("new_file.txt", "brand new\n")
            assert sandbox.read_text("app.py") == "KEY = 2\n"
            assert sandbox.file_exists("new_file.txt")

            sandbox.rollback_all()
            assert sandbox.read_text("app.py") == "KEY = 1\n"
            assert not sandbox.file_exists("new_file.txt")


def test_resolve_path_valid_paths():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        (src_path / "hello.py").write_text("print('hello')\n", encoding="utf-8")

        with Sandbox(str(src_path)) as sandbox:
            # Simple relative file
            resolved = sandbox.resolve_path("hello.py")
            assert resolved == sandbox.root / "hello.py"

            # Nested relative path
            resolved_nested = sandbox.resolve_path("subdir/nested.py")
            assert resolved_nested == sandbox.root / "subdir" / "nested.py"

            # Dot-dot that stays within sandbox
            resolved_inside = sandbox.resolve_path("subdir/../hello.py")
            assert resolved_inside == sandbox.root / "hello.py"

            # Symlink pointing within sandbox
            (sandbox.root / "target.txt").write_text("content", encoding="utf-8")
            internal_symlink = sandbox.root / "valid_link"
            os.symlink(sandbox.root / "target.txt", internal_symlink)
            assert sandbox.resolve_path("valid_link") == sandbox.root / "target.txt"


def test_resolve_path_rejects_parent_traversal():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        with Sandbox(str(src_path)) as sandbox:
            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("../outside.txt")

            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("../../etc/passwd")

            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("subdir/../../outside.txt")


def test_resolve_path_rejects_absolute_paths():
    with tempfile.TemporaryDirectory() as tmp_src:
        src_path = Path(tmp_src)
        with Sandbox(str(src_path)) as sandbox:
            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("/etc/passwd")

            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("/bin/sh")

            with pytest.raises(ValueError, match="Path traversal detected"):
                sandbox.resolve_path("/tmp/arbitrary_external_file")


def test_resolve_path_rejects_symlinks_pointing_outside():
    with tempfile.TemporaryDirectory() as tmp_outside:
        outside_file = Path(tmp_outside) / "sensitive.txt"
        outside_file.write_text("super_secret_external_data\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp_src:
            src_path = Path(tmp_src)
            (src_path / "hello.py").write_text("print('hello')", encoding="utf-8")

            with Sandbox(str(src_path)) as sandbox:
                # Absolute symlink pointing outside
                abs_symlink = sandbox.root / "escape_abs_link"
                os.symlink(outside_file, abs_symlink)

                with pytest.raises(ValueError, match="Path traversal detected"):
                    sandbox.resolve_path("escape_abs_link")

                with pytest.raises(ValueError, match="Path traversal detected"):
                    sandbox.read_text("escape_abs_link")

                with pytest.raises(ValueError, match="Path traversal detected"):
                    sandbox.write_text("escape_abs_link", "hacked")

                # Relative symlink pointing outside
                rel_symlink = sandbox.root / "escape_rel_link"
                os.symlink("../../../outside_relative", rel_symlink)

                with pytest.raises(ValueError, match="Path traversal detected"):
                    sandbox.resolve_path("escape_rel_link")

