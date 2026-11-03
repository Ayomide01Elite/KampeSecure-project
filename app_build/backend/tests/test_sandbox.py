"""Tests for safe ephemeral sandbox workspace manager."""

import tempfile
from pathlib import Path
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
