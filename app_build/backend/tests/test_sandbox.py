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

                with pytest.raises(ValueError, match="symlink|Path traversal detected"):
                    sandbox.read_text("escape_abs_link")

                with pytest.raises(ValueError, match="symlink|Path traversal detected"):
                    sandbox.write_text("escape_abs_link", "hacked")

                # Relative symlink pointing outside
                rel_symlink = sandbox.root / "escape_rel_link"
                os.symlink("../../../outside_relative", rel_symlink)

                with pytest.raises(ValueError, match="Path traversal detected"):
                    sandbox.resolve_path("escape_rel_link")


def test_symlink_outside_folder_contents_never_copied_into_sandbox():
    """(a) Repro: a source folder containing a symlink to another temp folder holding private.txt.
    Assert that outside contents never appear in the sandbox."""
    with tempfile.TemporaryDirectory() as outside_dir, tempfile.TemporaryDirectory() as src_dir:
        outside_path = Path(outside_dir)
        private_file = outside_path / "private.txt"
        private_file.write_text("TOP_SECRET_OUTSIDE_KEY = 'secret'\n", encoding="utf-8")

        src_path = Path(src_dir)
        (src_path / "app.py").write_text("print('app')\n", encoding="utf-8")
        os.symlink(outside_path, src_path / "outside_symlink_dir")

        with Sandbox(str(src_path)) as sandbox:
            # Outside private.txt must never exist as a copied file inside sandbox
            assert not (sandbox.root / "private.txt").exists()
            assert not any(p.name == "private.txt" and not p.is_symlink() for p in sandbox.root.rglob("*"))
            # Symlink itself is preserved as a link
            assert (sandbox.root / "outside_symlink_dir").is_symlink()
            assert sandbox.is_symlink("outside_symlink_dir")
            assert not sandbox.file_exists("outside_symlink_dir")
            with pytest.raises(ValueError, match="symlink"):
                sandbox.read_text("outside_symlink_dir")
            with pytest.raises(ValueError, match="symlink"):
                sandbox.write_text("outside_symlink_dir", "hack")


def test_symlink_pointing_inside_handled_without_error():
    """(b) Assert a symlink pointing inside the repo is handled without error."""
    with tempfile.TemporaryDirectory() as src_dir:
        src_path = Path(src_dir)
        target_file = src_path / "valid.py"
        target_file.write_text("KEY = 100\n", encoding="utf-8")
        os.symlink("valid.py", src_path / "link_internal.py")

        with Sandbox(str(src_path)) as sandbox:
            assert sandbox.is_symlink("link_internal.py")
            assert not sandbox.file_exists("link_internal.py")

        from kampe.engine.coordinator import EngineLoop
        from kampe.engine.llm.mock import MockLLMProvider
        engine = EngineLoop(llm_provider=MockLLMProvider())
        result = engine.run(str(src_path))
        assert result is not None


def test_dangling_symlink_does_not_crash_scan():
    """(c) Assert a dangling symlink doesn't crash the scan and outside dangling symlink is recorded as skipped."""
    with tempfile.TemporaryDirectory() as src_dir:
        src_path = Path(src_dir)
        (src_path / "main.py").write_text("HELLO = 'world'\n", encoding="utf-8")
        os.symlink("nonexistent_relative_file.py", src_path / "dangling_inside.py")
        os.symlink("/tmp/nonexistent_outside_9999.py", src_path / "dangling_outside.py")

        from kampe.engine.coordinator import EngineLoop
        from kampe.engine.llm.mock import MockLLMProvider
        engine = EngineLoop(llm_provider=MockLLMProvider())
        result = engine.run(str(src_path))

        assert result is not None
        skipped_files = [f.file for f in result.skipped_findings]
        assert any("dangling_outside.py" in f for f in skipped_files)
        skipped_notes = [f.description for f in result.skipped_findings]
        assert any("outside source repository" in note for note in skipped_notes)


def test_repro_scan_records_skipped_finding_for_outside_symlink():
    """Full scan on user repro asserts outside contents never appear and finding is recorded as skipped."""
    with tempfile.TemporaryDirectory() as outside_dir, tempfile.TemporaryDirectory() as src_dir:
        outside_path = Path(outside_dir)
        private_file = outside_path / "private.txt"
        private_file.write_text("SECRET_EXTERNAL\n", encoding="utf-8")

        src_path = Path(src_dir)
        (src_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
        os.symlink(outside_path, src_path / "outside_link_dir")

        from kampe.engine.coordinator import EngineLoop
        from kampe.engine.llm.mock import MockLLMProvider
        engine = EngineLoop(llm_provider=MockLLMProvider())
        result = engine.run(str(src_path))

        assert result is not None
        assert "SECRET_EXTERNAL" not in result.sandbox_diff
        skipped_outside = [f for f in result.skipped_findings if "outside_link_dir" in f.file]
        assert len(skipped_outside) == 1
        assert "outside source repository" in skipped_outside[0].description


