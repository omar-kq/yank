"""Unit tests for yank.safety."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from yank.models import AppConfig, ArchiveFormat
from yank.safety import (
    IgnoreMatcher,
    InodeTracker,
    SafetyGuard,
    SafetyViolationError,
)


@pytest.mark.parametrize(
    "blocked_path",
    [
        Path("/"),
        Path("/bin"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/etc/passwd"),
        Path("/lib"),
        Path("/lib64"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sbin"),
        Path("/sys"),
        Path("/usr"),
        Path("/usr/local/bin"),
        Path("/var"),
        Path("/var/log"),
        Path("/home"),
        Path("/mnt"),
        Path("/media"),
    ],
)
def test_hard_blocked_system_paths_rejected(tmp_path: Path, blocked_path: Path) -> None:
    guard = SafetyGuard(home_dir=tmp_path / "fake_home")
    with pytest.raises(SafetyViolationError):
        guard.validate_target(blocked_path)
    assert guard.is_protected_path(blocked_path) is True


def test_home_directory_and_git_paths_rejected(tmp_path: Path) -> None:
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    guard = SafetyGuard(home_dir=fake_home)

    with pytest.raises(SafetyViolationError):
        guard.validate_target(fake_home)
    with pytest.raises(SafetyViolationError):
        guard.validate_target(Path.home())

    git_dir = fake_home / "project" / ".git"
    git_dir.mkdir(parents=True)
    with pytest.raises(SafetyViolationError):
        guard.validate_target(git_dir)
    with pytest.raises(SafetyViolationError):
        guard.validate_target(git_dir / "objects")

    safe_target = fake_home / "project" / "node_modules"
    safe_target.mkdir(parents=True)
    assert guard.validate_target(safe_target) == safe_target


def test_staging_overlap_rejected(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    nested = staging / "2026-12-22" / "node_modules"
    nested.mkdir(parents=True)

    guard = SafetyGuard(home_dir=tmp_path / "home", staging_dir=staging)
    with pytest.raises(SafetyViolationError):
        guard.validate_target(staging)
    with pytest.raises(SafetyViolationError):
        guard.validate_target(nested)


def test_symlink_target_and_escape_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    try_symlink_fn: Callable[..., bool],
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    real_dir = tmp_path / "outside"
    real_dir.mkdir()
    link_path = ws / "node_modules"

    guard = SafetyGuard(scan_root=ws, home_dir=tmp_path / "home")

    created = try_symlink_fn(link_path, real_dir, target_is_directory=True)
    if created:
        with pytest.raises(SafetyViolationError):
            guard.validate_target(link_path)
    else:
        # Windows without Developer Mode: verify symlink guard via mocked Path.is_symlink
        link_path.mkdir()
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: self == link_path,
        )
        with pytest.raises(SafetyViolationError):
            guard.validate_target(link_path)


def test_inode_tracker_deduplicates_non_zero_inodes() -> None:
    tracker = InodeTracker()
    st_file = os.stat_result((0o100644, 42, 7, 1, 0, 0, 100, 0, 0, 0))
    st_zero = os.stat_result((0o100644, 0, 7, 1, 0, 0, 100, 0, 0, 0))

    assert tracker.visit(st_file) is True
    assert tracker.visit(st_file) is False
    assert tracker.visit(st_zero) is True
    assert tracker.visit(st_zero) is True


def test_windows_junction_detected_while_cloud_and_missing_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    from yank.safety import is_symlink_or_junction

    missing = tmp_path / "missing_target"
    assert is_symlink_or_junction(missing) is False

    real_dir = tmp_path / "junction_dir"
    real_dir.mkdir()
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: types.SimpleNamespace(
            st_file_attributes=0x410,
            st_reparse_tag=0xA0000003,
        ),
    )
    assert is_symlink_or_junction(real_dir) is True

    # Non-junction reparse point (e.g. cloud placeholder) is not flagged as a junction
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: types.SimpleNamespace(
            st_file_attributes=0x410,
            st_reparse_tag=0x9000101A,
        ),
    )
    assert is_symlink_or_junction(real_dir) is False


def test_ignore_matcher_global_root_and_nested(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    global_ignore = tmp_path / "global_ignore"
    global_ignore.write_text("*.secret\ncache-keep/\n", encoding="utf-8")
    (ws / ".yankignore").write_text("monorepo/\n", encoding="utf-8")

    sub = ws / "subproj"
    sub.mkdir()
    (sub / ".yankignore").write_text("dist/\n", encoding="utf-8")

    matcher = IgnoreMatcher.from_sources(
        scan_root=ws,
        global_ignore_path=global_ignore,
        ignored_paths=[str(ws / "explicit_skip")],
    )
    sub_matcher = matcher.with_directory(sub)

    assert matcher.is_ignored(ws / "monorepo", is_dir=True) is True
    assert matcher.is_ignored(ws / "monorepo" / "node_modules", is_dir=True) is True
    assert matcher.is_ignored(ws / "cache-keep", is_dir=True) is True
    assert matcher.is_ignored(ws / "explicit_skip" / "target", is_dir=True) is True
    assert matcher.is_ignored(ws / "app" / "dist", is_dir=True) is False
    assert sub_matcher.is_ignored(sub / "dist", is_dir=True) is True


def test_git_dirty_detection_is_cached_and_handles_missing_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    repo = ws / "repo"
    (repo / ".git").mkdir(parents=True)
    target1 = repo / "dist"
    target2 = repo / "build"
    target1.mkdir()
    target2.mkdir()

    guard = SafetyGuard(scan_root=ws, home_dir=tmp_path / "home")
    calls = 0

    def fake_run(*args: object, **kwargs: object) -> MagicMock:
        nonlocal calls
        calls += 1
        result = MagicMock()
        result.returncode = 0
        result.stdout = " M src/main.py\n"
        return result

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert guard.inspect_git_status(target1, scan_root=ws) == (True, True)
    assert guard.inspect_git_status(target2, scan_root=ws) == (True, True)
    assert calls == 1  # Cached per repo root

    # Missing git binary must degrade safely without raising
    clean_guard = SafetyGuard(scan_root=ws, home_dir=tmp_path / "home")

    def fake_missing(*args: object, **kwargs: object) -> MagicMock:
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(subprocess, "run", fake_missing)
    assert clean_guard.inspect_git_status(target1, scan_root=ws) == (True, False)


def test_grace_period_uses_target_and_parent_project_activity(
    tmp_path: Path,
    age_tree_fn: Callable[[Path, int], None],
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    src_file = proj / "main.py"
    src_file.write_text("print('hi')\n", encoding="utf-8")
    cache = proj / ".pytest_cache"
    cache.mkdir()
    (cache / "state").write_text("1", encoding="utf-8")

    # Age entire project 30 days -> outside 7-day grace period
    age_tree_fn(proj, 30)
    guard = SafetyGuard(AppConfig(grace_period_days=7), home_dir=tmp_path / "home")
    old_dt = datetime.now(timezone.utc) - timedelta(days=30)
    effective, within = guard.evaluate_grace_period(cache, old_dt, is_project_artifact=True)
    assert within is False
    assert (datetime.now(timezone.utc) - effective).days >= 29

    # Touch source file in parent project -> active project enters grace period
    src_file.write_text("print('updated today')\n", encoding="utf-8")
    effective_recent, within_recent = guard.evaluate_grace_period(
        cache, old_dt, is_project_artifact=True
    )
    assert within_recent is True
    assert max(0, (datetime.now(timezone.utc) - effective_recent).days) == 0
    assert abs((datetime.now(timezone.utc) - effective_recent).total_seconds()) < 5


def test_check_free_space_with_headroom_and_nonexistent_dest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    usage_mock = MagicMock(free=1_000_000)
    monkeypatch.setattr("shutil.disk_usage", lambda _path: usage_mock)

    dest = tmp_path / "staging" / "2026-12-22"
    ok_mirror, needed_mirror, avail = SafetyGuard.check_free_space(
        dest, 900_000, ArchiveFormat.MIRROR
    )
    assert ok_mirror is True
    assert needed_mirror == 945_000
    assert avail == 1_000_000

    ok_tar, needed_tar, _ = SafetyGuard.check_free_space(
        dest, 950_000, ArchiveFormat.TAR_ZST
    )
    assert ok_tar is False
    assert needed_tar == 1_045_000
