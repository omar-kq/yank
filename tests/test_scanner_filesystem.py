"""Unit tests for yank.scanner.rules, filesystem scanner, and async orchestrator."""

from __future__ import annotations

import os
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from yank.models import ActionType, AppConfig, RiskLevel, ScanCategory, ScanStats
from yank.safety import SafetyGuard
from yank.scanner import AsyncScanOrchestrator, FilesystemScanner, build_custom_rules


def test_filesystem_scanner_discovers_expected_targets_and_prunes(
    fake_dev_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_git_run(*args: object, **kwargs: object) -> MagicMock:
        res = MagicMock()
        res.returncode = 0
        res.stdout = " M CMakeLists.txt\n"
        return res

    monkeypatch.setattr(subprocess, "run", fake_git_run)

    scanner = FilesystemScanner(
        AppConfig(grace_period_days=7),
        home_dir=fake_dev_workspace.parent / "isolated_home",
    )
    stats = ScanStats()
    items, final_stats = scanner.scan(fake_dev_workspace, stats=stats)

    assert final_stats.cancelled is False
    by_rel = {item.path.relative_to(fake_dev_workspace).as_posix(): item for item in items}

    # Matched Web/JS items
    assert "web-app/node_modules" in by_rel
    assert "web-app/.next" in by_rel
    assert "web-app/dist" in by_rel
    assert by_rel["web-app/dist"].risk == RiskLevel.CAUTION

    # Pruned: nested node_modules inside web-app/node_modules must NOT be duplicated
    assert "web-app/node_modules/subpkg/node_modules" not in by_rel
    # Exact size includes nested contents (2048 + 512)
    assert by_rel["web-app/node_modules"].size_bytes == 2560
    assert by_rel["web-app/node_modules"].file_count == 2

    # Matched Python items (only .venv with pyvenv.cfg, NOT decoy venv/)
    assert "py-service/.venv" in by_rel
    assert "py-service/venv" not in by_rel
    assert "py-service/src/__pycache__" in by_rel
    assert "py-service/.pytest_cache" in by_rel

    # Matched Rust target only when Cargo.toml sibling exists
    assert "rust-cli/target" in by_rel
    assert "assets/target" not in by_rel

    # Matched CMake build dir + dirty git warning
    cmake_item = by_rel["cpp-engine/cmake-build-release"]
    assert cmake_item.category == ScanCategory.COMPILED
    assert cmake_item.has_git is True
    assert cmake_item.is_git_dirty is True
    assert cmake_item.warning_message is not None
    assert "Archive recommended" in cmake_item.warning_message

    # Ignored monorepo excluded via .yankignore
    assert "keep-monorepo/node_modules" not in by_rel

    # Grace-period flagging
    assert by_rel["active-app/node_modules"].within_grace_period is True
    assert by_rel["web-app/node_modules"].within_grace_period is False

    # Safety invariant: every discovered item defaults to ActionType.KEEP
    assert all(item.action == ActionType.KEEP for item in items)


def test_custom_targets_and_gradle_matching(
    tmp_path: Path,
    age_tree_fn: Callable[[Path, int], None],
) -> None:
    ws = tmp_path / "ws"
    gradle_proj = ws / "android-app"
    gradle_proj.mkdir(parents=True)
    (gradle_proj / "build.gradle.kts").write_text("plugins {}\n", encoding="utf-8")
    (gradle_proj / "build").mkdir()
    (gradle_proj / "build" / "out.jar").write_bytes(b"j" * 512)
    (gradle_proj / ".gradle").mkdir()
    (gradle_proj / ".gradle" / "cache.bin").write_bytes(b"k" * 256)

    tf_dir = ws / "infra" / ".terraform"
    tf_dir.mkdir(parents=True)
    (tf_dir / "provider").write_bytes(b"t" * 128)
    age_tree_fn(ws, 15)

    cfg = AppConfig(custom_targets=[".terraform"])
    assert len(build_custom_rules(cfg.custom_targets)) == 1

    scanner = FilesystemScanner(cfg, home_dir=tmp_path / "home")
    items, _ = scanner.scan(ws)
    rel_paths = {item.path.relative_to(ws).as_posix(): item for item in items}

    assert "android-app/build" in rel_paths
    assert rel_paths["android-app/build"].category == ScanCategory.COMPILED
    assert "android-app/.gradle" in rel_paths
    assert "infra/.terraform" in rel_paths
    assert rel_paths["infra/.terraform"].category == ScanCategory.CUSTOM


def test_fixed_global_caches_scanned_only_for_home(tmp_path: Path) -> None:
    fake_home = tmp_path / "fake_home"
    npm_cache = fake_home / ".npm"
    npm_cache.mkdir(parents=True)
    (npm_cache / "pkg.tgz").write_bytes(b"z" * 1024)
    pip_cache = fake_home / ".cache" / "pip"
    pip_cache.mkdir(parents=True)
    (pip_cache / "wheel.whl").write_bytes(b"w" * 2048)

    proj = tmp_path / "separate_proj"
    proj.mkdir()

    scanner = FilesystemScanner(AppConfig(grace_period_days=0), home_dir=fake_home)

    # Scanning separate_proj must NOT sweep global home caches
    proj_items, _ = scanner.scan(proj)
    assert proj_items == []

    # Scanning fake_home discovers global fixed caches cleanly
    home_items, _ = scanner.scan(fake_home)
    paths = {item.path for item in home_items}
    assert npm_cache in paths
    assert pip_cache in paths


def test_symlink_directory_is_skipped_and_never_loops(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    try_symlink_fn: Callable[..., bool],
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    real_nm = ws / "real" / "node_modules"
    real_nm.mkdir(parents=True)
    (real_nm / "a.js").write_bytes(b"a" * 100)

    sym_dir = ws / "symlinked_loop"
    created = try_symlink_fn(sym_dir, ws, target_is_directory=True)
    if not created:
        # Simulate DirEntry.is_symlink() returning True on non-DevMode Windows
        sym_dir.mkdir()
        real_scandir = os.scandir

        class _FakeEntry:
            def __init__(self, inner: os.DirEntry[str]) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_symlink(self) -> bool:
                if self.name == "symlinked_loop":
                    return True
                return self._inner.is_symlink()

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_file(follow_symlinks=follow_symlinks)

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                return self._inner.stat(follow_symlinks=follow_symlinks)

        class _FakeScandir:
            def __init__(self, path: os.PathLike[str] | str) -> None:
                self._ctx = real_scandir(path)

            def __enter__(self) -> list[_FakeEntry]:
                entries = self._ctx.__enter__()
                return [_FakeEntry(e) for e in entries]

            def __exit__(self, *args: object) -> None:
                self._ctx.__exit__(*args)

        monkeypatch.setattr(os, "scandir", _FakeScandir)

    scanner = FilesystemScanner(AppConfig(grace_period_days=0), home_dir=tmp_path / "home")
    items, stats = scanner.scan(ws)
    assert len(items) == 1
    assert items[0].path == real_nm
    assert stats.skipped_symlinks >= 1


def test_filters_and_sync_cancellation(fake_dev_workspace: Path) -> None:
    scanner = FilesystemScanner(
        AppConfig(grace_period_days=7),
        home_dir=fake_dev_workspace.parent / "home",
    )

    py_items, _ = scanner.scan(
        fake_dev_workspace,
        categories={ScanCategory.PYTHON},
        min_size_bytes=1024,
        older_than_days=10,
    )
    assert len(py_items) == 1
    assert py_items[0].path == fake_dev_workspace / "py-service" / ".venv"

    cancel_event = threading.Event()
    collected = []
    stats = ScanStats()
    for item in scanner.scan_iter(fake_dev_workspace, cancel_event=cancel_event, stats=stats):
        collected.append(item)
        cancel_event.set()
    assert len(collected) == 1
    assert stats.cancelled is True


@pytest.mark.asyncio
async def test_async_scan_orchestrator_streams_and_cancels(
    fake_dev_workspace: Path,
) -> None:
    orchestrator = AsyncScanOrchestrator(
        AppConfig(grace_period_days=7),
        home_dir=fake_dev_workspace.parent / "home",
    )

    items, stats = await orchestrator.scan_all(fake_dev_workspace)
    assert len(items) >= 7
    assert stats.matched_items == len(items)
    assert stats.cancelled is False

    # Verify immediate cancellation mid-stream
    cancel = threading.Event()
    streamed = []
    stream_stats = ScanStats()
    async for item in orchestrator.scan_stream(
        fake_dev_workspace, cancel_event=cancel, stats=stream_stats
    ):
        streamed.append(item)
        cancel.set()

    assert len(streamed) >= 1
    assert stream_stats.cancelled is True


def test_wsl_drvfs_skipped_when_scanning_root_parent(tmp_path: Path) -> None:
    guard = SafetyGuard(
        AppConfig(),
        scan_root=tmp_path / "mnt",
        home_dir=tmp_path / "home",
        wsl2_override=True,
    )
    # Windows drive mounts like /mnt/c are skipped when scan_root is not inside /mnt/<letter>
    if os.name != "nt":
        assert guard.should_skip_wsl_drvfs(Path("/mnt/c")) is True
    else:
        assert guard.should_skip_wsl_drvfs(Path("/mnt/c")) is False
