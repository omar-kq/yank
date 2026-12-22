"""Shared pytest fixtures using exclusively isolated tmp_path directories."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path

import pytest


def age_tree(root: Path, days: int) -> None:
    """Set atime and mtime of root and all non-symlink descendants to `days` ago."""
    target_ts = time.time() - (days * 86400)
    for current, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current_path = Path(current)
        for name in filenames:
            file_path = current_path / name
            if not file_path.is_symlink():
                os.utime(file_path, (target_ts, target_ts))
        for name in dirnames:
            dir_path = current_path / name
            if not dir_path.is_symlink():
                os.utime(dir_path, (target_ts, target_ts))
        if not current_path.is_symlink():
            os.utime(current_path, (target_ts, target_ts))


def try_symlink(link_path: Path, target: Path, *, target_is_directory: bool = False) -> bool:
    """Attempt to create a symlink; return False if host OS denies symlink privilege."""
    try:
        os.symlink(target, link_path, target_is_directory=target_is_directory)
    except OSError:
        return False
    return True


@pytest.fixture
def age_tree_fn() -> Callable[[Path, int], None]:
    """Return helper that ages a directory tree by N days."""
    return age_tree


@pytest.fixture
def try_symlink_fn() -> Callable[..., bool]:
    """Return helper that attempts to create a symlink safely."""
    return try_symlink


@pytest.fixture
def tmp_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Isolate XDG_CONFIG_HOME and XDG_DATA_HOME inside tmp_path."""
    config_home = tmp_path / "xdg_config"
    data_home = tmp_path / "xdg_data"
    fake_home = tmp_path / "fake_home"
    config_home.mkdir()
    data_home.mkdir()
    fake_home.mkdir()

    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    return {
        "config_home": config_home,
        "data_home": data_home,
        "home": fake_home,
    }


@pytest.fixture
def fake_dev_workspace(tmp_path: Path) -> Path:
    """Create a realistic isolated multi-language workspace inside tmp_path."""
    ws = tmp_path / "workspace"
    ws.mkdir()

    # 1. JS / Next.js project (aged 30 days)
    js_proj = ws / "web-app"
    js_proj.mkdir()
    (js_proj / "package.json").write_text('{"name": "web-app"}\n', encoding="utf-8")
    nm = js_proj / "node_modules"
    nm.mkdir()
    (nm / "pkg.js").write_bytes(b"a" * 2048)
    # Nested node_modules & __pycache__ inside node_modules (must be pruned!)
    nested_nm = nm / "subpkg" / "node_modules"
    nested_nm.mkdir(parents=True)
    (nested_nm / "inner.js").write_bytes(b"b" * 512)
    next_dir = js_proj / ".next"
    next_dir.mkdir()
    (next_dir / "build.txt").write_bytes(b"c" * 1024)
    dist_dir = js_proj / "dist"
    dist_dir.mkdir()
    (dist_dir / "bundle.js").write_bytes(b"d" * 1024)
    age_tree(js_proj, days=30)

    # 2. Python project with valid .venv (pyvenv.cfg) AND false-positive venv/ without pyvenv.cfg
    py_proj = ws / "py-service"
    py_proj.mkdir()
    (py_proj / "pyproject.toml").write_text('[project]\nname = "py-service"\n', encoding="utf-8")
    venv_dir = py_proj / ".venv"
    venv_dir.mkdir()
    (venv_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (venv_dir / "lib.bin").write_bytes(b"e" * 4096)
    fake_venv = py_proj / "venv"
    fake_venv.mkdir()
    (fake_venv / "notes.txt").write_text("not a python virtualenv\n", encoding="utf-8")
    pycache = py_proj / "src" / "__pycache__"
    pycache.mkdir(parents=True)
    (pycache / "mod.cpython-311.pyc").write_bytes(b"f" * 512)
    pytest_cache = py_proj / ".pytest_cache"
    pytest_cache.mkdir()
    (pytest_cache / "v.txt").write_bytes(b"g" * 256)
    age_tree(py_proj, days=20)

    # 3. Rust project (with Cargo.toml + target/) + decoy target/ without Cargo.toml
    rust_proj = ws / "rust-cli"
    rust_proj.mkdir()
    (rust_proj / "Cargo.toml").write_text('[package]\nname = "rust-cli"\n', encoding="utf-8")
    rust_target = rust_proj / "target"
    rust_target.mkdir()
    (rust_target / "binary.out").write_bytes(b"r" * 8192)
    decoy_parent = ws / "assets"
    decoy_parent.mkdir()
    decoy_target = decoy_parent / "target"
    decoy_target.mkdir()
    (decoy_target / "important.dat").write_bytes(b"x" * 1024)
    age_tree(rust_proj, days=45)
    age_tree(decoy_parent, days=45)

    # 4. CMake C++ project + dirty git marker (mocked in tests)
    cpp_proj = ws / "cpp-engine"
    cpp_proj.mkdir()
    (cpp_proj / "CMakeLists.txt").write_text("project(engine)\n", encoding="utf-8")
    (cpp_proj / ".git").mkdir()
    (cpp_proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    cmake_build = cpp_proj / "cmake-build-release"
    cmake_build.mkdir()
    (cmake_build / "engine.o").write_bytes(b"m" * 3072)
    age_tree(cpp_proj, days=15)

    # 5. Ignored project via .yankignore
    ignored_proj = ws / "keep-monorepo"
    ignored_proj.mkdir()
    (ignored_proj / "node_modules").mkdir()
    (ignored_proj / "node_modules" / "dep.js").write_bytes(b"i" * 1024)
    age_tree(ignored_proj, days=60)
    (ws / ".yankignore").write_text("keep-monorepo/\n", encoding="utf-8")

    # 6. Recent active project (within default 7-day grace period)
    recent_proj = ws / "active-app"
    recent_proj.mkdir()
    (recent_proj / "package.json").write_text('{"name": "active-app"}\n', encoding="utf-8")
    recent_nm = recent_proj / "node_modules"
    recent_nm.mkdir()
    (recent_nm / "fresh.js").write_bytes(b"n" * 1024)

    return ws
