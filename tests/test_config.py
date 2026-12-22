"""Unit tests for yank.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from yank.config import (
    ConfigError,
    get_config_dir,
    get_config_path,
    get_data_dir,
    get_global_ignore_path,
    get_history_log_path,
    is_wsl2,
    is_wsl_drvfs_path,
    load_config,
    save_config,
)
from yank.models import AppConfig


def test_xdg_path_resolution(tmp_xdg: dict[str, Path]) -> None:
    assert get_config_dir() == tmp_xdg["config_home"] / "yank"
    assert get_config_path() == tmp_xdg["config_home"] / "yank" / "config.toml"
    assert get_data_dir() == tmp_xdg["data_home"] / "yank"
    assert get_history_log_path() == tmp_xdg["data_home"] / "yank" / "history.log"
    assert get_global_ignore_path() == tmp_xdg["config_home"] / "yank" / "ignore"


def test_load_missing_config_returns_defaults(tmp_path: Path) -> None:
    cfg = load_config(tmp_path / "missing.toml")
    assert cfg == AppConfig()
    assert cfg.theme == "tokyo-night"
    assert cfg.grace_period_days == 7
    assert cfg.large_file_min_mb == 500
    assert cfg.default_archive_format == "mirror"
    assert cfg.allow_permanent_delete is False


def test_save_and_reload_config_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "nested" / "config.toml"
    original = AppConfig(
        default_staging_dir="/mnt/backup/yank",
        theme="catppuccin-mocha",
        grace_period_days=14,
        large_file_min_mb=250,
        default_archive_format="tar.zst",
        include_system_caches=False,
        include_ai_caches=True,
        include_containers=False,
        include_large_files=True,
        allow_permanent_delete=True,
        custom_targets=[".terraform", "vendor/bundle"],
        ignored_paths=["work-monorepo/", "/tmp/keep"],
    )

    saved_path = save_config(original, cfg_path)
    assert saved_path == cfg_path
    assert cfg_path.is_file()

    reloaded = load_config(cfg_path)
    assert reloaded == original


def test_unknown_keys_ignored_gracefully(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        'theme = "nord"\ngrace_period_days = 10\nfuture_flag = "ignored"\n',
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.theme == "nord"
    assert cfg.grace_period_days == 10


@pytest.mark.parametrize(
    "toml_body",
    [
        "not valid toml = = =",
        'theme = "solarized-invalid"',
        'default_archive_format = "zip"',
        "grace_period_days = -1",
        "grace_period_days = true",
        'grace_period_days = "seven"',
        "large_file_min_mb = 0",
        'custom_targets = "not-a-list"',
        "custom_targets = [123]",
        'default_staging_dir = "   "',
    ],
)
def test_invalid_config_raises_config_error(tmp_path: Path, toml_body: str) -> None:
    cfg_path = tmp_path / "bad.toml"
    cfg_path.write_text(toml_body, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg_path)


def test_save_invalid_config_raises_config_error(tmp_path: Path) -> None:
    bad_cfg = AppConfig(theme="nonexistent-theme")
    with pytest.raises(ConfigError):
        save_config(bad_cfg, tmp_path / "config.toml")


def test_wsl2_detection(tmp_path: Path) -> None:
    wsl_proc = tmp_path / "proc_version_wsl"
    wsl_proc.write_text(
        "Linux version 5.15.153.1-microsoft-standard-WSL2 (root@build) #1 SMP",
        encoding="utf-8",
    )
    native_proc = tmp_path / "proc_version_linux"
    native_proc.write_text(
        "Linux version 6.8.0-45-generic (buildd@ubuntu) #45-Ubuntu SMP",
        encoding="utf-8",
    )

    assert is_wsl2(wsl_proc) is True
    assert is_wsl2(native_proc) is False
    assert is_wsl2(tmp_path / "nonexistent") is False


def test_wsl_drvfs_path_matching() -> None:
    assert is_wsl_drvfs_path(Path("/mnt/c")) is True
    assert is_wsl_drvfs_path(Path("/mnt/c/Users/dev")) is True
    assert is_wsl_drvfs_path(Path("/mnt/D/repos")) is True
    assert is_wsl_drvfs_path(Path("/mnt/usb_backup")) is False
    assert is_wsl_drvfs_path(Path("/home/user/proj")) is False


def test_models_serialization_contracts(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from yank.models import (
        ActionType,
        ArchiveFormat,
        ArchiveManifest,
        ArchiveManifestEntry,
        ItemKind,
        RiskLevel,
        ScanCategory,
        ScanItem,
    )

    item = ScanItem(
        item_id="abc123456789",
        path=tmp_path / "node_modules",
        name="node_modules",
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY,
        size_bytes=4096,
        file_count=3,
        last_modified=datetime.now(timezone.utc),
        parent_project="web-app",
        risk=RiskLevel.SAFE,
    )
    as_dict = item.to_dict()
    assert as_dict["action"] == ActionType.KEEP.value
    assert as_dict["category"] == "web_js"
    assert as_dict["size_bytes"] == 4096

    manifest = ArchiveManifest(
        hostname="devbox",
        archive_format=ArchiveFormat.TAR_ZST,
        archive_location="/tmp/staging/archive.tar.zst",
        total_size_bytes=4096,
        entries=[
            ArchiveManifestEntry(
                item_id="abc123456789",
                original_path="/home/dev/app/node_modules",
                archive_rel_path="app/node_modules",
                kind="directory",
                size_bytes=4096,
                file_count=3,
                original_mtime="2026-12-01T00:00:00+00:00",
                sha256="deadbeef",
            )
        ],
    )
    reloaded = ArchiveManifest.from_dict(manifest.to_dict())
    assert reloaded.archive_format == ArchiveFormat.TAR_ZST
    assert len(reloaded.entries) == 1
    assert reloaded.entries[0].sha256 == "deadbeef"

