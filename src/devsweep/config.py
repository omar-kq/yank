"""Persistent TOML configuration, XDG path resolvers, and WSL2 detection."""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import tomli_w

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10
    import tomli as tomllib  # type: ignore[import-not-found]

from devsweep.models import AppConfig

VALID_THEMES: tuple[str, ...] = ("tokyo-night", "catppuccin-mocha", "nord", "high-contrast")
VALID_ARCHIVE_FORMATS: tuple[str, ...] = ("mirror", "tar.zst", "tar.gz")

_WSL_DRVFS_RE = re.compile(r"^/mnt/[a-zA-Z](?:/.*)?$")


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


def get_config_dir() -> Path:
    """Return the XDG-compliant configuration directory for DevSweep."""
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_config).expanduser() if xdg_config else Path.home() / ".config"
    return base / "devsweep"


def get_config_path() -> Path:
    """Return the path to config.toml."""
    return get_config_dir() / "config.toml"


def get_data_dir() -> Path:
    """Return the XDG-compliant data directory for DevSweep."""
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
    return base / "devsweep"


def get_history_log_path() -> Path:
    """Return the path to the append-only audit log."""
    return get_data_dir() / "history.log"


def get_global_ignore_path() -> Path:
    """Return the global user ignore file path (~/.config/devsweep/ignore)."""
    return get_config_dir() / "ignore"


def is_wsl2(proc_version_path: Path | None = None) -> bool:
    """Detect whether DevSweep is running inside Windows Subsystem for Linux."""
    target = proc_version_path or Path("/proc/version")
    try:
        content = target.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False
    return "microsoft" in content or "wsl" in content


def is_wsl_drvfs_path(path: Path) -> bool:
    """Return True if path points to a /mnt/<drive_letter> Windows mount."""
    return bool(_WSL_DRVFS_RE.match(path.as_posix()))


def _expect_str(data: dict[str, Any], key: str, default: str) -> str:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, str):
        raise ConfigError(f"Config key '{key}' must be a string, got {type(value).__name__}")
    return value


def _expect_bool(data: dict[str, Any], key: str, default: bool) -> bool:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, bool):
        raise ConfigError(f"Config key '{key}' must be a boolean, got {type(value).__name__}")
    return value


def _expect_int(data: dict[str, Any], key: str, default: int, *, minimum: int) -> int:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"Config key '{key}' must be an integer, got {type(value).__name__}")
    if value < minimum:
        raise ConfigError(f"Config key '{key}' must be >= {minimum}, got {value}")
    return value


def _expect_str_list(data: dict[str, Any], key: str, default: list[str]) -> list[str]:
    if key not in data:
        return list(default)
    value = data[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"Config key '{key}' must be a list of strings")
    return list(value)


def validate_config(config: AppConfig) -> AppConfig:
    """Validate field constraints on an AppConfig instance."""
    if not config.default_staging_dir.strip():
        raise ConfigError("Config key 'default_staging_dir' cannot be empty")
    if config.theme not in VALID_THEMES:
        raise ConfigError(
            f"Invalid theme '{config.theme}'. Must be one of: {', '.join(VALID_THEMES)}"
        )
    if config.default_archive_format not in VALID_ARCHIVE_FORMATS:
        raise ConfigError(
            f"Invalid archive format '{config.default_archive_format}'. "
            f"Must be one of: {', '.join(VALID_ARCHIVE_FORMATS)}"
        )
    if config.grace_period_days < 0:
        raise ConfigError("Config key 'grace_period_days' must be >= 0")
    if config.large_file_min_mb < 1:
        raise ConfigError("Config key 'large_file_min_mb' must be >= 1")
    return config


def load_config(path: Path | None = None) -> AppConfig:
    """Load AppConfig from TOML, returning defaults if the file does not exist."""
    target = path or get_config_path()
    if not target.exists():
        return AppConfig()

    try:
        raw_bytes = target.read_bytes()
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse configuration file '{target}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Configuration file '{target}' must contain a TOML table")

    defaults = AppConfig()
    config = AppConfig(
        default_staging_dir=_expect_str(
            data, "default_staging_dir", defaults.default_staging_dir
        ),
        theme=_expect_str(data, "theme", defaults.theme),
        grace_period_days=_expect_int(
            data, "grace_period_days", defaults.grace_period_days, minimum=0
        ),
        large_file_min_mb=_expect_int(
            data, "large_file_min_mb", defaults.large_file_min_mb, minimum=1
        ),
        default_archive_format=_expect_str(
            data, "default_archive_format", defaults.default_archive_format
        ),
        include_system_caches=_expect_bool(
            data, "include_system_caches", defaults.include_system_caches
        ),
        include_ai_caches=_expect_bool(data, "include_ai_caches", defaults.include_ai_caches),
        include_containers=_expect_bool(data, "include_containers", defaults.include_containers),
        include_large_files=_expect_bool(
            data, "include_large_files", defaults.include_large_files
        ),
        allow_permanent_delete=_expect_bool(
            data, "allow_permanent_delete", defaults.allow_permanent_delete
        ),
        custom_targets=_expect_str_list(data, "custom_targets", defaults.custom_targets),
        ignored_paths=_expect_str_list(data, "ignored_paths", defaults.ignored_paths),
    )
    return validate_config(config)


def save_config(config: AppConfig, path: Path | None = None) -> Path:
    """Persist AppConfig atomically as TOML."""
    validate_config(config)
    target = path or get_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    payload: dict[str, Any] = {
        "default_staging_dir": config.default_staging_dir,
        "theme": config.theme,
        "grace_period_days": config.grace_period_days,
        "large_file_min_mb": config.large_file_min_mb,
        "default_archive_format": config.default_archive_format,
        "include_system_caches": config.include_system_caches,
        "include_ai_caches": config.include_ai_caches,
        "include_containers": config.include_containers,
        "include_large_files": config.include_large_files,
        "allow_permanent_delete": config.allow_permanent_delete,
        "custom_targets": list(config.custom_targets),
        "ignored_paths": list(config.ignored_paths),
    }
    serialized = tomli_w.dumps(payload)

    fd, tmp_name = tempfile.mkstemp(
        prefix=".config_", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return target
