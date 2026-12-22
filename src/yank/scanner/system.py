"""Linux system bloat scanner: distro pkg caches, Flatpak, Snap, systemd journald."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from yank.models import (
    ActionType,
    AppConfig,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
    ScanStats,
)
from yank.safety import InodeTracker, is_symlink_or_junction

_SIZE_TOKEN_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B|[KMGTB])", re.IGNORECASE)
_JOURNAL_SIZE_RE = re.compile(
    r"take\s+up\s+([0-9]+(?:\.[0-9]+)?\s*[KMGT]?i?B?)\b",
    re.IGNORECASE,
)

_UNIT_MULTIPLIERS: dict[str, int] = {
    "B": 1,
    "K": 1024,
    "KB": 1000,
    "KIB": 1024,
    "M": 1024**2,
    "MB": 1000**2,
    "MIB": 1024**2,
    "G": 1024**3,
    "GB": 1000**3,
    "GIB": 1024**3,
    "T": 1024**4,
    "TB": 1000**4,
    "TIB": 1024**4,
}


@dataclass(frozen=True, slots=True)
class DistroCacheSpec:
    """Package manager cache metadata for auto-detected Linux distros."""

    pkg_manager: str
    distro_ids: tuple[str, ...]
    cache_path: str
    display_name: str
    cleanup_command: str


DISTRO_CACHE_SPECS: tuple[DistroCacheSpec, ...] = (
    DistroCacheSpec(
        pkg_manager="apt",
        distro_ids=("ubuntu", "debian", "kali", "linuxmint", "pop", "elementary", "zorin"),
        cache_path="/var/cache/apt/archives",
        display_name="APT Package Cache",
        cleanup_command="sudo apt clean",
    ),
    DistroCacheSpec(
        pkg_manager="pacman",
        distro_ids=("arch", "manjaro", "endeavouros", "garuda", "cachyos"),
        cache_path="/var/cache/pacman/pkg",
        display_name="Pacman Package Cache",
        cleanup_command="sudo pacman -Sc",
    ),
    DistroCacheSpec(
        pkg_manager="dnf",
        distro_ids=("fedora", "rhel", "centos", "rocky", "almalinux", "nobara"),
        cache_path="/var/cache/dnf",
        display_name="DNF Package Cache",
        cleanup_command="sudo dnf clean all",
    ),
    DistroCacheSpec(
        pkg_manager="zypper",
        distro_ids=("opensuse", "opensuse-tumbleweed", "opensuse-leap", "sles"),
        cache_path="/var/cache/zypp/packages",
        display_name="Zypper Package Cache",
        cleanup_command="sudo zypper clean --all",
    ),
    DistroCacheSpec(
        pkg_manager="apk",
        distro_ids=("alpine",),
        cache_path="/var/cache/apk",
        display_name="APK Package Cache",
        cleanup_command="sudo apk cache clean",
    ),
)


def parse_human_size(text: str) -> int:
    """Parse human-readable size strings like '1.2G', '450.5 MiB', '240 kB' to bytes."""
    match = _SIZE_TOKEN_RE.search(text.strip())
    if not match:
        return 0
    num = float(match.group(1))
    unit = match.group(2).upper()
    multiplier = _UNIT_MULTIPLIERS.get(unit, 1)
    return max(0, int(num * multiplier))


def _virtual_item_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _read_only_dir_size(path: Path) -> tuple[int, int, datetime]:
    """Safely measure directory bytes without following symlinks."""
    total_bytes = 0
    file_count = 0
    latest_ts = 0.0
    try:
        root_st = os.lstat(path)
        latest_ts = root_st.st_mtime
    except OSError:
        return (0, 0, datetime.now(timezone.utc))

    inodes = InodeTracker()
    inodes.visit(root_st)
    stack: list[Path] = [path]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if is_symlink_or_junction(entry):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        latest_ts = max(latest_ts, st.st_mtime)
                        if entry.is_dir(follow_symlinks=False):
                            if inodes.visit(st):
                                stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False) and inodes.visit(st):
                            total_bytes += st.st_size
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue

    return (total_bytes, file_count, datetime.fromtimestamp(latest_ts, tz=timezone.utc))


def read_os_release_ids(os_release_path: Path | None = None) -> set[str]:
    """Extract lowercase distro ID and ID_LIKE tokens from /etc/os-release."""
    target = os_release_path or Path("/etc/os-release")
    try:
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return set()

    ids: set[str] = set()
    for line in lines:
        if "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        if key.strip() in ("ID", "ID_LIKE"):
            cleaned = raw_val.strip().strip('"').strip("'").lower()
            ids.update(part for part in cleaned.split() if part)
    return ids


WhichFn = Callable[[str], str | None]
RunFn = Callable[..., subprocess.CompletedProcess[str]]


class SystemScanner:
    """Read-only inspector for Linux distro package caches, Flatpak, Snap, and journald."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        os_release_path: Path | None = None,
        cache_root_override: Path | None = None,
        which_fn: WhichFn | None = None,
        run_fn: RunFn | None = None,
        is_root: bool | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self._os_release_path = os_release_path
        self._cache_root_override = cache_root_override
        self._which = which_fn or shutil.which
        self._run = run_fn or subprocess.run
        if is_root is not None:
            self._is_root = is_root
        else:
            geteuid = getattr(os, "geteuid", None)
            self._is_root = geteuid() == 0 if geteuid is not None else False

    def _run_cmd(self, cmd: list[str]) -> str | None:
        try:
            proc = self._run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout

    def _resolve_cache_path(self, posix_path: str) -> Path:
        if self._cache_root_override is None:
            return Path(posix_path)
        return self._cache_root_override / posix_path.lstrip("/")

    def _detect_distro_caches(self) -> Iterator[ScanItem]:
        os_ids = read_os_release_ids(self._os_release_path)
        matched_specs: list[DistroCacheSpec] = []

        for spec in DISTRO_CACHE_SPECS:
            binary_found = self._which(spec.pkg_manager) is not None
            distro_match = bool(os_ids & set(spec.distro_ids))
            if binary_found or distro_match:
                matched_specs.append(spec)

        for spec in matched_specs:
            cache_dir = self._resolve_cache_path(spec.cache_path)
            try:
                if is_symlink_or_junction(cache_dir) or not cache_dir.is_dir():
                    continue
            except OSError:
                continue

            size_bytes, file_count, mtime = _read_only_dir_size(cache_dir)
            if size_bytes <= 0:
                continue

            cmd = (
                spec.cleanup_command.removeprefix("sudo ")
                if self._is_root
                else spec.cleanup_command
            )
            read_only = not self._is_root
            yield ScanItem(
                item_id=_virtual_item_id(f"sys_pkg:{spec.pkg_manager}:{spec.cache_path}"),
                path=cache_dir,
                name=spec.display_name,
                category=ScanCategory.SYSTEM_CACHE,
                rule_id="sys_pkg_cache",
                kind=ItemKind.SYSTEM_RESOURCE,
                size_bytes=size_bytes,
                file_count=file_count,
                last_modified=mtime,
                parent_project="System",
                within_grace_period=False,
                risk=RiskLevel.READ_ONLY if read_only else RiskLevel.MODERATE,
                warning_message=(
                    f"System package cache — run '{cmd}' to clean safely"
                    if read_only
                    else f"System package cache — command: '{cmd}'"
                ),
                read_only=read_only,
                cleanup_command=cmd,
                action=ActionType.KEEP,
            )

    def _scan_flatpak_unused(self) -> Iterator[ScanItem]:
        if self._which("flatpak") is None:
            return
        output = self._run_cmd(["flatpak", "list", "--unused", "--columns=application,size"])
        if not output:
            return

        total_bytes = 0
        unused_count = 0
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line or line.lower().startswith("application"):
                continue
            parts = line.split("\t") if "\t" in line else line.rsplit(maxsplit=1)
            if len(parts) < 2:
                continue
            unused_count += 1
            total_bytes += parse_human_size(parts[-1])

        if unused_count == 0:
            return

        yield ScanItem(
            item_id=_virtual_item_id("sys_flatpak_unused"),
            path=Path("/var/lib/flatpak/runtime"),
            name=f"Flatpak Unused Runtimes ({unused_count})",
            category=ScanCategory.SYSTEM_CACHE,
            rule_id="sys_flatpak",
            kind=ItemKind.SYSTEM_RESOURCE,
            size_bytes=total_bytes,
            file_count=unused_count,
            last_modified=datetime.now(timezone.utc),
            parent_project="System",
            within_grace_period=False,
            risk=RiskLevel.READ_ONLY,
            warning_message="Unused Flatpak runtimes — run 'flatpak uninstall --unused'",
            read_only=True,
            cleanup_command="flatpak uninstall --unused",
            action=ActionType.KEEP,
        )

    def _scan_snap_disabled(self) -> Iterator[ScanItem]:
        if self._which("snap") is None:
            return
        output = self._run_cmd(["snap", "list", "--all"])
        if not output:
            return

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line or line.lower().startswith("name "):
                continue
            parts = line.split()
            if len(parts) < 6:
                continue
            pkg, _version, rev = parts[0], parts[1], parts[2]
            notes = " ".join(parts[5:]).lower()
            if "disabled" not in notes:
                continue

            snap_file = self._resolve_cache_path(f"/var/lib/snapd/snaps/{pkg}_{rev}.snap")
            size_bytes = 0
            try:
                if snap_file.is_file() and not snap_file.is_symlink():
                    size_bytes = snap_file.lstat().st_size
            except OSError:
                size_bytes = 0

            cmd = f"sudo snap remove {pkg} --revision={rev}"
            yield ScanItem(
                item_id=_virtual_item_id(f"sys_snap:{pkg}:{rev}"),
                path=snap_file,
                name=f"Snap Disabled: {pkg} (rev {rev})",
                category=ScanCategory.SYSTEM_CACHE,
                rule_id="sys_snap",
                kind=ItemKind.SYSTEM_RESOURCE,
                size_bytes=size_bytes,
                file_count=1 if size_bytes > 0 else 0,
                last_modified=datetime.now(timezone.utc),
                parent_project="System",
                within_grace_period=False,
                risk=RiskLevel.READ_ONLY,
                warning_message=f"Old disabled Snap revision — run '{cmd}'",
                read_only=True,
                cleanup_command=cmd,
                action=ActionType.KEEP,
            )

    def _scan_journald(self) -> Iterator[ScanItem]:
        if self._which("journalctl") is None:
            return
        output = self._run_cmd(["journalctl", "--disk-usage"])
        if not output:
            return

        match = _JOURNAL_SIZE_RE.search(output)
        if not match:
            return
        size_bytes = parse_human_size(match.group(1))
        if size_bytes <= 0:
            return

        cmd = (
            "journalctl --vacuum-time=7d"
            if self._is_root
            else "sudo journalctl --vacuum-time=7d"
        )
        yield ScanItem(
            item_id=_virtual_item_id("sys_journald"),
            path=Path("/var/log/journal"),
            name="systemd Journal Logs",
            category=ScanCategory.SYSTEM_CACHE,
            rule_id="sys_journald",
            kind=ItemKind.SYSTEM_RESOURCE,
            size_bytes=size_bytes,
            file_count=0,
            last_modified=datetime.now(timezone.utc),
            parent_project="System",
            within_grace_period=False,
            risk=RiskLevel.READ_ONLY,
            warning_message=f"systemd journal logs — run '{cmd}' to trim",
            read_only=True,
            cleanup_command=cmd,
            action=ActionType.KEEP,
        )

    def scan_iter(
        self,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        min_size_bytes: int = 0,
    ) -> Iterator[ScanItem]:
        """Yield read-only Linux system bloat ScanItems safely."""
        if not self.config.include_system_caches:
            return

        probes = (
            self._detect_distro_caches,
            self._scan_flatpak_unused,
            self._scan_snap_disabled,
            self._scan_journald,
        )
        for probe in probes:
            if cancel_event is not None and cancel_event.is_set():
                if stats is not None:
                    stats.cancelled = True
                return
            for item in probe():
                if cancel_event is not None and cancel_event.is_set():
                    if stats is not None:
                        stats.cancelled = True
                    return
                if item.size_bytes < min_size_bytes:
                    continue
                if stats is not None:
                    stats.matched_items += 1
                    stats.total_reclaimable_bytes += item.size_bytes
                yield item

    def scan(
        self,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        min_size_bytes: int = 0,
    ) -> list[ScanItem]:
        """Collect all system bloat ScanItems synchronously."""
        return list(
            self.scan_iter(
                cancel_event=cancel_event,
                stats=stats,
                min_size_bytes=min_size_bytes,
            )
        )
