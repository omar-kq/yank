"""Scanner for single large forgotten files (>= 500 MiB default)."""

from __future__ import annotations

import hashlib
import os
import threading
from collections.abc import Iterator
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
from yank.safety import (
    HARD_BLOCKED_POSIX_TREES,
    IgnoreMatcher,
    InodeTracker,
    SafetyGuard,
    _is_posix_subpath,
    _normalize_posix,
    is_symlink_or_junction,
)

PRIORITY_HEAVY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".iso",
        ".gz",
        ".xz",
        ".zst",
        ".zip",
        ".tar",
        ".log",
        ".appimage",
        ".img",
        ".qcow2",
        ".vdi",
        ".bak",
    }
)


def _file_item_id(path: Path) -> str:
    return hashlib.sha256(f"large:{os.path.abspath(path)}".encode()).hexdigest()[:12]


class LargeFileScanner:
    """Finds oversized single files while respecting symlinks, .yankignore, and safety rules."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        home_dir: Path | None = None,
        safety_guard: SafetyGuard | None = None,
        global_ignore_path: Path | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self.home_dir = home_dir or Path.home()
        self._safety_guard = safety_guard
        self._global_ignore_path = global_ignore_path

    @staticmethod
    def _is_blocked_dir(path: Path) -> bool:
        posix_norm = _normalize_posix(path.as_posix())
        return any(_is_posix_subpath(posix_norm, blocked) for blocked in HARD_BLOCKED_POSIX_TREES)

    @staticmethod
    def _is_priority_heavy_ext(path: Path) -> bool:
        lower_name = path.name.lower()
        if lower_name.endswith((".tar.gz", ".tar.xz", ".tar.zst")):
            return True
        return path.suffix.lower() in PRIORITY_HEAVY_EXTENSIONS

    def scan_iter(
        self,
        scan_root: Path,
        *,
        min_size_bytes: int | None = None,
        older_than_days: int = 0,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
    ) -> Iterator[ScanItem]:
        """Yield oversized regular files under scan_root without following symlinks."""
        active_stats = stats if stats is not None else ScanStats()
        threshold = (
            min_size_bytes
            if min_size_bytes is not None
            else self.config.large_file_min_mb * 1024 * 1024
        )
        root = Path(os.path.abspath(scan_root))
        if not root.exists():
            raise FileNotFoundError(f"Scan target does not exist: '{scan_root}'")
        if not root.is_dir():
            raise NotADirectoryError(f"Scan target is not a directory: '{scan_root}'")
        if is_symlink_or_junction(root) or self._is_blocked_dir(root):
            active_stats.skipped_protected += 1
            return

        guard = self._safety_guard or SafetyGuard(
            self.config,
            scan_root=root,
            home_dir=self.home_dir,
            global_ignore_path=self._global_ignore_path,
        )

        inodes = InodeTracker()
        try:
            inodes.visit(os.lstat(root))
        except OSError:
            active_stats.skipped_permissions += 1
            return

        stack: list[tuple[Path, IgnoreMatcher]] = [
            (root, guard.ignore_matcher.with_directory(root))
        ]

        while stack:
            if cancel_event is not None and cancel_event.is_set():
                active_stats.cancelled = True
                return

            current_dir, matcher = stack.pop()
            try:
                with os.scandir(current_dir) as it:
                    entries = list(it)
            except OSError:
                active_stats.skipped_permissions += 1
                continue

            next_dirs: list[tuple[Path, IgnoreMatcher]] = []
            for entry in entries:
                if cancel_event is not None and cancel_event.is_set():
                    active_stats.cancelled = True
                    return
                entry_path = Path(entry.path)
                try:
                    if is_symlink_or_junction(entry):
                        active_stats.skipped_symlinks += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name == ".git":
                            continue
                        if self._is_blocked_dir(entry_path) or guard.should_skip_wsl_drvfs(
                            entry_path
                        ):
                            active_stats.skipped_protected += 1
                            continue
                        if matcher.is_ignored(entry_path, is_dir=True):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if inodes.visit(st):
                            next_dirs.append((entry_path, matcher.with_directory(entry_path)))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    active_stats.skipped_permissions += 1
                    continue

                if st.st_size < threshold:
                    continue
                if matcher.is_ignored(entry_path, is_dir=False):
                    continue
                if guard.is_protected_path(entry_path):
                    active_stats.skipped_protected += 1
                    continue

                raw_mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                effective_mtime, within_grace = guard.evaluate_grace_period(
                    entry_path,
                    raw_mtime,
                    is_project_artifact=False,
                )
                age_days = max(0, (datetime.now(timezone.utc) - effective_mtime).days)
                if older_than_days > 0 and age_days < older_than_days:
                    continue

                is_heavy_ext = self._is_priority_heavy_ext(entry_path)
                warning = (
                    "Large forgotten archive/image/log file — verify before removing"
                    if is_heavy_ext
                    else "Large single file — verify before removing"
                )

                active_stats.matched_items += 1
                active_stats.total_reclaimable_bytes += st.st_size
                yield ScanItem(
                    item_id=_file_item_id(entry_path),
                    path=entry_path,
                    name=entry_path.name,
                    category=ScanCategory.LARGE_FILES,
                    rule_id="large_forgotten_file",
                    kind=ItemKind.FILE,
                    size_bytes=st.st_size,
                    file_count=1,
                    last_modified=effective_mtime,
                    parent_project=entry_path.parent.name,
                    within_grace_period=within_grace,
                    risk=RiskLevel.CAUTION,
                    warning_message=warning,
                    action=ActionType.KEEP,
                )

            stack.extend(reversed(next_dirs))

    def scan(
        self,
        scan_root: Path,
        *,
        min_size_bytes: int | None = None,
        older_than_days: int = 0,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
    ) -> list[ScanItem]:
        """Collect oversized files synchronously."""
        return list(
            self.scan_iter(
                scan_root,
                min_size_bytes=min_size_bytes,
                older_than_days=older_than_days,
                cancel_event=cancel_event,
                stats=stats,
            )
        )
