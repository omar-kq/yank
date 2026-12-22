"""High-speed os.scandir streaming filesystem scanner with pruning and cancellation."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timezone
from pathlib import Path

from yank.models import (
    ActionType,
    AppConfig,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
    ScanRule,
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
from yank.scanner.rules import get_all_rules, resolve_rule_fixed_paths

_GLOB_CHARS = frozenset("*?[")
_DIRTY_GIT_WARNING = "Uncommitted Git changes in parent repo — Archive recommended"


def _has_glob(pattern: str) -> bool:
    return any(ch in _GLOB_CHARS for ch in pattern)


def _match_pattern(name: str, pattern: str) -> bool:
    if _has_glob(pattern):
        return fnmatch.fnmatchcase(name, pattern)
    return name == pattern


def _stable_item_id(path: Path) -> str:
    canonical = os.path.abspath(path)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


class FilesystemScanner:
    """Streams developer artifact ScanItems via os.scandir without following symlinks."""

    def __init__(
        self,
        config: AppConfig | None = None,
        rules: Sequence[ScanRule] | None = None,
        *,
        home_dir: Path | None = None,
        safety_guard: SafetyGuard | None = None,
        global_ignore_path: Path | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self.rules: tuple[ScanRule, ...] = (
            tuple(rules) if rules is not None else get_all_rules(self.config)
        )
        self.home_dir = home_dir or Path.home()
        self._safety_guard = safety_guard
        self._global_ignore_path = global_ignore_path

    @staticmethod
    def _match_directory_rule(
        entry_path: Path,
        entry_name: str,
        sibling_names: set[str],
        rules: Sequence[ScanRule],
    ) -> ScanRule | None:
        for rule in rules:
            if not rule.enabled_by_default or not rule.patterns:
                continue
            if rule.kind != ItemKind.DIRECTORY:
                continue
            if not any(_match_pattern(entry_name, pat) for pat in rule.patterns):
                continue
            if rule.required_siblings and not any(
                sib in sibling_names for sib in rule.required_siblings
            ):
                continue
            if rule.rule_id == "py_venv":
                pyvenv_cfg = entry_path / "pyvenv.cfg"
                try:
                    if is_symlink_or_junction(pyvenv_cfg) or not pyvenv_cfg.is_file():
                        continue
                except OSError:
                    continue
            return rule
        return None

    @staticmethod
    def _is_blocked_traversal_dir(path: Path) -> bool:
        posix_norm = _normalize_posix(path.as_posix())
        for blocked in HARD_BLOCKED_POSIX_TREES:
            if _is_posix_subpath(posix_norm, blocked):
                return True
        return False

    @staticmethod
    def _measure_directory(
        target_dir: Path,
        cancel_event: threading.Event | None,
        stats: ScanStats,
    ) -> tuple[int, int, datetime, bool]:
        """Compute exact recursive byte size and file count without following symlinks."""
        total_bytes = 0
        file_count = 0
        latest_ts = 0.0
        try:
            root_st = os.lstat(target_dir)
            latest_ts = root_st.st_mtime
        except OSError:
            stats.skipped_permissions += 1
            return (0, 0, datetime.now(timezone.utc), True)

        inodes = InodeTracker()
        inodes.visit(root_st)
        stack: list[Path] = [target_dir]

        while stack:
            if cancel_event is not None and cancel_event.is_set():
                return (total_bytes, file_count, datetime.fromtimestamp(latest_ts, timezone.utc), False)

            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if cancel_event is not None and cancel_event.is_set():
                            return (
                                total_bytes,
                                file_count,
                                datetime.fromtimestamp(latest_ts, timezone.utc),
                                False,
                            )
                        try:
                            if is_symlink_or_junction(entry):
                                stats.skipped_symlinks += 1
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
                            stats.skipped_permissions += 1
                            continue
            except OSError:
                stats.skipped_permissions += 1
                continue

        return (
            total_bytes,
            file_count,
            datetime.fromtimestamp(latest_ts, tz=timezone.utc),
            True,
        )

    def _build_item(
        self,
        *,
        target_path: Path,
        rule: ScanRule,
        size_bytes: int,
        file_count: int,
        raw_mtime: datetime,
        guard: SafetyGuard,
        scan_root: Path,
        is_project_artifact: bool,
        display_name: str | None = None,
        parent_project: str | None = None,
    ) -> ScanItem:
        effective_mtime, within_grace = guard.evaluate_grace_period(
            target_path,
            raw_mtime,
            is_project_artifact=is_project_artifact,
        )

        has_git = False
        is_git_dirty = False
        if is_project_artifact:
            has_git, is_git_dirty = guard.inspect_git_status(target_path, scan_root=scan_root)

        warning = rule.warning_message
        if is_git_dirty and rule.risk == RiskLevel.CAUTION:
            warning = f"{warning}; {_DIRTY_GIT_WARNING}" if warning else _DIRTY_GIT_WARNING

        geteuid = getattr(os, "geteuid", None)
        is_root = geteuid() == 0 if geteuid is not None else False
        read_only = rule.read_only_non_root and not is_root

        return ScanItem(
            item_id=_stable_item_id(target_path),
            path=target_path,
            name=display_name or target_path.name,
            category=rule.category,
            rule_id=rule.rule_id,
            kind=rule.kind,
            size_bytes=size_bytes,
            file_count=file_count,
            last_modified=effective_mtime,
            parent_project=(
                parent_project if parent_project is not None else target_path.parent.name
            ),
            has_git=has_git,
            is_git_dirty=is_git_dirty,
            within_grace_period=within_grace,
            risk=RiskLevel.READ_ONLY if read_only else rule.risk,
            warning_message=warning,
            read_only=read_only,
            cleanup_command=rule.cleanup_command,
            action=ActionType.KEEP,
        )

    @staticmethod
    def _passes_filters(
        item: ScanItem,
        *,
        categories: set[ScanCategory] | None,
        min_size_bytes: int,
        older_than_days: int,
    ) -> bool:
        if categories is not None and item.category not in categories:
            return False
        if item.size_bytes < min_size_bytes:
            return False
        return not (older_than_days > 0 and item.age_days < older_than_days)

    def scan_iter(
        self,
        scan_root: Path,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        categories: set[ScanCategory] | None = None,
        min_size_bytes: int = 0,
        older_than_days: int = 0,
        include_fixed_caches: bool | None = None,
        include_ai: bool | None = None,
        include_system: bool | None = None,
    ) -> Iterator[ScanItem]:
        """Yield discovered ScanItems under scan_root lazily and safely."""
        start_time = time.perf_counter()
        active_stats = stats if stats is not None else ScanStats()
        root = Path(os.path.abspath(scan_root))

        if not root.exists():
            raise FileNotFoundError(f"Scan target does not exist: '{scan_root}'")
        if not root.is_dir():
            raise NotADirectoryError(f"Scan target is not a directory: '{scan_root}'")
        if is_symlink_or_junction(root) or self._is_blocked_traversal_dir(root):
            active_stats.skipped_protected += 1
            active_stats.elapsed_seconds = time.perf_counter() - start_time
            return

        guard = self._safety_guard or SafetyGuard(
            self.config,
            scan_root=root,
            home_dir=self.home_dir,
            global_ignore_path=self._global_ignore_path,
        )

        dir_inodes = InodeTracker()
        try:
            dir_inodes.visit(os.lstat(root))
        except OSError:
            active_stats.skipped_permissions += 1
            active_stats.elapsed_seconds = time.perf_counter() - start_time
            return

        yielded_paths: set[str] = set()
        pattern_rules = tuple(r for r in self.rules if r.patterns and r.enabled_by_default)
        stack: list[tuple[Path, IgnoreMatcher]] = [
            (root, guard.ignore_matcher.with_directory(root))
        ]

        while stack:
            if cancel_event is not None and cancel_event.is_set():
                active_stats.cancelled = True
                break

            current_dir, matcher = stack.pop()
            active_stats.scanned_dirs += 1

            try:
                with os.scandir(current_dir) as it:
                    entries = list(it)
            except OSError:
                active_stats.skipped_permissions += 1
                continue

            sibling_names = {entry.name for entry in entries}
            next_dirs: list[tuple[Path, IgnoreMatcher]] = []

            for entry in entries:
                if cancel_event is not None and cancel_event.is_set():
                    active_stats.cancelled = True
                    break

                entry_path = Path(entry.path)
                try:
                    if is_symlink_or_junction(entry):
                        active_stats.skipped_symlinks += 1
                        continue
                    if entry.is_file(follow_symlinks=False):
                        active_stats.scanned_files += 1
                        continue
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    active_stats.skipped_permissions += 1
                    continue

                if entry.name == ".git":
                    continue
                if self._is_blocked_traversal_dir(entry_path) or guard.should_skip_wsl_drvfs(
                    entry_path
                ):
                    active_stats.skipped_protected += 1
                    continue
                if matcher.is_ignored(entry_path, is_dir=True):
                    continue

                matched_rule = self._match_directory_rule(
                    entry_path, entry.name, sibling_names, pattern_rules
                )
                if matched_rule is not None:
                    if guard.is_protected_path(entry_path):
                        active_stats.skipped_protected += 1
                        continue

                    size_bytes, file_count, raw_mtime, completed = self._measure_directory(
                        entry_path, cancel_event, active_stats
                    )
                    if not completed:
                        active_stats.cancelled = True
                        break

                    item = self._build_item(
                        target_path=entry_path,
                        rule=matched_rule,
                        size_bytes=size_bytes,
                        file_count=file_count,
                        raw_mtime=raw_mtime,
                        guard=guard,
                        scan_root=root,
                        is_project_artifact=True,
                    )
                    yielded_paths.add(os.path.abspath(entry_path))

                    if self._passes_filters(
                        item,
                        categories=categories,
                        min_size_bytes=min_size_bytes,
                        older_than_days=older_than_days,
                    ):
                        active_stats.matched_items += 1
                        active_stats.total_reclaimable_bytes += item.size_bytes
                        yield item

                    if matched_rule.prune_on_match:
                        continue

                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    active_stats.skipped_permissions += 1
                    continue
                if not dir_inodes.visit(st):
                    continue

                next_dirs.append((entry_path, matcher.with_directory(entry_path)))

            if active_stats.cancelled:
                break

            # Push in reverse order so lexicographically earlier directories are popped first.
            stack.extend(reversed(next_dirs))

        # Scan explicit global fixed cache paths when scanning home or explicitly requested.
        effective_ai = self.config.include_ai_caches if include_ai is None else include_ai
        effective_sys = (
            self.config.include_system_caches if include_system is None else include_system
        )
        home_abs = Path(os.path.abspath(self.home_dir))
        scan_fixed = (
            include_fixed_caches
            if include_fixed_caches is not None
            else (root == home_abs)
        )
        if scan_fixed and not active_stats.cancelled:
            for rule in self.rules:
                if not rule.enabled_by_default or not rule.fixed_paths:
                    continue
                if rule.category == ScanCategory.AI_ML and not effective_ai:
                    continue
                if rule.category == ScanCategory.SYSTEM_CACHE and not effective_sys:
                    continue
                for fixed_path in resolve_rule_fixed_paths(rule, self.home_dir):
                    if cancel_event is not None and cancel_event.is_set():
                        active_stats.cancelled = True
                        break
                    fixed_abs = os.path.abspath(fixed_path)
                    if fixed_abs in yielded_paths:
                        continue
                    try:
                        if is_symlink_or_junction(fixed_path):
                            active_stats.skipped_symlinks += 1
                            continue
                        if not fixed_path.exists() or not fixed_path.is_dir():
                            continue
                    except OSError:
                        active_stats.skipped_permissions += 1
                        continue
                    if guard.is_ignored(fixed_path, is_dir=True):
                        continue
                    if guard.is_protected_path(fixed_path):
                        active_stats.skipped_protected += 1
                        continue

                    size_bytes, file_count, raw_mtime, completed = self._measure_directory(
                        fixed_path, cancel_event, active_stats
                    )
                    if not completed:
                        active_stats.cancelled = True
                        break

                    yielded_paths.add(fixed_abs)
                    item = self._build_item(
                        target_path=fixed_path,
                        rule=rule,
                        size_bytes=size_bytes,
                        file_count=file_count,
                        raw_mtime=raw_mtime,
                        guard=guard,
                        scan_root=root,
                        is_project_artifact=False,
                        display_name=f"{fixed_path.parent.name}/{fixed_path.name}",
                        parent_project="Global Cache",
                    )
                    if self._passes_filters(
                        item,
                        categories=categories,
                        min_size_bytes=min_size_bytes,
                        older_than_days=older_than_days,
                    ):
                        active_stats.matched_items += 1
                        active_stats.total_reclaimable_bytes += item.size_bytes
                        yield item

        active_stats.elapsed_seconds = time.perf_counter() - start_time

    def scan(
        self,
        scan_root: Path,
        *,
        cancel_event: threading.Event | None = None,
        on_item: Callable[[ScanItem], None] | None = None,
        stats: ScanStats | None = None,
        categories: set[ScanCategory] | None = None,
        min_size_bytes: int = 0,
        older_than_days: int = 0,
        include_fixed_caches: bool | None = None,
        include_ai: bool | None = None,
        include_system: bool | None = None,
    ) -> tuple[list[ScanItem], ScanStats]:
        """Run a synchronous scan and return (items, stats)."""
        active_stats = stats if stats is not None else ScanStats()
        items: list[ScanItem] = []
        for item in self.scan_iter(
            scan_root,
            cancel_event=cancel_event,
            stats=active_stats,
            categories=categories,
            min_size_bytes=min_size_bytes,
            older_than_days=older_than_days,
            include_fixed_caches=include_fixed_caches,
            include_ai=include_ai,
            include_system=include_system,
        ):
            items.append(item)
            if on_item is not None:
                on_item(item)
        return (items, active_stats)
