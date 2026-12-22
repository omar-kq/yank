"""Unified async scanner orchestrator and scanner plugin exports."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

from yank.models import AppConfig, ScanCategory, ScanItem, ScanRule, ScanStats
from yank.safety import SafetyGuard
from yank.scanner.containers import ContainerScanner
from yank.scanner.filesystem import FilesystemScanner
from yank.scanner.large_files import LargeFileScanner
from yank.scanner.rules import DEFAULT_RULES, build_custom_rules, get_all_rules
from yank.scanner.system import SystemScanner

_SENTINEL = object()

_FILESYSTEM_CATEGORIES: frozenset[ScanCategory] = frozenset(
    {
        ScanCategory.WEB_JS,
        ScanCategory.PYTHON,
        ScanCategory.COMPILED,
        ScanCategory.AI_ML,
        ScanCategory.SYSTEM_CACHE,
        ScanCategory.CUSTOM,
    }
)


class AsyncScanOrchestrator:
    """Coordinates non-blocking background scanner workers and streams ScanItems."""

    def __init__(
        self,
        config: AppConfig | None = None,
        rules: Sequence[ScanRule] | None = None,
        *,
        home_dir: Path | None = None,
        safety_guard: SafetyGuard | None = None,
        global_ignore_path: Path | None = None,
        system_scanner: SystemScanner | None = None,
        container_scanner: ContainerScanner | None = None,
        large_file_scanner: LargeFileScanner | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self.filesystem_scanner = FilesystemScanner(
            config=self.config,
            rules=rules,
            home_dir=home_dir,
            safety_guard=safety_guard,
            global_ignore_path=global_ignore_path,
        )
        self.system_scanner = system_scanner or SystemScanner(config=self.config)
        self.container_scanner = container_scanner or ContainerScanner(config=self.config)
        self.large_file_scanner = large_file_scanner or LargeFileScanner(
            config=self.config,
            home_dir=home_dir,
            safety_guard=safety_guard,
            global_ignore_path=global_ignore_path,
        )

    async def scan_stream(
        self,
        scan_root: Path,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        categories: set[ScanCategory] | None = None,
        min_size_bytes: int = 0,
        older_than_days: int = 0,
        include_fixed_caches: bool | None = None,
        include_system: bool | None = None,
        include_containers: bool | None = None,
        include_ai: bool | None = None,
        include_large_files: bool | None = None,
        large_file_min_bytes: int | None = None,
    ) -> AsyncIterator[ScanItem]:
        """Stream ScanItems asynchronously from background scanner workers."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[object] = asyncio.Queue()
        active_cancel = cancel_event or threading.Event()
        active_stats = stats if stats is not None else ScanStats()

        eff_system = (
            self.config.include_system_caches if include_system is None else include_system
        )
        eff_containers = (
            self.config.include_containers
            if include_containers is None
            else include_containers
        )
        eff_ai = self.config.include_ai_caches if include_ai is None else include_ai
        eff_large = (
            self.config.include_large_files
            if include_large_files is None
            else include_large_files
        )
        if categories is not None and ScanCategory.LARGE_FILES in categories and include_large_files is None:
            eff_large = True

        run_fs = categories is None or bool(categories & _FILESYSTEM_CATEGORIES)
        run_large = eff_large and (categories is None or ScanCategory.LARGE_FILES in categories)
        run_system = eff_system and (categories is None or ScanCategory.SYSTEM_CACHE in categories)
        run_containers = eff_containers and (
            categories is None or ScanCategory.CONTAINERS in categories
        )

        effective_large_min = (
            large_file_min_bytes
            if large_file_min_bytes is not None
            else max(min_size_bytes, self.config.large_file_min_mb * 1024 * 1024)
        )

        def _worker() -> None:
            start_time = time.perf_counter()
            try:
                if run_fs and not active_cancel.is_set():
                    for item in self.filesystem_scanner.scan_iter(
                        scan_root,
                        cancel_event=active_cancel,
                        stats=active_stats,
                        categories=categories,
                        min_size_bytes=min_size_bytes,
                        older_than_days=older_than_days,
                        include_fixed_caches=include_fixed_caches,
                        include_ai=eff_ai,
                        include_system=eff_system,
                    ):
                        loop.call_soon_threadsafe(queue.put_nowait, item)

                if run_large and not active_cancel.is_set():
                    for item in self.large_file_scanner.scan_iter(
                        scan_root,
                        min_size_bytes=effective_large_min,
                        older_than_days=older_than_days,
                        cancel_event=active_cancel,
                        stats=active_stats,
                    ):
                        loop.call_soon_threadsafe(queue.put_nowait, item)

                if run_system and not active_cancel.is_set():
                    for item in self.system_scanner.scan_iter(
                        cancel_event=active_cancel,
                        stats=active_stats,
                        min_size_bytes=min_size_bytes,
                    ):
                        if older_than_days > 0 and item.age_days < older_than_days:
                            continue
                        loop.call_soon_threadsafe(queue.put_nowait, item)

                if run_containers and not active_cancel.is_set():
                    for item in self.container_scanner.scan_iter(
                        cancel_event=active_cancel,
                        stats=active_stats,
                        min_size_bytes=min_size_bytes,
                    ):
                        if older_than_days > 0 and item.age_days < older_than_days:
                            continue
                        loop.call_soon_threadsafe(queue.put_nowait, item)
            except Exception as exc:  # noqa: BLE001 - forward worker exceptions to async consumer
                loop.call_soon_threadsafe(queue.put_nowait, exc)
            finally:
                active_stats.elapsed_seconds = time.perf_counter() - start_time
                loop.call_soon_threadsafe(queue.put_nowait, _SENTINEL)

        thread = threading.Thread(target=_worker, name="yank-scanner", daemon=True)
        thread.start()

        try:
            while True:
                payload = await queue.get()
                if payload is _SENTINEL:
                    break
                if isinstance(payload, BaseException):
                    raise payload
                assert isinstance(payload, ScanItem)
                yield payload
        finally:
            active_cancel.set()
            await asyncio.to_thread(thread.join)

    async def scan_all(
        self,
        scan_root: Path,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        categories: set[ScanCategory] | None = None,
        min_size_bytes: int = 0,
        older_than_days: int = 0,
        include_fixed_caches: bool | None = None,
        include_system: bool | None = None,
        include_containers: bool | None = None,
        include_ai: bool | None = None,
        include_large_files: bool | None = None,
        large_file_min_bytes: int | None = None,
    ) -> tuple[list[ScanItem], ScanStats]:
        """Run an async scan to completion and return (items, stats)."""
        active_stats = stats if stats is not None else ScanStats()
        items: list[ScanItem] = []
        async for item in self.scan_stream(
            scan_root,
            cancel_event=cancel_event,
            stats=active_stats,
            categories=categories,
            min_size_bytes=min_size_bytes,
            older_than_days=older_than_days,
            include_fixed_caches=include_fixed_caches,
            include_system=include_system,
            include_containers=include_containers,
            include_ai=include_ai,
            include_large_files=include_large_files,
            large_file_min_bytes=large_file_min_bytes,
        ):
            items.append(item)
        return (items, active_stats)


__all__ = [
    "DEFAULT_RULES",
    "AsyncScanOrchestrator",
    "ContainerScanner",
    "FilesystemScanner",
    "LargeFileScanner",
    "SystemScanner",
    "build_custom_rules",
    "get_all_rules",
]
