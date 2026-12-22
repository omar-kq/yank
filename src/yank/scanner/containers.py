"""Graceful Docker & Podman container bloat scanner."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from yank.models import (
    ActionType,
    AppConfig,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
    ScanStats,
)
from yank.scanner.system import parse_human_size

WhichFn = Callable[[str], str | None]
RunFn = Callable[..., subprocess.CompletedProcess[str]]

_PAREN_PERCENT_RE = re.compile(r"\([^)]*\)")

_RESOURCE_SPEC: dict[str, tuple[str, str, str]] = {
    "images": ("Images (Dangling/Unused)", "images", "image prune -f"),
    "build cache": ("Build Cache", "build_cache", "builder prune -f"),
    "buildcache": ("Build Cache", "build_cache", "builder prune -f"),
    "local volumes": ("Unused Volumes", "volumes", "volume prune -f"),
    "volumes": ("Unused Volumes", "volumes", "volume prune -f"),
    "containers": ("Stopped Containers", "containers", "container prune -f"),
}


def _virtual_container_id(runtime: str, slug: str) -> str:
    return hashlib.sha256(f"container:{runtime}:{slug}".encode()).hexdigest()[:12]


def _parse_reclaimable_bytes(raw_reclaimable: Any) -> int:
    if isinstance(raw_reclaimable, (int, float)) and not isinstance(raw_reclaimable, bool):
        return max(0, int(raw_reclaimable))
    if not isinstance(raw_reclaimable, str):
        return 0
    cleaned = _PAREN_PERCENT_RE.sub("", raw_reclaimable).strip()
    return parse_human_size(cleaned)


def _parse_int_field(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return max(0, value)
    if isinstance(value, str):
        digits = value.strip()
        if digits.isdigit():
            return int(digits)
    return 0


def _parse_df_rows(stdout: str) -> list[dict[str, Any]]:
    stripped = stdout.strip()
    if not stripped:
        return []

    # 1. Standard JSON array or Podman object format
    if stripped.startswith(("[", "{")) and "\n" not in stripped:
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return []
        if isinstance(parsed, list):
            return [row for row in parsed if isinstance(row, dict)]
        if isinstance(parsed, dict):
            return _normalize_dict_payload(parsed)

    # 2. Multi-line JSON array/object OR NDJSON lines (`docker system df --format json`)
    try:
        parsed_multi = json.loads(stripped)
        if isinstance(parsed_multi, list):
            return [row for row in parsed_multi if isinstance(row, dict)]
        if isinstance(parsed_multi, dict):
            return _normalize_dict_payload(parsed_multi)
    except json.JSONDecodeError:
        pass

    ndjson_rows: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        item = line.strip()
        if not item:
            continue
        try:
            parsed_line = json.loads(item)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed_line, dict):
            ndjson_rows.append(parsed_line)
    return ndjson_rows


def _normalize_dict_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize either a single DF row dict or a Podman summary dict."""
    if "Type" in payload or "type" in payload:
        return [payload]

    rows: list[dict[str, Any]] = []
    # Podman `system df --format json` can return {"Images": [...], "Containers": [...], "Volumes": [...]}
    for section_key in ("Images", "Containers", "Volumes", "BuildCache"):
        section = payload.get(section_key)
        if not isinstance(section, list):
            continue
        reclaimable = 0
        count = 0
        for entry in section:
            if not isinstance(entry, dict):
                continue
            size_val = entry.get("Size", 0)
            if isinstance(size_val, int):
                reclaimable += max(0, size_val)
                count += 1
        if reclaimable > 0:
            rows.append(
                {
                    "Type": section_key,
                    "TotalCount": count,
                    "Reclaimable": reclaimable,
                }
            )
    return rows


class ContainerScanner:
    """Inspects Docker and Podman reclaimable storage, skipping cleanly when absent/stopped."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        which_fn: WhichFn | None = None,
        run_fn: RunFn | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self._which = which_fn or shutil.which
        self._run = run_fn or subprocess.run

    def _inspect_runtime(self, runtime: str) -> Iterator[ScanItem]:
        if self._which(runtime) is None:
            return
        try:
            proc = self._run(
                [runtime, "system", "df", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return

        if proc.returncode != 0 or not proc.stdout:
            return

        for row in _parse_df_rows(proc.stdout):
            raw_type = str(row.get("Type") or row.get("type") or "").strip().lower()
            spec = _RESOURCE_SPEC.get(raw_type)
            if spec is None:
                continue

            reclaimable_bytes = _parse_reclaimable_bytes(
                row.get("Reclaimable", row.get("reclaimable", 0))
            )
            if reclaimable_bytes <= 0:
                continue

            label, slug, prune_subcmd = spec
            count = _parse_int_field(row.get("TotalCount", row.get("total_count", 0)))
            cleanup_cmd = f"{runtime} {prune_subcmd}"

            yield ScanItem(
                item_id=_virtual_container_id(runtime, slug),
                path=Path(f"/{runtime}/{slug}"),
                name=f"{runtime.capitalize()} {label}",
                category=ScanCategory.CONTAINERS,
                rule_id=f"{runtime}_{slug}",
                kind=ItemKind.CONTAINER_RESOURCE,
                size_bytes=reclaimable_bytes,
                file_count=count,
                last_modified=datetime.now(timezone.utc),
                parent_project=runtime.capitalize(),
                within_grace_period=False,
                risk=RiskLevel.MODERATE,
                warning_message=f"Container resource — cleanup: '{cleanup_cmd}'",
                read_only=True,
                cleanup_command=cleanup_cmd,
                action=ActionType.KEEP,
            )

    def scan_iter(
        self,
        *,
        cancel_event: threading.Event | None = None,
        stats: ScanStats | None = None,
        min_size_bytes: int = 0,
    ) -> Iterator[ScanItem]:
        """Yield Docker and Podman reclaimable resource ScanItems without raising on stopped daemons."""
        if not self.config.include_containers:
            return

        for runtime in ("docker", "podman"):
            if cancel_event is not None and cancel_event.is_set():
                if stats is not None:
                    stats.cancelled = True
                return
            for item in self._inspect_runtime(runtime):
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
        """Collect all container bloat ScanItems synchronously."""
        return list(
            self.scan_iter(
                cancel_event=cancel_event,
                stats=stats,
                min_size_bytes=min_size_bytes,
            )
        )
