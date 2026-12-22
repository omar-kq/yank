"""Append-only JSON-lines audit logger for Yank actions."""

from __future__ import annotations

import json
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from yank.config import get_history_log_path
from yank.models import ActionResult

_HISTORY_LOCK = threading.Lock()


def action_result_to_record(result: ActionResult) -> dict[str, Any]:
    """Convert an ActionResult into a JSON-serializable audit record."""
    return {
        "timestamp": result.timestamp,
        "item_id": result.item_id,
        "path": result.path,
        "action": result.action.value,
        "success": result.success,
        "dry_run": result.dry_run,
        "bytes_reclaimed": result.bytes_reclaimed,
        "destination": result.destination,
        "sha256": result.sha256,
        "error": result.error,
    }


def append_history_entries(
    results: Sequence[ActionResult],
    *,
    log_path: Path | None = None,
) -> Path | None:
    """Append non-dry-run ActionResult records to history.log in JSON-lines format."""
    live_results = [r for r in results if not r.dry_run]
    if not live_results:
        return None

    target = log_path or get_history_log_path()
    lines = [
        json.dumps(action_result_to_record(result), ensure_ascii=False) + "\n"
        for result in live_results
    ]

    with _HISTORY_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8", newline="\n") as handle:
            handle.writelines(lines)
            handle.flush()

    return target


def read_history(
    limit: int | None = None,
    *,
    log_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Read audit history entries, ordered most-recent-first."""
    if limit is not None and limit <= 0:
        return []

    target = log_path or get_history_log_path()
    if not target.is_file():
        return []

    records: list[dict[str, Any]] = []
    with _HISTORY_LOCK:
        raw_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)

    records.reverse()
    if limit is not None:
        return records[:limit]
    return records
