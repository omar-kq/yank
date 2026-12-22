"""Action executor: XDG Trash, double-gated permanent delete, archive batching, and dry-run."""

from __future__ import annotations

import os
import shutil
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from send2trash import send2trash

from yank.archive import NoticeCallback, ProgressCallback, archive_items
from yank.history import append_history_entries
from yank.models import (
    ActionResult,
    ActionType,
    AppConfig,
    ArchiveFormat,
    BatchExecutionSummary,
    ScanItem,
)
from yank.safety import SafetyGuard, SafetyViolationError, is_symlink_or_junction

PERMANENT_DELETE_CONFIRM_TOKEN = "DELETE"


class ActionEngine:
    """Executes KEEP, TRASH, ARCHIVE, and double-gated DELETE actions safely."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        safety_guard: SafetyGuard | None = None,
        history_log_path: Path | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self._safety_guard = safety_guard
        self._history_log_path = history_log_path

    def _default_staging_dir(self) -> Path:
        base = Path(os.path.expanduser(self.config.default_staging_dir))
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M")
        return base / stamp

    def execute(
        self,
        items: Sequence[ScanItem],
        staging_dir: Path | None = None,
        archive_format: ArchiveFormat | None = None,
        dry_run: bool = False,
        allow_permanent_delete: bool = False,
        confirm_permanent_delete_token: str | None = None,
        progress_cb: ProgressCallback | None = None,
        *,
        notice_cb: NoticeCallback | None = None,
    ) -> BatchExecutionSummary:
        """Execute planned actions for ScanItems with full safety checks and audit logging."""
        started_at = datetime.now(timezone.utc).isoformat()
        resolved_format = archive_format or ArchiveFormat(self.config.default_archive_format)
        resolved_staging = staging_dir or self._default_staging_dir()

        if self._safety_guard is not None:
            guard = (
                self._safety_guard
                if self._safety_guard.staging_dir == resolved_staging
                else SafetyGuard(
                    self.config,
                    scan_root=self._safety_guard.scan_root,
                    staging_dir=resolved_staging,
                    home_dir=self._safety_guard.home_dir,
                    ignore_matcher=self._safety_guard.ignore_matcher,
                )
            )
        else:
            guard = SafetyGuard(self.config, staging_dir=resolved_staging)

        actionable = [item for item in items if item.action != ActionType.KEEP]
        total = len(actionable)
        completed = 0

        trash_and_delete_results: list[ActionResult] = []
        archive_candidates: list[ScanItem] = []

        for item in actionable:
            if item.action == ActionType.ARCHIVE:
                archive_candidates.append(item)
                continue

            completed += 1
            if progress_cb is not None:
                progress_cb(completed, total, item.path)

            if item.read_only:
                trash_and_delete_results.append(
                    ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=item.action,
                        success=False,
                        dry_run=dry_run,
                        error="Item is read-only and cannot be modified directly.",
                    )
                )
                continue

            if item.action == ActionType.DELETE and (
                not allow_permanent_delete
                or confirm_permanent_delete_token != PERMANENT_DELETE_CONFIRM_TOKEN
            ):
                trash_and_delete_results.append(
                    ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=ActionType.DELETE,
                        success=False,
                        dry_run=dry_run,
                        error=(
                            "Permanent delete rejected: requires explicit opt-in "
                            "and confirmation token 'DELETE'."
                        ),
                    )
                )
                continue

            try:
                guard.validate_target(item.path)
            except SafetyViolationError as exc:
                trash_and_delete_results.append(
                    ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=item.action,
                        success=False,
                        dry_run=dry_run,
                        error=str(exc),
                    )
                )
                continue

            if not item.path.exists():
                trash_and_delete_results.append(
                    ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=item.action,
                        success=False,
                        dry_run=dry_run,
                        error=f"Target path no longer exists: '{item.path}'",
                    )
                )
                continue

            if dry_run:
                trash_and_delete_results.append(
                    ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=item.action,
                        success=True,
                        dry_run=True,
                        bytes_reclaimed=item.size_bytes,
                    )
                )
                continue

            if item.action == ActionType.TRASH:
                trash_and_delete_results.append(self._execute_trash(item))
            elif item.action == ActionType.DELETE:
                trash_and_delete_results.append(self._execute_delete(item))

        archive_results: list[ActionResult] = []
        manifest_json_path: Path | None = None
        manifest_txt_path: Path | None = None
        aborted_reason: str | None = None

        if archive_candidates:
            base_completed = completed

            def _archive_progress(idx: int, _sub_total: int, path: Path) -> None:
                if progress_cb is not None:
                    progress_cb(base_completed + idx, total, path)

            archive_results, manifest_json_path, manifest_txt_path = archive_items(
                archive_candidates,
                resolved_staging,
                archive_format=resolved_format,
                dry_run=dry_run,
                progress_cb=_archive_progress if progress_cb is not None else None,
                safety_guard=guard,
                notice_cb=notice_cb,
            )
            for res in archive_results:
                if not res.success and res.error and "Insufficient free space" in res.error:
                    aborted_reason = res.error
                    break

        all_results = trash_and_delete_results + archive_results
        if not dry_run and all_results:
            append_history_entries(all_results, log_path=self._history_log_path)

        succeeded_count = sum(1 for r in all_results if r.success)
        failed_count = sum(1 for r in all_results if not r.success)
        total_reclaimed = sum(r.bytes_reclaimed for r in all_results if r.success)

        return BatchExecutionSummary(
            dry_run=dry_run,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc).isoformat(),
            results=all_results,
            manifest_json_path=manifest_json_path,
            manifest_txt_path=manifest_txt_path,
            total_reclaimed_bytes=total_reclaimed,
            succeeded_count=succeeded_count,
            failed_count=failed_count,
            aborted_reason=aborted_reason,
        )

    @staticmethod
    def _execute_trash(item: ScanItem) -> ActionResult:
        try:
            send2trash(str(item.path))
        except Exception as exc:  # noqa: BLE001 - wrap TrashPermissionError / OSError without silent rmtree fallback
            return ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.TRASH,
                success=False,
                dry_run=False,
                error=(
                    f"Trash failed ({exc}). No permanent deletion fallback was performed; "
                    "try ARCHIVE mode or check filesystem trash permissions."
                ),
            )
        return ActionResult(
            item_id=item.item_id,
            path=str(item.path),
            action=ActionType.TRASH,
            success=True,
            dry_run=False,
            bytes_reclaimed=item.size_bytes,
        )

    @staticmethod
    def _execute_delete(item: ScanItem) -> ActionResult:
        try:
            if is_symlink_or_junction(item.path):
                raise SafetyViolationError(f"Refusing to delete symlink/junction '{item.path}'")
            if item.path.is_file():
                item.path.unlink()
            elif item.path.is_dir():
                shutil.rmtree(item.path)
            else:
                raise FileNotFoundError(f"Target path is neither file nor directory: '{item.path}'")
        except (OSError, SafetyViolationError) as exc:
            return ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.DELETE,
                success=False,
                dry_run=False,
                error=str(exc),
            )
        return ActionResult(
            item_id=item.item_id,
            path=str(item.path),
            action=ActionType.DELETE,
            success=True,
            dry_run=False,
            bytes_reclaimed=item.size_bytes,
        )


__all__ = [
    "PERMANENT_DELETE_CONFIRM_TOKEN",
    "ActionEngine",
]
