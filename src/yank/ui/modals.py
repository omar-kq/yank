"""Modal screens for bulk presets, execution review, permanent delete double-gate, and help."""

from __future__ import annotations

import os
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Input,
    Label,
    ProgressBar,
    RadioButton,
    RadioSet,
    Static,
    Switch,
)

from yank.actions import PERMANENT_DELETE_CONFIRM_TOKEN, ActionEngine
from yank.archive import is_zstd_available
from yank.cli import format_bytes
from yank.models import (
    ActionType,
    AppConfig,
    ArchiveFormat,
    BatchExecutionSummary,
    ScanItem,
)
from yank.safety import SafetyGuard

PRESET_DEFINITIONS: tuple[tuple[str, str], ...] = (
    ("archive_30d", "Mark all items older than 30 days as ARCHIVE"),
    ("trash_90d", "Mark all items older than 90 days as TRASH"),
    ("trash_nm_300m", "Mark all node_modules > 300 MB as TRASH"),
    ("archive_ai", "Mark all AI/ML caches as ARCHIVE"),
    ("reset_keep", "Reset all selections to KEEP"),
)


class BulkPresetModal(ModalScreen[str | None]):
    """Modal presenting safe bulk-selection presets respecting grace period and read-only rules."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static("Bulk Selection Presets", classes="modal-title")
            yield Static(
                "Note: Items within the grace period (RECENT) and read-only items "
                "are skipped automatically.",
                id="preset-note",
            )
            for preset_id, label in PRESET_DEFINITIONS:
                yield Button(label, id=f"preset-{preset_id}", classes="preset-btn")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="btn-cancel-preset")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        if btn_id == "btn-cancel-preset":
            self.dismiss(None)
            return
        if btn_id.startswith("preset-"):
            self.dismiss(btn_id.removeprefix("preset-"))

    def action_cancel(self) -> None:
        self.dismiss(None)


class PermanentDeleteConfirmModal(ModalScreen[bool]):
    """Typed confirmation gate required before permanent deletion (rm -rf equivalent)."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel"),
    ]

    def __init__(self, delete_count: int, delete_bytes: int) -> None:
        super().__init__()
        self._delete_count = delete_count
        self._delete_bytes = delete_bytes

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card-danger"):
            yield Static("PERMANENT DELETE CONFIRMATION", classes="modal-title-danger")
            yield Static(
                f"WARNING: {self._delete_count} item(s) ({format_bytes(self._delete_bytes)}) "
                "will be PERMANENTLY DESTROYED (unrecoverable, bypasses XDG Trash).\n\n"
                f"Type {PERMANENT_DELETE_CONFIRM_TOKEN} below to confirm:",
                id="delete-confirm-warning",
            )
            yield Input(
                placeholder=f"Type {PERMANENT_DELETE_CONFIRM_TOKEN} to confirm",
                id="delete-confirm-input",
            )
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="btn-cancel-delete")
                yield Button(
                    "Confirm Permanent Delete",
                    id="btn-confirm-delete",
                    variant="error",
                    disabled=True,
                )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "delete-confirm-input":
            confirm_btn = self.query_one("#btn-confirm-delete", Button)
            confirm_btn.disabled = event.value != PERMANENT_DELETE_CONFIRM_TOKEN

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-confirm-delete":
            inp = self.query_one("#delete-confirm-input", Input)
            if inp.value == PERMANENT_DELETE_CONFIRM_TOKEN:
                self.dismiss(True)
                return
        if event.button.id == "btn-cancel-delete":
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


class ExecuteModal(ModalScreen[BatchExecutionSummary | None]):
    """Execution review modal with staging input, space check, format selector, and runner."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close_modal", "Close"),
    ]

    def __init__(
        self,
        items: Sequence[ScanItem],
        config: AppConfig,
        action_engine: ActionEngine,
        *,
        dry_run: bool = False,
    ) -> None:
        super().__init__()
        self._items = list(items)
        self._config = config
        self._action_engine = action_engine
        self._initial_dry_run = dry_run
        self._summary: BatchExecutionSummary | None = None
        self._is_executing = False

        self._trash_items = [i for i in self._items if i.action == ActionType.TRASH]
        self._archive_items = [i for i in self._items if i.action == ActionType.ARCHIVE]
        self._delete_items = [i for i in self._items if i.action == ActionType.DELETE]

        self._trash_bytes = sum(i.size_bytes for i in self._trash_items)
        self._archive_bytes = sum(i.size_bytes for i in self._archive_items)
        self._delete_bytes = sum(i.size_bytes for i in self._delete_items)

        base_staging = Path(os.path.expanduser(config.default_staging_dir))
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M")
        self._default_staging = str(base_staging / stamp)

    def compose(self) -> ComposeResult:
        zstd_ok = is_zstd_available()
        zst_label = (
            ".tar.zst (Fast Compressed)"
            if zstd_ok
            else ".tar.zst (zstandard missing — falls back to .tar.gz)"
        )
        default_fmt = self._config.default_archive_format

        with VerticalScroll(classes="modal-card"):
            yield Static("Review & Execute Planned Actions", classes="modal-title")
            yield Static(
                "\n".join(
                    [
                        f"TRASH   : {len(self._trash_items)} item(s) — {format_bytes(self._trash_bytes)}",
                        f"ARCHIVE : {len(self._archive_items)} item(s) — {format_bytes(self._archive_bytes)}",
                        f"DELETE  : {len(self._delete_items)} item(s) — {format_bytes(self._delete_bytes)}",
                    ]
                ),
                id="exec-breakdown",
            )

            yield Label("Staging Destination (for ARCHIVE):", classes="modal-row")
            yield Input(value=self._default_staging, id="staging-input")
            yield Static("", id="space-status")

            yield Label("Archive Format:", classes="modal-row")
            with RadioSet(id="archive-format-radio"):
                yield RadioButton(
                    "Mirror (Fastest)",
                    id="fmt-mirror",
                    value=(default_fmt == ArchiveFormat.MIRROR.value),
                )
                yield RadioButton(
                    zst_label,
                    id="fmt-tar-zst",
                    value=(default_fmt == ArchiveFormat.TAR_ZST.value),
                )
                yield RadioButton(
                    ".tar.gz (Portable)",
                    id="fmt-tar-gz",
                    value=(default_fmt == ArchiveFormat.TAR_GZ.value),
                )

            with Horizontal(classes="modal-row"):
                yield Switch(value=self._initial_dry_run, id="dry-run-switch")
                yield Label(" Dry-Run Simulation (zero disk writes)")

            if self._delete_items:
                with Horizontal(classes="modal-row", id="perm-delete-row"):
                    yield Switch(
                        value=self._config.allow_permanent_delete,
                        id="perm-delete-switch",
                    )
                    yield Label(" Allow Permanent Delete (requires typing DELETE)")

            yield ProgressBar(total=max(1, self._actionable_count()), id="exec-progress")
            yield Static("Ready.", id="exec-status")

            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="btn-close-execute")
                yield Button(
                    "Run Actions",
                    id="btn-run-execute",
                    variant="primary",
                    disabled=(self._actionable_count() == 0),
                )

    def _actionable_count(self) -> int:
        return len(self._trash_items) + len(self._archive_items) + len(self._delete_items)

    def on_mount(self) -> None:
        self._refresh_space_status()

    def _selected_format(self) -> ArchiveFormat:
        radio = self.query_one("#archive-format-radio", RadioSet)
        pressed_id = radio.pressed_button.id if radio.pressed_button else "fmt-mirror"
        if pressed_id == "fmt-tar-zst":
            return ArchiveFormat.TAR_ZST
        if pressed_id == "fmt-tar-gz":
            return ArchiveFormat.TAR_GZ
        return ArchiveFormat.MIRROR

    def _refresh_space_status(self) -> None:
        status_lbl = self.query_one("#space-status", Static)
        run_btn = self.query_one("#btn-run-execute", Button)

        if not self._archive_items:
            status_lbl.update("No items marked for ARCHIVE.")
            status_lbl.remove_class("space-bad")
            status_lbl.add_class("space-ok")
            if not self._is_executing:
                run_btn.disabled = self._actionable_count() == 0
            return

        dest_raw = self.query_one("#staging-input", Input).value.strip()
        if not dest_raw:
            status_lbl.update("Enter a valid staging destination.")
            status_lbl.remove_class("space-ok")
            status_lbl.add_class("space-bad")
            run_btn.disabled = True
            return

        dest_path = Path(os.path.expanduser(dest_raw))
        try:
            ok, needed, available = SafetyGuard.check_free_space(
                dest_path,
                self._archive_bytes,
                self._selected_format(),
            )
        except OSError as exc:
            status_lbl.update(f"Cannot inspect destination drive: {exc}")
            status_lbl.remove_class("space-ok")
            status_lbl.add_class("space-bad")
            run_btn.disabled = True
            return

        if ok:
            status_lbl.update(
                f"Available: {format_bytes(available)} "
                f"(Need {format_bytes(needed)}) — OK"
            )
            status_lbl.remove_class("space-bad")
            status_lbl.add_class("space-ok")
            if not self._is_executing:
                run_btn.disabled = False
        else:
            status_lbl.update(
                f"Insufficient Space: need {format_bytes(needed)}, "
                f"available {format_bytes(available)}"
            )
            status_lbl.remove_class("space-ok")
            status_lbl.add_class("space-bad")
            run_btn.disabled = True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "staging-input":
            self._refresh_space_status()

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "archive-format-radio":
            self._refresh_space_status()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-execute":
            if not self._is_executing:
                self.dismiss(self._summary)
            return

        if event.button.id == "btn-run-execute" and not self._is_executing:
            self._start_execution_flow()

    def _start_execution_flow(self) -> None:
        perm_opted = False
        if self._delete_items:
            perm_opted = self.query_one("#perm-delete-switch", Switch).value

        if self._delete_items and perm_opted:
            self.app.push_screen(
                PermanentDeleteConfirmModal(len(self._delete_items), self._delete_bytes),
                callback=self._on_delete_confirmed,
            )
            return

        self._launch_worker(allow_perm=False, confirm_token=None)

    def _on_delete_confirmed(self, confirmed: bool | None) -> None:
        if confirmed:
            self._launch_worker(
                allow_perm=True,
                confirm_token=PERMANENT_DELETE_CONFIRM_TOKEN,
            )
        else:
            self.query_one("#exec-status", Static).update(
                "Permanent deletion cancelled; no actions executed."
            )

    def _launch_worker(self, *, allow_perm: bool, confirm_token: str | None) -> None:
        self._is_executing = True
        self.query_one("#btn-run-execute", Button).disabled = True
        self.query_one("#btn-close-execute", Button).disabled = True
        self.query_one("#exec-status", Static).update("Executing actions...")

        staging_raw = self.query_one("#staging-input", Input).value.strip()
        staging_path = Path(os.path.expanduser(staging_raw))
        fmt = self._selected_format()
        dry_run = self.query_one("#dry-run-switch", Switch).value

        self._run_actions_worker(
            staging_path=staging_path,
            archive_format=fmt,
            dry_run=dry_run,
            allow_perm=allow_perm,
            confirm_token=confirm_token,
        )

    @work(thread=True, exclusive=True)
    def _run_actions_worker(
        self,
        *,
        staging_path: Path,
        archive_format: ArchiveFormat,
        dry_run: bool,
        allow_perm: bool,
        confirm_token: str | None,
    ) -> None:
        def _progress(completed: int, total: int, current_path: Path) -> None:
            self.app.call_from_thread(self._update_progress, completed, total, current_path)

        summary = self._action_engine.execute(
            self._items,
            staging_dir=staging_path,
            archive_format=archive_format,
            dry_run=dry_run,
            allow_permanent_delete=allow_perm,
            confirm_permanent_delete_token=confirm_token,
            progress_cb=_progress,
        )
        self.app.call_from_thread(self._on_execution_complete, summary)

    def _update_progress(self, completed: int, total: int, current_path: Path) -> None:
        bar = self.query_one("#exec-progress", ProgressBar)
        bar.update(total=max(1, total), progress=completed)
        self.query_one("#exec-status", Static).update(
            f"[{completed}/{total}] {current_path}"
        )

    def _on_execution_complete(self, summary: BatchExecutionSummary) -> None:
        self._is_executing = False
        self._summary = summary
        close_btn = self.query_one("#btn-close-execute", Button)
        close_btn.label = "Done"
        close_btn.disabled = False

        bar = self.query_one("#exec-progress", ProgressBar)
        total = max(1, summary.succeeded_count + summary.failed_count)
        bar.update(total=total, progress=total)

        mode_label = "Dry-Run Complete" if summary.dry_run else "Execution Complete"
        lines = [
            (
                f"{mode_label}: {summary.succeeded_count} succeeded, "
                f"{summary.failed_count} failed | "
                f"Reclaimed: {format_bytes(summary.total_reclaimed_bytes)}"
            )
        ]
        if summary.manifest_json_path:
            lines.append(f"Manifest: {summary.manifest_json_path}")
        if summary.aborted_reason:
            lines.append(f"Aborted: {summary.aborted_reason}")
        else:
            errors = [r.error for r in summary.results if not r.success and r.error]
            if errors:
                lines.append(f"First error: {errors[0]}")

        self.query_one("#exec-status", Static).update("\n".join(lines))

    def action_close_modal(self) -> None:
        if not self._is_executing:
            self.dismiss(self._summary)


_HELP_TEXT = """Navigation & Selection:
  j / Down, k / Up   Move cursor down / up
  g / G              Jump to top / bottom
  Space              Toggle KEEP <-> TRASH (default safe action)
  t / a / d / c      Mark TRASH / ARCHIVE / DELETE / KEEP
  b                  Open Bulk Selection Presets
  x                  Review & Execute planned actions

Filtering, Sorting & Views:
  /                  Focus search filter (Esc clears)
  1 - 8              Quick category tabs
  s                  Cycle sort (Size / Age / Name / Category)
  r                  Re-scan target directory
  T (Shift+T)        Cycle theme & persist to config.toml
  Esc                Cancel active scan or close modal
  ? / q              Help / Quit

Safety Badges:
  RECENT             Within grace period (skipped by bulk presets)
  GIT-DIRTY          Uncommitted changes in parent Git repository
  READ-ONLY          System/container resource (copyable command only)"""


class HelpModal(ModalScreen[None]):
    """Keybindings and safety legend modal."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close", "Close"),
        Binding("question_mark", "close", "Close"),
        Binding("q", "close", "Close"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static("Yank Keybindings & Safety Guide", classes="modal-title")
            yield Static(_HELP_TEXT, id="help-body")
            with Horizontal(classes="modal-buttons"):
                yield Button("Close", id="btn-close-help", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-help":
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
