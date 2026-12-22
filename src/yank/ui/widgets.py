"""Reusable Textual widgets for Yank TUI."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

import psutil
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Grid, Horizontal, VerticalScroll
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Input, Static

from yank.cli import format_bytes
from yank.models import ActionType, ScanCategory, ScanItem

CATEGORY_PILLS: tuple[tuple[str, str, ScanCategory | None], ...] = (
    ("1", "[1] All", None),
    ("2", "[2] Web", ScanCategory.WEB_JS),
    ("3", "[3] Py", ScanCategory.PYTHON),
    ("4", "[4] C/Rust", ScanCategory.COMPILED),
    ("5", "[5] AI/ML", ScanCategory.AI_ML),
    ("6", "[6] Sys", ScanCategory.SYSTEM_CACHE),
    ("7", "[7] Docker", ScanCategory.CONTAINERS),
    ("8", "[8] Large", ScanCategory.LARGE_FILES),
)


def _find_existing_mount_probe(target: Path) -> Path:
    probe = Path(os.path.abspath(target))
    while not probe.exists():
        if probe.parent == probe:
            break
        probe = probe.parent
    return probe


def _read_disk_usage(target: Path) -> tuple[str, int, int, int]:
    probe = _find_existing_mount_probe(target)
    try:
        usage = psutil.disk_usage(str(probe))
        return (str(probe), usage.total, usage.used, usage.free)
    except OSError:
        usage_fb = shutil.disk_usage(probe)
        return (str(probe), usage_fb.total, usage_fb.used, usage_fb.free)


class DiskStatusHeader(Widget):
    """Top header displaying mount point usage and a live 2-segment reclaimable gauge."""

    def __init__(self, target_path: Path, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self._target_path = target_path
        self._reclaimable_bytes = 0
        self._marked_bytes = 0

    def compose(self) -> ComposeResult:
        yield Static(id="disk-header-text")
        yield Static(id="disk-bar-row")

    def on_mount(self) -> None:
        self.refresh_usage(self._reclaimable_bytes, self._marked_bytes)

    def set_target(self, target_path: Path) -> None:
        self._target_path = target_path
        self.refresh_usage(self._reclaimable_bytes, self._marked_bytes)

    def refresh_usage(self, reclaimable_bytes: int, marked_bytes: int) -> None:
        self._reclaimable_bytes = max(0, reclaimable_bytes)
        self._marked_bytes = max(0, marked_bytes)

        mount_str, total, used, free = _read_disk_usage(self._target_path)
        header_lbl = self.query_one("#disk-header-text", Static)
        bar_lbl = self.query_one("#disk-bar-row", Static)

        header_lbl.update(
            f"Yank | Target: {mount_str} | "
            f"Total: {format_bytes(total)} | Used: {format_bytes(used)} | "
            f"Free: {format_bytes(free)} | "
            f"Reclaimable: {format_bytes(self._reclaimable_bytes)} | "
            f"Selected: {format_bytes(self._marked_bytes)}"
        )

        bar_width = 48
        if total > 0:
            reclaim_seg = min(used, self._marked_bytes if self._marked_bytes > 0 else self._reclaimable_bytes)
            steady_used = max(0, used - reclaim_seg)
            steady_cells = round((steady_used / total) * bar_width)
            reclaim_cells = max(1 if reclaim_seg > 0 else 0, round((reclaim_seg / total) * bar_width))
            if steady_cells + reclaim_cells > bar_width:
                steady_cells = max(0, bar_width - reclaim_cells)
            free_cells = max(0, bar_width - steady_cells - reclaim_cells)
        else:
            steady_cells, reclaim_cells, free_cells = 0, 0, bar_width

        bar = Text("[")
        bar.append("█" * steady_cells, style="bold blue")
        bar.append("▓" * reclaim_cells, style="bold green")
        bar.append("░" * free_cells, style="dim")
        bar.append("]  ")
        bar.append("Used", style="blue")
        bar.append(" / ")
        bar.append("Reclaimable", style="green")
        bar.append(" / ")
        bar.append("Free", style="dim")
        bar_lbl.update(bar)


class FilterBar(Horizontal):
    """Search input and 1-8 clickable category filter pills."""

    @dataclass
    class SearchChanged(Message):
        query: str

    @dataclass
    class CategorySelected(Message):
        key: str
        category: ScanCategory | None

    def compose(self) -> ComposeResult:
        yield Input(placeholder="Filter items (/)...", id="search-input")
        with Horizontal(id="category-pills"):
            for idx, (key, label, _cat) in enumerate(CATEGORY_PILLS):
                classes = "cat-pill active-pill" if idx == 0 else "cat-pill"
                yield Button(label, id=f"pill-{key}", classes=classes)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "search-input":
            self.post_message(self.SearchChanged(event.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        if not btn_id.startswith("pill-"):
            return
        key = btn_id.removeprefix("pill-")
        self.set_active_pill(key)
        for pill_key, _label, cat in CATEGORY_PILLS:
            if pill_key == key:
                self.post_message(self.CategorySelected(key, cat))
                break

    def set_active_pill(self, active_key: str) -> None:
        for pill_key, _label, _cat in CATEGORY_PILLS:
            btn = self.query_one(f"#pill-{pill_key}", Button)
            if pill_key == active_key:
                btn.add_class("active-pill")
            else:
                btn.remove_class("active-pill")


class ItemInspector(VerticalScroll):
    """Side panel showing selected ScanItem metadata, warnings, and action buttons."""

    @dataclass
    class ActionRequested(Message):
        item_id: str
        action: ActionType

    def __init__(self, grace_period_days: int = 7, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self._grace_period_days = grace_period_days
        self._current_item: ScanItem | None = None

    def compose(self) -> ComposeResult:
        yield Static("Item Inspector", id="inspector-title")
        yield Static("Select an item to inspect details.", id="inspector-details")
        yield Static("", id="inspector-badges")
        yield Static("", id="inspector-command")
        with Grid(id="inspector-actions"):
            yield Button("Keep [c]", id="btn-keep", disabled=True)
            yield Button("Trash [t]", id="btn-trash", disabled=True)
            yield Button("Archive [a]", id="btn-archive", disabled=True)
            yield Button("Delete [d]", id="btn-delete", disabled=True)

    def on_mount(self) -> None:
        self.query_one("#inspector-command", Static).display = False

    def inspect_item(self, item: ScanItem | None) -> None:
        self._current_item = item
        details = self.query_one("#inspector-details", Static)
        badges = self.query_one("#inspector-badges", Static)
        cmd_box = self.query_one("#inspector-command", Static)
        btns = [
            self.query_one("#btn-keep", Button),
            self.query_one("#btn-trash", Button),
            self.query_one("#btn-archive", Button),
            self.query_one("#btn-delete", Button),
        ]

        if item is None:
            details.update("Select an item to inspect details.")
            badges.update("")
            cmd_box.display = False
            for btn in btns:
                btn.disabled = True
            return

        details.update(
            "\n".join(
                [
                    f"Name    : {item.name}",
                    f"Path    : {item.path}",
                    f"Category: {item.category.value}",
                    f"Project : {item.parent_project or '-'}",
                    f"Size    : {format_bytes(item.size_bytes)} ({item.size_bytes:,} B)",
                    f"Files   : {item.file_count}",
                    f"Modified: {item.last_modified.strftime('%Y-%m-%d %H:%M UTC')} ({item.age_days}d ago)",
                    f"Risk    : {item.risk.value.upper()}",
                    f"Action  : {item.action.value.upper()}",
                ]
            )
        )

        badge_lines: list[str] = []
        if item.is_git_dirty:
            badge_lines.append("[GIT DIRTY] Uncommitted Git changes in parent repo — Archive recommended")
        elif item.has_git:
            badge_lines.append("[GIT CLEAN] Parent repository has no uncommitted changes")
        if item.within_grace_period:
            badge_lines.append(
                f"[RECENT] Modified within {self._grace_period_days}-day grace period"
            )
        if item.read_only:
            badge_lines.append("[READ-ONLY] Requires manual/root command; direct mutation disabled")
        if item.warning_message:
            badge_lines.append(f"Note: {item.warning_message}")
        badges.update("\n".join(badge_lines))

        if item.cleanup_command:
            cmd_box.update(f"Command:\n{item.cleanup_command}")
            cmd_box.display = True
        else:
            cmd_box.display = False

        if item.read_only:
            for btn in btns:
                btn.disabled = True
        else:
            for btn in btns:
                btn.disabled = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._current_item is None or self._current_item.read_only:
            return
        mapping = {
            "btn-keep": ActionType.KEEP,
            "btn-trash": ActionType.TRASH,
            "btn-archive": ActionType.ARCHIVE,
            "btn-delete": ActionType.DELETE,
        }
        action = mapping.get(event.button.id or "")
        if action is not None:
            self.post_message(self.ActionRequested(self._current_item.item_id, action))


class StatusFooter(Widget):
    """Bottom summary bar showing planned Trash/Archive/Delete byte totals and key hints."""

    def compose(self) -> ComposeResult:
        yield Static("", id="footer-summary")
        yield Static(
            "[Space] Trash  [a] Archive  [d] Delete  [c] Keep  [b] Presets  [x] Execute  "
            "[/] Search  [1-8] Filter  [s] Sort  [T] Theme  [?] Help  [q] Quit",
            id="footer-hints",
        )

    def on_mount(self) -> None:
        self.update_totals(0, 0, 0, dry_run=False)

    def update_totals(
        self,
        trash_bytes: int,
        archive_bytes: int,
        delete_bytes: int,
        *,
        dry_run: bool,
    ) -> None:
        mode_tag = " [DRY-RUN]" if dry_run else ""
        self.query_one("#footer-summary", Static).update(
            f"Trash: {format_bytes(trash_bytes)} | "
            f"Archive: {format_bytes(archive_bytes)} | "
            f"Delete: {format_bytes(delete_bytes)} | "
            f"[x] Execute | [?] Help{mode_tag}"
        )
