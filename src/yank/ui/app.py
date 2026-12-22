"""Main Textual App controller for Yank."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import ClassVar

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.theme import Theme
from textual.widgets import DataTable, Input, Static
from textual.widgets.data_table import RowKey

from yank.actions import ActionEngine
from yank.cli import format_bytes
from yank.config import VALID_THEMES, load_config, save_config
from yank.models import (
    ActionType,
    AppConfig,
    BatchExecutionSummary,
    RiskLevel,
    ScanCategory,
    ScanItem,
    ScanStats,
)
from yank.safety import SafetyGuard
from yank.scanner import AsyncScanOrchestrator
from yank.ui.modals import BulkPresetModal, ExecuteModal, HelpModal
from yank.ui.widgets import (
    CATEGORY_PILLS,
    DiskStatusHeader,
    FilterBar,
    ItemInspector,
    StatusFooter,
)

SORT_MODES: tuple[tuple[str, str], ...] = (
    ("size_desc", "Size Desc"),
    ("age_desc", "Age Desc"),
    ("name_asc", "Name Asc"),
    ("category", "Category"),
)

YANK_THEMES: tuple[Theme, ...] = (
    Theme(
        name="tokyo-night",
        primary="#7aa2f7",
        secondary="#7dcfff",
        warning="#e0af68",
        error="#f7768e",
        success="#9ece6a",
        accent="#7aa2f7",
        foreground="#c0caf5",
        background="#1a1b26",
        surface="#24283b",
        panel="#24283b",
        dark=True,
        variables={
            "bg-base": "#1a1b26",
            "bg-surface": "#24283b",
            "border": "#414868",
            "text-primary": "#c0caf5",
            "text-muted": "#565f89",
            "accent-primary": "#7aa2f7",
            "action-trash": "#e0af68",
            "action-archive": "#7dcfff",
            "action-delete": "#f7768e",
            "reclaim-bar": "#9ece6a",
        },
    ),
    Theme(
        name="catppuccin-mocha",
        primary="#89b4fa",
        secondary="#94e2d5",
        warning="#f9e2af",
        error="#f38ba8",
        success="#a6e3a1",
        accent="#89b4fa",
        foreground="#cdd6f4",
        background="#1e1e2e",
        surface="#313244",
        panel="#313244",
        dark=True,
        variables={
            "bg-base": "#1e1e2e",
            "bg-surface": "#313244",
            "border": "#45475a",
            "text-primary": "#cdd6f4",
            "text-muted": "#a6adc8",
            "accent-primary": "#89b4fa",
            "action-trash": "#f9e2af",
            "action-archive": "#94e2d5",
            "action-delete": "#f38ba8",
            "reclaim-bar": "#a6e3a1",
        },
    ),
    Theme(
        name="nord",
        primary="#88c0d0",
        secondary="#81a1c1",
        warning="#ebcb8b",
        error="#bf616a",
        success="#a3be8c",
        accent="#88c0d0",
        foreground="#eceff4",
        background="#2e3440",
        surface="#3b4252",
        panel="#3b4252",
        dark=True,
        variables={
            "bg-base": "#2e3440",
            "bg-surface": "#3b4252",
            "border": "#4c566a",
            "text-primary": "#eceff4",
            "text-muted": "#d8dee9",
            "accent-primary": "#88c0d0",
            "action-trash": "#ebcb8b",
            "action-archive": "#81a1c1",
            "action-delete": "#bf616a",
            "reclaim-bar": "#a3be8c",
        },
    ),
    Theme(
        name="high-contrast",
        primary="#00ffff",
        secondary="#00ff00",
        warning="#ffff00",
        error="#ff3333",
        success="#00ff00",
        accent="#00ffff",
        foreground="#ffffff",
        background="#000000",
        surface="#111111",
        panel="#111111",
        dark=True,
        variables={
            "bg-base": "#000000",
            "bg-surface": "#111111",
            "border": "#ffffff",
            "text-primary": "#ffffff",
            "text-muted": "#cccccc",
            "accent-primary": "#00ffff",
            "action-trash": "#ffff00",
            "action-archive": "#00ff00",
            "action-delete": "#ff3333",
            "reclaim-bar": "#00ff00",
        },
    ),
)

_PILL_CATEGORY_MAP: dict[str, ScanCategory | None] = {
    key: cat for key, _label, cat in CATEGORY_PILLS
}


class YankApp(App[None]):
    """Interactive 60 FPS Textual TUI for Yank."""

    CSS_PATH = "styles.tcss"
    TITLE = "Yank"

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("g", "cursor_top", "Top", show=False),
        Binding("G", "cursor_bottom", "Bottom", show=False),
        Binding("space", "toggle_trash", "Trash"),
        Binding("t", "mark_trash", "Trash", show=False),
        Binding("a", "mark_archive", "Archive"),
        Binding("d", "mark_delete", "Delete"),
        Binding("c", "mark_keep", "Keep", show=False),
        Binding("slash", "focus_search", "Search"),
        Binding("1", "filter_1", "All", show=False),
        Binding("2", "filter_2", "Web", show=False),
        Binding("3", "filter_3", "Python", show=False),
        Binding("4", "filter_4", "Compiled", show=False),
        Binding("5", "filter_5", "AI/ML", show=False),
        Binding("6", "filter_6", "System", show=False),
        Binding("7", "filter_7", "Containers", show=False),
        Binding("8", "filter_8", "Large", show=False),
        Binding("s", "cycle_sort", "Sort"),
        Binding("b", "open_presets", "Bulk"),
        Binding("x", "open_execute", "Execute"),
        Binding("r", "rescan", "Rescan"),
        Binding("T", "cycle_theme", "Theme"),
        Binding("escape", "escape_action", "Cancel/Back", show=False),
        Binding("question_mark", "open_help", "Help"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        scan_root: Path | None = None,
        *,
        config: AppConfig | None = None,
        dry_run: bool = False,
        min_size_bytes: int = 0,
        older_than_days: int = 0,
        categories: set[ScanCategory] | None = None,
        home_dir: Path | None = None,
        config_path: Path | None = None,
        orchestrator: AsyncScanOrchestrator | None = None,
        action_engine: ActionEngine | None = None,
        auto_scan: bool = True,
    ) -> None:
        super().__init__()
        self.scan_root = scan_root or Path.cwd()
        self._config_path = config_path
        self.config = config or load_config(config_path)
        self._dry_run = dry_run
        self._min_size_bytes = min_size_bytes
        self._older_than_days = older_than_days
        self._initial_categories = categories
        self._home_dir = home_dir
        self._auto_scan = auto_scan

        self._orchestrator = orchestrator or AsyncScanOrchestrator(
            config=self.config,
            home_dir=home_dir,
        )
        self._action_engine = action_engine or ActionEngine(
            config=self.config,
            safety_guard=SafetyGuard(
                config=self.config,
                scan_root=self.scan_root,
                home_dir=home_dir,
            ),
        )

        self._items: list[ScanItem] = []
        self._items_by_id: dict[str, ScanItem] = {}
        self._stats = ScanStats()
        self._scanning = False
        self._cancel_event = threading.Event()
        self._search_query = ""
        self._active_category: ScanCategory | None = None
        self._sort_idx = 0

        for theme_obj in YANK_THEMES:
            self.register_theme(theme_obj)

    def compose(self) -> ComposeResult:
        yield DiskStatusHeader(self.scan_root, id="disk-header")
        yield FilterBar(id="filter-bar")
        with Horizontal(id="main-workspace"):
            with Vertical(id="table-pane"):
                yield Static("Ready.", id="scan-progress-bar")
                yield DataTable(id="items-table", cursor_type="row", zebra_stripes=True)
            yield ItemInspector(
                grace_period_days=self.config.grace_period_days,
                id="inspector-pane",
            )
        yield StatusFooter(id="status-footer")

    def on_mount(self) -> None:
        self._apply_theme(self.config.theme)
        table = self.query_one("#items-table", DataTable)
        table.add_column("Action", key="col_action", width=10)
        table.add_column("Category", key="col_category", width=12)
        table.add_column("Item / Project", key="col_item", width=27)
        table.add_column("Size", key="col_size", width=10)
        table.add_column("Age", key="col_age", width=5)
        table.add_column("Flags", key="col_flags", width=17)
        table.focus()

        if self._auto_scan:
            self._start_scan()

    def _apply_theme(self, theme_name: str) -> None:
        chosen = theme_name if theme_name in VALID_THEMES else VALID_THEMES[0]
        self.theme = chosen
        for candidate in VALID_THEMES:
            self.screen.remove_class(f"theme-{candidate}")
        self.screen.add_class(f"theme-{chosen}")

    def _start_scan(self) -> None:
        self._cancel_event.set()
        self._cancel_event = threading.Event()
        self._items.clear()
        self._items_by_id.clear()
        self._stats = ScanStats()
        self._scanning = True

        table = self.query_one("#items-table", DataTable)
        table.clear()
        self.query_one("#inspector-pane", ItemInspector).inspect_item(None)
        self.query_one("#scan-progress-bar", Static).update(
            f"Scanning {self.scan_root}... [Esc to stop]"
        )
        self._refresh_aggregates()
        self._scan_worker()

    @work(exclusive=True)
    async def _scan_worker(self) -> None:
        cancel = self._cancel_event
        stats = ScanStats()
        self._stats = stats
        progress_lbl = self.query_one("#scan-progress-bar", Static)

        try:
            async for item in self._orchestrator.scan_stream(
                self.scan_root,
                cancel_event=cancel,
                stats=stats,
                categories=self._initial_categories,
                min_size_bytes=self._min_size_bytes,
                older_than_days=self._older_than_days,
                include_system=self.config.include_system_caches,
                include_containers=self.config.include_containers,
                include_ai=self.config.include_ai_caches,
                include_large_files=self.config.include_large_files,
            ):
                if cancel.is_set():
                    break
                self._items.append(item)
                self._items_by_id[item.item_id] = item
                if self._matches_filters(item):
                    self._append_table_row(item)
                progress_lbl.update(
                    f"Scanning... {stats.scanned_dirs} dirs | "
                    f"Found {len(self._items)} items ({format_bytes(stats.total_reclaimable_bytes)}) "
                    "[Esc to stop]"
                )
                self._refresh_aggregates()
        except Exception as exc:  # noqa: BLE001 - surface scan error cleanly without crashing TUI
            self.notify(f"Scan error: {exc}", severity="error")
        finally:
            self._scanning = False
            if self.is_running and self.screen.is_mounted:
                self._rebuild_table()
                self._refresh_aggregates()
                sort_label = SORT_MODES[self._sort_idx][1]
                status_prefix = "Scan cancelled" if stats.cancelled else "Scan complete"
                progress_lbl.update(
                    f"{status_prefix}: {len(self._items)} items "
                    f"({format_bytes(stats.total_reclaimable_bytes)}) | "
                    f"Dirs: {stats.scanned_dirs} | Sort: {sort_label}"
                )

    def _matches_filters(self, item: ScanItem) -> bool:
        if self._active_category is not None and item.category != self._active_category:
            return False
        if self._search_query:
            needle = self._search_query.lower()
            haystack = (
                f"{item.name} {item.path} {item.parent_project} {item.category.value}"
            ).lower()
            if needle not in haystack:
                return False
        return True

    def _filtered_sorted_items(self) -> list[ScanItem]:
        filtered = [item for item in self._items if self._matches_filters(item)]
        mode = SORT_MODES[self._sort_idx][0]
        if mode == "size_desc":
            filtered.sort(key=lambda i: (-i.size_bytes, i.name.lower()))
        elif mode == "age_desc":
            filtered.sort(key=lambda i: (-i.age_days, -i.size_bytes))
        elif mode == "name_asc":
            filtered.sort(key=lambda i: (i.name.lower(), -i.size_bytes))
        elif mode == "category":
            filtered.sort(key=lambda i: (i.category.value, -i.size_bytes))
        return filtered

    @staticmethod
    def _format_action_cell(item: ScanItem) -> Text:
        if item.read_only:
            return Text("[INFO]", style="bold cyan")
        if item.action == ActionType.TRASH:
            return Text("[TRASH]", style="bold yellow")
        if item.action == ActionType.ARCHIVE:
            return Text("[ARCHIVE]", style="bold cyan")
        if item.action == ActionType.DELETE:
            return Text("[DELETE]", style="bold red")
        return Text("[KEEP]", style="dim")

    @staticmethod
    def _format_flags_cell(item: ScanItem) -> Text:
        text = Text()
        tokens: list[tuple[str, str]] = []
        if item.within_grace_period:
            tokens.append(("RECENT", "dim"))
        if item.is_git_dirty:
            tokens.append(("GIT-DIRTY", "bold red"))
        if item.read_only:
            tokens.append(("READ-ONLY", "cyan"))
        if item.category == ScanCategory.AI_ML:
            tokens.append(("AI", "magenta"))
        elif item.risk == RiskLevel.CAUTION and not item.is_git_dirty:
            tokens.append(("CAUTION", "yellow"))

        for idx, (label, style) in enumerate(tokens):
            if idx > 0:
                text.append(" ")
            text.append(label, style=style)
        return text

    def _row_cells(self, item: ScanItem) -> tuple[Text, Text, Text, Text, Text, Text]:
        dim = "dim" if item.within_grace_period else ""
        label = (
            f"{item.parent_project}/{item.name}"
            if item.parent_project and item.parent_project != item.name
            else item.name
        )
        return (
            self._format_action_cell(item),
            Text(item.category.value, style=dim or "cyan"),
            Text(label, style=dim),
            Text(format_bytes(item.size_bytes), style=dim or "green"),
            Text(f"{item.age_days}d", style=dim),
            self._format_flags_cell(item),
        )

    def _append_table_row(self, item: ScanItem) -> None:
        table = self.query_one("#items-table", DataTable)
        table.add_row(*self._row_cells(item), key=item.item_id)

    def _rebuild_table(self) -> None:
        table = self.query_one("#items-table", DataTable)
        current = self._selected_item()
        selected_id = current.item_id if current is not None else None

        table.clear()
        visible = self._filtered_sorted_items()
        for item in visible:
            self._append_table_row(item)

        if visible:
            target_row = 0
            if selected_id is not None:
                for idx, item in enumerate(visible):
                    if item.item_id == selected_id:
                        target_row = idx
                        break
            table.move_cursor(row=target_row)
            self.query_one("#inspector-pane", ItemInspector).inspect_item(visible[target_row])
        else:
            self.query_one("#inspector-pane", ItemInspector).inspect_item(None)

    def _selected_item(self) -> ScanItem | None:
        table = self.query_one("#items-table", DataTable)
        if table.row_count == 0:
            return None
        row_idx = table.cursor_row
        if row_idx < 0 or row_idx >= table.row_count:
            return None
        row_keys = list(table.rows.keys())
        if row_idx >= len(row_keys):
            return None
        key_val = row_keys[row_idx].value
        return self._items_by_id.get(str(key_val))

    def _refresh_aggregates(self) -> None:
        total_reclaimable = sum(i.size_bytes for i in self._items if not i.read_only)
        trash_bytes = sum(i.size_bytes for i in self._items if i.action == ActionType.TRASH)
        archive_bytes = sum(i.size_bytes for i in self._items if i.action == ActionType.ARCHIVE)
        delete_bytes = sum(i.size_bytes for i in self._items if i.action == ActionType.DELETE)
        marked_bytes = trash_bytes + archive_bytes + delete_bytes

        self.query_one("#disk-header", DiskStatusHeader).refresh_usage(
            total_reclaimable,
            marked_bytes,
        )
        self.query_one("#status-footer", StatusFooter).update_totals(
            trash_bytes,
            archive_bytes,
            delete_bytes,
            dry_run=self._dry_run,
        )

    def _set_item_action(self, item: ScanItem, new_action: ActionType) -> None:
        if item.read_only:
            self.notify(
                "Read-only item cannot be mutated directly; see cleanup command in Inspector.",
                severity="warning",
            )
            return

        item.action = new_action
        table = self.query_one("#items-table", DataTable)
        row_key = RowKey(item.item_id)
        if row_key in table.rows:
            table.update_cell(row_key, "col_action", self._format_action_cell(item))

        self.query_one("#inspector-pane", ItemInspector).inspect_item(item)
        self._refresh_aggregates()

        if new_action == ActionType.DELETE:
            self.notify(
                "Marked for PERMANENT DELETE — requires opt-in + typing DELETE at execution.",
                severity="warning",
            )

    # --- Event Handlers ---

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        item = self._items_by_id.get(str(event.row_key.value))
        self.query_one("#inspector-pane", ItemInspector).inspect_item(item)

    def on_filter_bar_search_changed(self, event: FilterBar.SearchChanged) -> None:
        self._search_query = event.query.strip()
        self._rebuild_table()

    def on_filter_bar_category_selected(self, event: FilterBar.CategorySelected) -> None:
        self._active_category = event.category
        self._rebuild_table()

    def on_item_inspector_action_requested(
        self, event: ItemInspector.ActionRequested
    ) -> None:
        item = self._items_by_id.get(event.item_id)
        if item is not None:
            self._set_item_action(item, event.action)

    # --- Navigation & Selection Actions ---

    def action_cursor_down(self) -> None:
        table = self.query_one("#items-table", DataTable)
        table.action_cursor_down()

    def action_cursor_up(self) -> None:
        table = self.query_one("#items-table", DataTable)
        table.action_cursor_up()

    def action_cursor_top(self) -> None:
        table = self.query_one("#items-table", DataTable)
        if table.row_count > 0:
            table.move_cursor(row=0)

    def action_cursor_bottom(self) -> None:
        table = self.query_one("#items-table", DataTable)
        if table.row_count > 0:
            table.move_cursor(row=table.row_count - 1)

    def action_toggle_trash(self) -> None:
        item = self._selected_item()
        if item is None:
            return
        next_action = (
            ActionType.KEEP if item.action == ActionType.TRASH else ActionType.TRASH
        )
        self._set_item_action(item, next_action)

    def action_mark_trash(self) -> None:
        item = self._selected_item()
        if item is not None:
            self._set_item_action(item, ActionType.TRASH)

    def action_mark_archive(self) -> None:
        item = self._selected_item()
        if item is not None:
            self._set_item_action(item, ActionType.ARCHIVE)

    def action_mark_delete(self) -> None:
        item = self._selected_item()
        if item is not None:
            self._set_item_action(item, ActionType.DELETE)

    def action_mark_keep(self) -> None:
        item = self._selected_item()
        if item is not None:
            self._set_item_action(item, ActionType.KEEP)

    def action_focus_search(self) -> None:
        self.query_one("#search-input", Input).focus()

    def _select_category_key(self, key: str) -> None:
        self._active_category = _PILL_CATEGORY_MAP.get(key)
        self.query_one("#filter-bar", FilterBar).set_active_pill(key)
        self._rebuild_table()

    def action_filter_1(self) -> None:
        self._select_category_key("1")

    def action_filter_2(self) -> None:
        self._select_category_key("2")

    def action_filter_3(self) -> None:
        self._select_category_key("3")

    def action_filter_4(self) -> None:
        self._select_category_key("4")

    def action_filter_5(self) -> None:
        self._select_category_key("5")

    def action_filter_6(self) -> None:
        self._select_category_key("6")

    def action_filter_7(self) -> None:
        self._select_category_key("7")

    def action_filter_8(self) -> None:
        self._select_category_key("8")

    def action_cycle_sort(self) -> None:
        self._sort_idx = (self._sort_idx + 1) % len(SORT_MODES)
        sort_label = SORT_MODES[self._sort_idx][1]
        self._rebuild_table()
        self.query_one("#scan-progress-bar", Static).update(
            f"Found {len(self._items)} items "
            f"({format_bytes(sum(i.size_bytes for i in self._items))}) | Sort: {sort_label}"
        )

    def action_open_presets(self) -> None:
        self.push_screen(BulkPresetModal(), callback=self._apply_preset)

    def _apply_preset(self, preset_id: str | None) -> None:
        if preset_id is None:
            return

        updated = 0
        for item in self._items:
            if item.read_only:
                continue
            if preset_id == "reset_keep":
                if item.action != ActionType.KEEP:
                    item.action = ActionType.KEEP
                    updated += 1
                continue

            if item.within_grace_period:
                continue

            if (preset_id == "archive_30d" and item.age_days > 30) or (
                preset_id == "archive_ai" and item.category == ScanCategory.AI_ML
            ):
                item.action = ActionType.ARCHIVE
                updated += 1
            elif (preset_id == "trash_90d" and item.age_days > 90) or (
                preset_id == "trash_nm_300m"
                and item.rule_id == "js_node_modules"
                and item.size_bytes > 300 * 1024 * 1024
            ):
                item.action = ActionType.TRASH
                updated += 1

        self._rebuild_table()
        self._refresh_aggregates()
        self.notify(f"Updated {updated} item(s) via preset '{preset_id}'.")

    def action_open_execute(self) -> None:
        self.push_screen(
            ExecuteModal(
                self._items,
                self.config,
                self._action_engine,
                dry_run=self._dry_run,
            ),
            callback=self._on_execute_finished,
        )

    def _on_execute_finished(self, summary: BatchExecutionSummary | None) -> None:
        if summary is None:
            return
        if not summary.dry_run:
            succeeded_paths = {res.path for res in summary.results if res.success}
            if succeeded_paths:
                self._items = [i for i in self._items if str(i.path) not in succeeded_paths]
                self._items_by_id = {i.item_id: i for i in self._items}
                self._rebuild_table()
                self._refresh_aggregates()

    def action_rescan(self) -> None:
        self._start_scan()

    def action_cycle_theme(self) -> None:
        current = self.config.theme if self.config.theme in VALID_THEMES else VALID_THEMES[0]
        next_idx = (VALID_THEMES.index(current) + 1) % len(VALID_THEMES)
        next_theme = VALID_THEMES[next_idx]
        self.config.theme = next_theme
        self._apply_theme(next_theme)
        try:
            save_config(self.config, self._config_path)
        except OSError as exc:
            self.notify(f"Theme applied (could not save config: {exc})", severity="warning")
        else:
            self.notify(f"Theme switched to '{next_theme}'.")

    def action_escape_action(self) -> None:
        if self._scanning:
            self._cancel_event.set()
            return
        search_inp = self.query_one("#search-input", Input)
        if search_inp.has_focus:
            if search_inp.value:
                search_inp.value = ""
            self.query_one("#items-table", DataTable).focus()

    def action_open_help(self) -> None:
        self.push_screen(HelpModal())
