"""Headless Textual Pilot tests for Yank TUI."""

from __future__ import annotations

import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from textual.widgets import Button, DataTable, Input, RadioSet, Static, Switch

from yank.actions import ActionEngine
from yank.config import load_config
from yank.models import (
    ActionType,
    AppConfig,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
)
from yank.safety import SafetyGuard
from yank.scanner import AsyncScanOrchestrator, ContainerScanner, SystemScanner
from yank.ui.app import YankApp
from yank.ui.modals import (
    BulkPresetModal,
    ExecuteModal,
    HelpModal,
    PermanentDeleteConfirmModal,
)
from yank.ui.widgets import DiskStatusHeader, ItemInspector, StatusFooter


def _build_isolated_app(
    scan_root: Path,
    tmp_xdg: dict[str, Path],
    *,
    dry_run: bool = True,
    with_readonly_system: bool = False,
) -> YankApp:
    cfg_path = tmp_xdg["config_home"] / "yank" / "config.toml"
    cfg = AppConfig(
        default_staging_dir=str(scan_root.parent / "staging"),
        grace_period_days=7,
        include_system_caches=with_readonly_system,
        include_containers=False,
        include_ai_caches=False,
        include_large_files=False,
    )
    sys_scanner = SystemScanner(
        cfg,
        os_release_path=scan_root.parent / "missing-os-rel",
        which_fn=(
            (lambda cmd: "/usr/bin/journalctl" if cmd == "journalctl" else None)
            if with_readonly_system
            else (lambda _cmd: None)
        ),
        run_fn=(
            (
                lambda cmd, **kw: subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="Journals take up 50.0M in the file system.",
                    stderr="",
                )
            )
            if with_readonly_system
            else None
        ),
        is_root=False,
    )
    ctr_scanner = ContainerScanner(cfg, which_fn=lambda _cmd: None)
    orchestrator = AsyncScanOrchestrator(
        config=cfg,
        home_dir=tmp_xdg["home"],
        system_scanner=sys_scanner,
        container_scanner=ctr_scanner,
    )
    engine = ActionEngine(
        config=cfg,
        safety_guard=SafetyGuard(config=cfg, scan_root=scan_root, home_dir=tmp_xdg["home"]),
        history_log_path=tmp_xdg["data_home"] / "yank" / "history.log",
    )
    return YankApp(
        scan_root=scan_root,
        config=cfg,
        dry_run=dry_run,
        home_dir=tmp_xdg["home"],
        config_path=cfg_path,
        orchestrator=orchestrator,
        action_engine=engine,
    )


@pytest.mark.asyncio
async def test_tui_streaming_navigation_selection_and_readonly_guard(
    fake_dev_workspace: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    app = _build_isolated_app(
        fake_dev_workspace,
        tmp_xdg,
        dry_run=True,
        with_readonly_system=True,
    )

    async with app.run_test(size=(130, 40)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        table = app.query_one("#items-table", DataTable)
        assert table.row_count >= 8
        assert all(item.action == ActionType.KEEP for item in app._items)

        # Navigate and toggle first non-read-only item via Space (must default to TRASH, not DELETE)
        await pilot.press("g")
        await pilot.pause()
        selected = app._selected_item()
        assert selected is not None

        if selected.read_only:
            # Verify read-only item refuses mutation, then move to next row
            await pilot.press("space")
            await pilot.pause()
            assert selected.action == ActionType.KEEP
            await pilot.press("j")
            await pilot.pause()
            selected = app._selected_item()
            assert selected is not None and not selected.read_only

        await pilot.press("space")
        await pilot.pause()
        assert selected.action == ActionType.TRASH

        footer_text = str(app.query_one("#footer-summary", Static).render())
        assert "Trash:" in footer_text
        assert "0 B |" not in footer_text.split("Trash:")[1].split("|")[0]

        # Test a (ARCHIVE), d (DELETE), c (KEEP)
        await pilot.press("a")
        await pilot.pause()
        assert selected.action == ActionType.ARCHIVE

        await pilot.press("d")
        await pilot.pause()
        assert selected.action == ActionType.DELETE

        await pilot.press("c")
        await pilot.pause()
        assert selected.action == ActionType.KEEP

        # Verify read-only item at bottom/somewhere in list cannot be mutated
        ro_items = [i for i in app._items if i.read_only]
        assert len(ro_items) == 1
        app._set_item_action(ro_items[0], ActionType.TRASH)
        assert ro_items[0].action == ActionType.KEEP

        # Inspector command box shows cleanup command when read-only item is inspected
        inspector = app.query_one("#inspector-pane", ItemInspector)
        inspector.inspect_item(ro_items[0])
        await pilot.pause()
        assert app.query_one("#inspector-command", Static).display is True

        # Clicking Inspector Trash button on mutable item marks TRASH
        inspector.inspect_item(selected)
        await pilot.pause()
        await pilot.click("#btn-trash")
        await pilot.pause()
        assert selected.action == ActionType.TRASH

        # DiskStatusHeader displays live target & reclaimable text
        header_txt = str(app.query_one("#disk-header-text", Static).render())
        assert "Reclaimable:" in header_txt
        assert "Selected:" in header_txt


@pytest.mark.asyncio
async def test_tui_search_category_tabs_sort_and_help(
    fake_dev_workspace: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    app = _build_isolated_app(fake_dev_workspace, tmp_xdg, dry_run=True)

    async with app.run_test(size=(130, 40)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        table = app.query_one("#items-table", DataTable)
        total_rows = table.row_count
        assert total_rows >= 7

        # Category filter 3 (Python)
        await pilot.press("3")
        await pilot.pause()
        assert 1 <= table.row_count < total_rows
        assert all(
            app._items_by_id[str(k.value)].category == ScanCategory.PYTHON
            for k in table.rows
        )

        # Category filter 1 (All)
        await pilot.press("1")
        await pilot.pause()
        assert table.row_count == total_rows

        # Search filter via '/' and clear via Esc
        await pilot.press("slash")
        await pilot.pause()
        assert app.query_one("#search-input", Input).has_focus is True
        await pilot.press("r", "u", "s", "t")
        await pilot.pause()
        assert table.row_count == 1

        await pilot.press("escape")
        await pilot.pause()
        assert table.row_count == total_rows
        assert table.has_focus is True

        # Sort cycling
        await pilot.press("s")
        await pilot.pause()
        assert "Age Desc" in str(app.query_one("#scan-progress-bar", Static).render())

        # Help modal
        await pilot.press("question_mark")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal)
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, HelpModal)


@pytest.mark.asyncio
async def test_tui_bulk_presets_respect_grace_period_and_theme_cycles(
    fake_dev_workspace: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    app = _build_isolated_app(fake_dev_workspace, tmp_xdg, dry_run=True)

    async with app.run_test(size=(130, 40)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        # Verify grace-period item exists (active-app/node_modules) and old item (>30d: rust-cli/target)
        recent_items = [i for i in app._items if i.within_grace_period]
        old_30d_items = [i for i in app._items if i.age_days > 30 and not i.within_grace_period]
        assert recent_items
        assert old_30d_items

        # Open BulkPresetModal and pick "Mark all items older than 30 days as ARCHIVE"
        await pilot.press("b")
        await pilot.pause()
        assert isinstance(app.screen, BulkPresetModal)
        await pilot.click("#preset-archive_30d")
        await pilot.pause()

        assert all(i.action == ActionType.ARCHIVE for i in old_30d_items)
        assert all(i.action == ActionType.KEEP for i in recent_items)

        # Reset via preset modal
        await pilot.press("b")
        await pilot.pause()
        await pilot.click("#preset-reset_keep")
        await pilot.pause()
        assert all(i.action == ActionType.KEEP for i in app._items)

        # Live theme cycling across all 4 themes with config persistence
        assert app.theme == "tokyo-night"
        assert app.screen.has_class("theme-tokyo-night")

        for expected in ("catppuccin-mocha", "nord", "high-contrast", "tokyo-night"):
            await pilot.press("T")
            await pilot.pause()
            assert app.theme == expected
            assert app.screen.has_class(f"theme-{expected}")
            assert load_config(app._config_path).theme == expected


@pytest.mark.asyncio
async def test_tui_execute_modal_dry_run_and_permanent_delete_gate(
    fake_dev_workspace: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    app = _build_isolated_app(fake_dev_workspace, tmp_xdg, dry_run=True)

    async with app.run_test(size=(130, 45)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        target_items = [i for i in app._items if not i.within_grace_period and not i.read_only]
        assert len(target_items) >= 3
        target_items[0].action = ActionType.TRASH
        target_items[1].action = ActionType.ARCHIVE
        target_items[2].action = ActionType.DELETE
        app._rebuild_table()
        app._refresh_aggregates()
        await pilot.pause()

        # Open ExecuteModal
        await pilot.press("x")
        await pilot.pause()
        assert isinstance(app.screen, ExecuteModal)
        assert app.screen.query_one("#dry-run-switch", Switch).value is True

        # Enable permanent delete opt-in switch to exercise typed "DELETE" confirmation modal
        perm_switch = app.screen.query_one("#perm-delete-switch", Switch)
        perm_switch.value = True
        await pilot.pause()

        await pilot.click("#btn-run-execute")
        await pilot.pause()
        assert isinstance(app.screen, PermanentDeleteConfirmModal)

        confirm_btn = app.screen.query_one("#btn-confirm-delete", Button)
        assert confirm_btn.disabled is True

        confirm_input = app.screen.query_one("#delete-confirm-input", Input)
        confirm_input.value = "DELETE"
        await pilot.pause()
        assert confirm_btn.disabled is False

        await pilot.click("#btn-confirm-delete")
        await app.workers.wait_for_complete()
        await pilot.pause()

        # Back in ExecuteModal after dry-run completion -> zero filesystem mutations
        assert isinstance(app.screen, ExecuteModal)
        status_text = str(app.screen.query_one("#exec-status", Static).render())
        assert "Dry-Run Complete" in status_text
        assert "3 succeeded, 0 failed" in status_text

        for item in target_items[:3]:
            assert item.path.exists()

        # Close ExecuteModal cleanly
        await pilot.click("#btn-close-execute")
        await pilot.pause()
        assert not isinstance(app.screen, ExecuteModal)


@pytest.mark.asyncio
async def test_tui_radio_format_switch_and_missing_widgets_smoke(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    nm = ws / "app" / "node_modules"
    nm.mkdir(parents=True)
    (nm / "index.js").write_bytes(b"x" * 2048)

    old_item = ScanItem(
        item_id="manual_id",
        path=nm,
        name="node_modules",
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY,
        size_bytes=2048,
        file_count=1,
        last_modified=datetime.now(timezone.utc) - timedelta(days=40),
        parent_project="app",
        risk=RiskLevel.SAFE,
        action=ActionType.ARCHIVE,
    )
    app = _build_isolated_app(ws, tmp_xdg, dry_run=True)
    app._auto_scan = False

    async with app.run_test(size=(120, 40)) as pilot:
        app._items = [old_item]
        app._items_by_id = {old_item.item_id: old_item}
        app._rebuild_table()
        app._refresh_aggregates()
        await pilot.pause()

        assert isinstance(app.query_one("#disk-header", DiskStatusHeader), DiskStatusHeader)
        assert isinstance(app.query_one("#status-footer", StatusFooter), StatusFooter)

        await pilot.press("x")
        await pilot.pause()
        assert isinstance(app.screen, ExecuteModal)

        # Select .tar.gz radio option and verify free-space status remains OK
        radio_set = app.screen.query_one("#archive-format-radio", RadioSet)
        tar_gz_btn = radio_set.query_one("#fmt-tar-gz")
        tar_gz_btn.value = True
        await pilot.pause()
        space_lbl = str(app.screen.query_one("#space-status", Static).render())
        assert "OK" in space_lbl

        await pilot.click("#btn-close-execute")
        await pilot.pause()
