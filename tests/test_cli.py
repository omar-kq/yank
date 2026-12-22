"""CLI tests for yank using Typer CliRunner and isolated tmp_path."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from yank.archive import archive_items
from yank.cli import (
    app,
    parse_categories,
    parse_older_than_days,
    parse_size_bytes,
)
from yank.history import append_history_entries
from yank.models import (
    ActionResult,
    ActionType,
    ArchiveFormat,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
)
from yank.safety import SafetyGuard

runner = CliRunner()


def test_parsers_valid_and_invalid() -> None:
    assert parse_size_bytes("0") == 0
    assert parse_size_bytes("1K") == 1024
    assert parse_size_bytes("100M") == 100 * 1024 * 1024
    assert parse_size_bytes("1.5G") == int(1.5 * 1024**3)
    with pytest.raises(typer.BadParameter):
        parse_size_bytes("-10M")

    assert parse_older_than_days("0d") == 0
    assert parse_older_than_days("14d") == 14
    assert parse_older_than_days("2w") == 14
    assert parse_older_than_days("1m") == 30
    with pytest.raises(typer.BadParameter):
        parse_older_than_days("abc")

    cats = parse_categories("python,rust,ai,web_js")
    assert cats == {
        ScanCategory.PYTHON,
        ScanCategory.COMPILED,
        ScanCategory.AI_ML,
        ScanCategory.WEB_JS,
    }
    with pytest.raises(typer.BadParameter):
        parse_categories("python,not_a_real_cat")


def test_help_flags() -> None:
    for args in (
        ["--help"],
        ["scan", "--help"],
        ["restore", "--help"],
        ["history", "--help"],
        ["config", "--help"],
        ["update", "--help"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, f"Failed for {args}: {result.output}"


def test_cli_scan_json_matches_contract(
    fake_dev_workspace: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    result = runner.invoke(
        app,
        [
            "scan",
            str(fake_dev_workspace),
            "--json",
            "--min-size",
            "1K",
            "--older-than",
            "0d",
            "--category",
            "python,web_js",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert "stats" in payload and "items" in payload
    assert payload["stats"]["matched_items"] == len(payload["items"])
    assert len(payload["items"]) >= 3
    for item in payload["items"]:
        assert item["category"] in ("python", "web_js")
        assert item["size_bytes"] >= 1024
        assert item["action"] == "keep"


def test_cli_scan_table_and_include_large(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    big = ws / "image.iso"
    big.write_bytes(b"I" * 4096)

    result = runner.invoke(
        app,
        [
            "scan",
            str(ws),
            "--include-large",
            "--min-size",
            "2K",
            "--category",
            "large_files",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "image.iso" in result.output


def test_cli_restore_dry_run_and_yes(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    nm = ws / "app" / "node_modules"
    nm.mkdir(parents=True)
    (nm / "pkg.js").write_bytes(b"p" * 512)

    item = ScanItem(
        item_id="id_nm_cli",
        path=nm,
        name="node_modules",
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY,
        size_bytes=512,
        file_count=1,
        parent_project="app",
        risk=RiskLevel.SAFE,
        action=ActionType.ARCHIVE,
    )
    staging = tmp_path / "staging"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    _, json_manifest, _ = archive_items([item], staging, ArchiveFormat.MIRROR, safety_guard=guard)
    assert json_manifest is not None
    assert not nm.exists()

    dry = runner.invoke(app, ["restore", str(json_manifest), "--dry-run"])
    assert dry.exit_code == 0, dry.output
    assert "DRY-RUN" in dry.output
    assert not nm.exists()

    live = runner.invoke(app, ["restore", str(json_manifest), "--yes", "--on-conflict", "skip"])
    assert live.exit_code == 0, live.output
    assert nm.is_dir()


def test_cli_history_and_config(tmp_xdg: dict[str, Path]) -> None:
    append_history_entries(
        [
            ActionResult(
                item_id="h1",
                path="/tmp/proj/node_modules",
                action=ActionType.TRASH,
                success=True,
                dry_run=False,
                bytes_reclaimed=2048,
            )
        ]
    )

    hist_json = runner.invoke(app, ["history", "--limit", "5", "--json"])
    assert hist_json.exit_code == 0, hist_json.output
    records = json.loads(hist_json.stdout)
    assert len(records) == 1
    assert records[0]["item_id"] == "h1"

    hist_table = runner.invoke(app, ["history", "--limit", "5"])
    assert hist_table.exit_code == 0
    assert "TRASH" in hist_table.output

    cfg_res = runner.invoke(
        app,
        [
            "config",
            "--set-theme",
            "nord",
            "--set-grace-days",
            "10",
            "--set-staging-dir",
            "/tmp/custom_staging",
        ],
    )
    assert cfg_res.exit_code == 0, cfg_res.output
    assert "nord" in cfg_res.output

    show_res = runner.invoke(app, ["config", "--show"])
    assert show_res.exit_code == 0
    assert "/tmp/custom_staging" in show_res.output


def test_cli_default_path_routes_to_tui_launcher(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_launch_tui(
        target_path: Path,
        *,
        config: object,
        dry_run: bool,
        min_size_bytes: int,
        older_than_days: int,
    ) -> None:
        captured["target_path"] = target_path
        captured["config"] = config
        captured["dry_run"] = dry_run
        captured["min_size_bytes"] = min_size_bytes
        captured["older_than_days"] = older_than_days

    monkeypatch.setattr("yank.cli._launch_tui", fake_launch_tui)

    ws = tmp_path / "my_projects"
    ws.mkdir()
    res = runner.invoke(
        app,
        [
            str(ws),
            "--dry-run",
            "--theme",
            "catppuccin-mocha",
            "--min-size",
            "10M",
            "--older-than",
            "7d",
            "--no-system",
            "--no-containers",
            "--no-ai",
        ],
    )
    assert res.exit_code == 0, res.output
    assert captured["target_path"] == ws
    assert captured["dry_run"] is True
    assert captured["min_size_bytes"] == 10 * 1024 * 1024
    assert captured["older_than_days"] == 7


def test_cli_error_paths_version_and_empty_history(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ver = runner.invoke(app, ["--version"])
    assert ver.exit_code == 0
    assert "yank" in ver.output

    missing_scan = runner.invoke(app, ["scan", str(tmp_path / "nope")])
    assert missing_scan.exit_code == 2

    file_target = tmp_path / "single.txt"
    file_target.write_text("hi", encoding="utf-8")
    file_scan = runner.invoke(app, ["scan", str(file_target)])
    assert file_scan.exit_code == 2

    missing_restore = runner.invoke(app, ["restore", str(tmp_path / "missing.json")])
    assert missing_restore.exit_code == 2

    bad_restore = runner.invoke(app, ["restore", str(file_target), "--yes"])
    assert bad_restore.exit_code == 1

    empty_hist = runner.invoke(app, ["history"])
    assert empty_hist.exit_code == 0
    assert "No audit history" in empty_hist.output

    bad_theme = runner.invoke(app, ["config", "--set-theme", "invalid-theme"])
    assert bad_theme.exit_code != 0


def test_cli_update_check_and_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    from yank.updater import (
        InstallMethod,
        ReleaseInfo,
        UpdateCheckResult,
        UpdateError,
        UpdateResult,
    )

    rel = ReleaseInfo(
        tag_name="v0.3.0",
        version="0.3.0",
        html_url="https://github.com/omar-kq/yank/releases/tag/v0.3.0",
        wheel_name="yank-0.3.0-py3-none-any.whl",
        wheel_sha256="a" * 64,
    )
    check_res = UpdateCheckResult(
        current_version="0.2.0",
        latest_version="0.3.0",
        update_available=True,
        install_method=InstallMethod.PIPX,
        release=rel,
    )
    monkeypatch.setattr("yank.cli.check_for_update", lambda: check_res)

    chk = runner.invoke(app, ["update", "--check", "--json"])
    assert chk.exit_code == 0, chk.output
    data = json.loads(chk.stdout)
    assert data["update_available"] is True
    assert data["latest_version"] == "0.3.0"

    dry_upd = UpdateResult(
        updated=False,
        dry_run=True,
        from_version="0.2.0",
        to_version="0.3.0",
        install_method=InstallMethod.PIPX,
        command=("pipx", "install", "--force", "git+https://github.com/omar-kq/yank.git@v0.3.0"),
        message="Dry-run: preview",
    )
    monkeypatch.setattr("yank.cli.perform_update", lambda dry_run=False, force=False: dry_upd)
    dry_res = runner.invoke(app, ["update", "--dry-run", "--json"])
    assert dry_res.exit_code == 0, dry_res.output
    assert json.loads(dry_res.stdout)["dry_run"] is True

    def fail_check() -> UpdateCheckResult:
        raise UpdateError("offline")

    monkeypatch.setattr("yank.cli.check_for_update", fail_check)
    err_res = runner.invoke(app, ["update", "--check"])
    assert err_res.exit_code == 1


def test_python_module_entrypoint_runs_cli() -> None:
    import subprocess
    import sys

    from yank import __version__

    proc = subprocess.run(
        [sys.executable, "-m", "yank", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert f"yank {__version__}" in proc.stdout


