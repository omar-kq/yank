"""Unit tests for yank.actions and yank.history."""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from yank.actions import PERMANENT_DELETE_CONFIRM_TOKEN, ActionEngine
from yank.history import append_history_entries, read_history
from yank.models import (
    ActionResult,
    ActionType,
    AppConfig,
    ArchiveFormat,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
)
from yank.safety import SafetyGuard


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    snapshot: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_dir():
            snapshot[f"dir:{rel}"] = b""
        elif p.is_file():
            snapshot[f"file:{rel}"] = p.read_bytes()
    return snapshot


def _make_item(
    path: Path,
    *,
    action: ActionType = ActionType.KEEP,
    read_only: bool = False,
    size_bytes: int = 1024,
) -> ScanItem:
    return ScanItem(
        item_id=f"id_{path.name}",
        path=path,
        name=path.name,
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY if path.is_dir() else ItemKind.FILE,
        size_bytes=size_bytes,
        file_count=1,
        last_modified=datetime.now(timezone.utc),
        parent_project=path.parent.name,
        risk=RiskLevel.READ_ONLY if read_only else RiskLevel.SAFE,
        read_only=read_only,
        action=action,
    )


def test_dry_run_performs_zero_filesystem_mutations_and_no_history(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    nm = ws / "app1" / "node_modules"
    nm.mkdir(parents=True)
    (nm / "pkg.js").write_bytes(b"x" * 200)

    dist = ws / "app2" / "dist"
    dist.mkdir(parents=True)
    (dist / "out.js").write_bytes(b"y" * 300)

    target = ws / "app3" / "target"
    target.mkdir(parents=True)
    (target / "bin").write_bytes(b"z" * 400)

    keep_dir = ws / "app4" / "node_modules"
    keep_dir.mkdir(parents=True)
    (keep_dir / "keep.js").write_bytes(b"k" * 100)

    staging = tmp_path / "staging"
    log_path = tmp_xdg["data_home"] / "yank" / "history.log"
    before = _snapshot_tree(ws)

    trash_called = False

    def fail_if_called(_path: str) -> None:
        nonlocal trash_called
        trash_called = True

    monkeypatch.setattr("yank.actions.send2trash", fail_if_called)

    items = [
        _make_item(nm, action=ActionType.TRASH, size_bytes=200),
        _make_item(dist, action=ActionType.ARCHIVE, size_bytes=300),
        _make_item(target, action=ActionType.DELETE, size_bytes=400),
        _make_item(keep_dir, action=ActionType.KEEP, size_bytes=100),
    ]

    engine = ActionEngine(
        AppConfig(),
        safety_guard=SafetyGuard(scan_root=ws, home_dir=tmp_xdg["home"]),
        history_log_path=log_path,
    )
    summary = engine.execute(
        items,
        staging_dir=staging,
        archive_format=ArchiveFormat.MIRROR,
        dry_run=True,
        allow_permanent_delete=True,
        confirm_permanent_delete_token=PERMANENT_DELETE_CONFIRM_TOKEN,
    )

    assert trash_called is False
    assert _snapshot_tree(ws) == before
    assert not staging.exists()
    assert not log_path.exists()
    assert summary.dry_run is True
    assert summary.succeeded_count == 3
    assert summary.failed_count == 0
    assert summary.total_reclaimed_bytes == 900
    assert summary.manifest_json_path is None
    assert summary.manifest_txt_path is None


def test_trash_calls_send2trash_and_never_falls_back_to_rmtree(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    nm1 = ws / "p1" / "node_modules"
    nm2 = ws / "p2" / "node_modules"
    nm1.mkdir(parents=True)
    nm2.mkdir(parents=True)
    (nm1 / "a.js").write_bytes(b"1" * 128)
    (nm2 / "b.js").write_bytes(b"2" * 256)

    trashed: list[str] = []

    real_rmtree = shutil.rmtree
    rmtree_spy_calls: list[Path] = []

    def fake_send2trash(path_str: str) -> None:
        p = Path(path_str)
        if p == nm2:
            raise OSError("Trash unavailable across mount boundary")
        trashed.append(path_str)
        real_rmtree(p)

    def spy_rmtree(path: object, *args: object, **kwargs: object) -> None:
        # Only track unexpected rmtree calls originating from ActionEngine
        rmtree_spy_calls.append(Path(str(path)))
        real_rmtree(str(path))

    monkeypatch.setattr("yank.actions.send2trash", fake_send2trash)
    monkeypatch.setattr("yank.actions.shutil.rmtree", spy_rmtree)

    log_path = tmp_xdg["data_home"] / "yank" / "history.log"
    engine = ActionEngine(
        safety_guard=SafetyGuard(scan_root=ws, home_dir=tmp_xdg["home"]),
        history_log_path=log_path,
    )
    summary = engine.execute(
        [
            _make_item(nm1, action=ActionType.TRASH, size_bytes=128),
            _make_item(nm2, action=ActionType.TRASH, size_bytes=256),
        ]
    )

    assert trashed == [str(nm1)]
    assert not nm1.exists()
    # nm2 failed send2trash and must NOT be permanently deleted via rmtree fallback
    assert nm2.exists()
    assert rmtree_spy_calls == []
    assert summary.succeeded_count == 1
    assert summary.failed_count == 1
    assert summary.total_reclaimed_bytes == 128

    records = read_history(log_path=log_path)
    assert len(records) == 2
    assert records[0]["path"] == str(nm2)
    assert records[0]["success"] is False


def test_permanent_delete_requires_opt_in_and_confirm_token(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    target = ws / "proj" / "target"
    target.mkdir(parents=True)
    (target / "artifact.bin").write_bytes(b"a" * 512)

    log_path = tmp_xdg["data_home"] / "yank" / "history.log"
    engine = ActionEngine(
        safety_guard=SafetyGuard(scan_root=ws, home_dir=tmp_xdg["home"]),
        history_log_path=log_path,
    )
    item = _make_item(target, action=ActionType.DELETE, size_bytes=512)

    # 1. Opt-in False -> rejected
    res1 = engine.execute(
        [item],
        allow_permanent_delete=False,
        confirm_permanent_delete_token=PERMANENT_DELETE_CONFIRM_TOKEN,
    )
    assert res1.failed_count == 1
    assert target.exists()

    # 2. Wrong token -> rejected
    res2 = engine.execute(
        [item],
        allow_permanent_delete=True,
        confirm_permanent_delete_token="delete",
    )
    assert res2.failed_count == 1
    assert target.exists()

    # 3. Both opt-in and exact token "DELETE" -> executes
    progress_calls: list[tuple[int, int, Path]] = []
    res3 = engine.execute(
        [item],
        allow_permanent_delete=True,
        confirm_permanent_delete_token=PERMANENT_DELETE_CONFIRM_TOKEN,
        progress_cb=lambda idx, total, p: progress_calls.append((idx, total, p)),
    )
    assert res3.succeeded_count == 1
    assert res3.total_reclaimed_bytes == 512
    assert not target.exists()
    assert progress_calls == [(1, 1, target)]


def test_read_only_and_protected_items_blocked_safely(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ro_dir = tmp_path / "sys_cache"
    ro_dir.mkdir()
    ro_item = _make_item(ro_dir, action=ActionType.TRASH, read_only=True, size_bytes=100)
    blocked_item = _make_item(Path("/etc"), action=ActionType.DELETE, size_bytes=100)

    engine = ActionEngine(
        safety_guard=SafetyGuard(home_dir=tmp_xdg["home"]),
        history_log_path=tmp_xdg["data_home"] / "yank" / "history.log",
    )
    summary = engine.execute(
        [ro_item, blocked_item],
        allow_permanent_delete=True,
        confirm_permanent_delete_token=PERMANENT_DELETE_CONFIRM_TOKEN,
    )

    assert summary.succeeded_count == 0
    assert summary.failed_count == 2
    assert ro_dir.exists()


def test_history_append_and_read_limit_and_malformed_lines(tmp_xdg: dict[str, Path]) -> None:
    log_path = tmp_xdg["data_home"] / "yank" / "history.log"

    # Dry-run entries must never be persisted
    assert (
        append_history_entries(
            [ActionResult("1", "/tmp/a", ActionType.TRASH, True, dry_run=True)],
            log_path=log_path,
        )
        is None
    )
    assert not log_path.exists()

    append_history_entries(
        [
            ActionResult("1", "/tmp/a", ActionType.TRASH, True, dry_run=False, bytes_reclaimed=10),
            ActionResult("2", "/tmp/b", ActionType.ARCHIVE, True, dry_run=False, bytes_reclaimed=20),
            ActionResult("3", "/tmp/c", ActionType.DELETE, True, dry_run=False, bytes_reclaimed=30),
        ],
        log_path=log_path,
    )
    # Inject a corrupted line to ensure resilience
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write("{corrupted json line\n")

    latest_two = read_history(limit=2, log_path=log_path)
    assert [entry["item_id"] for entry in latest_two] == ["3", "2"]
    assert read_history(limit=0, log_path=log_path) == []

    expected_json = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert expected_json["item_id"] == "1"
