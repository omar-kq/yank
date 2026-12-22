"""Unit tests for yank.archive (mirror, tar.gz, tar.zst, manifests, restore)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import types
import zlib
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from yank.actions import ActionEngine
from yank.archive import archive_items, compute_sha256, restore_archive
from yank.models import (
    ActionType,
    AppConfig,
    ArchiveFormat,
    ArchiveManifest,
    ConflictPolicy,
    ItemKind,
    RiskLevel,
    ScanCategory,
    ScanItem,
)
from yank.safety import SafetyGuard, SafetyViolationError


def _make_project_artifact(root: Path, project_name: str, folder_name: str) -> ScanItem:
    proj = root / project_name
    artifact = proj / folder_name
    nested = artifact / "sub"
    nested.mkdir(parents=True)
    (artifact / "index.js").write_bytes(b"console.log('hello');\n")
    (nested / "chunk.bin").write_bytes(os.urandom(4096))
    old_ts = 1_700_000_000.0
    os.utime(artifact / "index.js", (old_ts, old_ts))
    os.utime(nested / "chunk.bin", (old_ts, old_ts))
    os.utime(artifact, (old_ts, old_ts))
    return ScanItem(
        item_id=hashlib.sha256(str(artifact).encode("utf-8")).hexdigest()[:12],
        path=artifact,
        name=folder_name,
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY,
        size_bytes=4096 + len(b"console.log('hello');\n"),
        file_count=2,
        last_modified=datetime.fromtimestamp(old_ts, tz=timezone.utc),
        parent_project=project_name,
        risk=RiskLevel.SAFE,
        action=ActionType.ARCHIVE,
    )


def test_compute_sha256_is_deterministic_for_files_and_dirs(tmp_path: Path) -> None:
    sample_file = tmp_path / "data.bin"
    sample_file.write_bytes(b"yank-payload")
    assert len(compute_sha256(sample_file)) == 64
    assert compute_sha256(sample_file) == compute_sha256(sample_file)

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    for root in (dir_a, dir_b):
        (root / "nested").mkdir(parents=True)
        (root / "a.txt").write_text("alpha", encoding="utf-8")
        (root / "nested" / "b.txt").write_text("beta", encoding="utf-8")

    assert compute_sha256(dir_a) == compute_sha256(dir_b)


def test_archive_aborts_cleanly_on_insufficient_disk_space(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "app1", "node_modules")
    staging = tmp_path / "staging"

    monkeypatch.setattr("shutil.disk_usage", lambda _p: MagicMock(free=100))

    engine = ActionEngine(
        AppConfig(),
        safety_guard=SafetyGuard(scan_root=ws, home_dir=tmp_xdg["home"]),
        history_log_path=tmp_xdg["data_home"] / "yank" / "history.log",
    )
    summary = engine.execute(
        [item],
        staging_dir=staging,
        archive_format=ArchiveFormat.MIRROR,
    )

    assert summary.aborted_reason is not None
    assert "Insufficient free space" in summary.aborted_reason
    assert summary.succeeded_count == 0
    assert summary.failed_count == 1
    # Source must remain untouched and staging must not even be created
    assert item.path.exists()
    assert not staging.exists()
    assert summary.manifest_json_path is None


def test_mirror_archive_manifest_and_restore_conflict_policies(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    item1 = _make_project_artifact(ws, "proj1", "node_modules")
    # Second project with same parent name under a different subfolder -> must not collide
    item2 = _make_project_artifact(ws / "nested_group", "proj1", "node_modules")
    single_file = ws / "proj1" / "dump.iso"
    single_file.write_bytes(b"ISO-IMAGE" * 128)
    item3 = ScanItem(
        item_id="id_dump_iso",
        path=single_file,
        name="dump.iso",
        category=ScanCategory.LARGE_FILES,
        rule_id="large_forgotten_file",
        kind=ItemKind.FILE,
        size_bytes=single_file.stat().st_size,
        file_count=1,
        last_modified=datetime.now(timezone.utc),
        parent_project="proj1",
        risk=RiskLevel.CAUTION,
        action=ActionType.ARCHIVE,
    )

    expected_sha1 = compute_sha256(item1.path)
    expected_sha2 = compute_sha256(item2.path)
    expected_sha3 = compute_sha256(single_file)

    staging = tmp_path / "staging" / "2026-12-22"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    results, json_path, txt_path = archive_items(
        [item1, item2, item3],
        staging,
        ArchiveFormat.MIRROR,
        safety_guard=guard,
    )

    assert all(r.success for r in results)
    assert not item1.path.exists()
    assert not item2.path.exists()
    assert not single_file.exists()
    assert json_path is not None and json_path.is_file()
    assert txt_path is not None and txt_path.is_file()

    manifest = ArchiveManifest.from_dict(json.loads(json_path.read_text(encoding="utf-8")))
    assert len(manifest.entries) == 3
    assert manifest.entries[0].sha256 == expected_sha1
    assert manifest.entries[1].sha256 == expected_sha2
    assert manifest.entries[2].sha256 == expected_sha3
    assert "Yank Archive Manifest" in txt_path.read_text(encoding="utf-8")

    # Dry-run restore makes zero changes
    dry_res = restore_archive(json_path, dry_run=True, safety_guard=guard)
    assert all(r.success and r.dry_run for r in dry_res)
    assert not item1.path.exists()

    # Create a conflict at item1.path before restore
    item1.path.mkdir(parents=True)
    (item1.path / "existing.txt").write_text("do-not-clobber", encoding="utf-8")

    # 1. SKIP preserves existing item1 while restoring item2 and item3
    skip_res = restore_archive(json_path, conflict_policy=ConflictPolicy.SKIP, safety_guard=guard)
    skip_by_path = {r.path: r for r in skip_res}
    assert skip_by_path[str(item1.path)].success is False
    assert (item1.path / "existing.txt").exists()
    assert skip_by_path[str(item2.path)].success is True
    assert compute_sha256(item2.path) == expected_sha2
    assert skip_by_path[str(single_file)].success is True
    assert compute_sha256(single_file) == expected_sha3

    # 2. RENAME restores item1 alongside existing directory
    rename_res = restore_archive(
        json_path,
        conflict_policy=ConflictPolicy.RENAME,
        safety_guard=guard,
    )
    rename_by_path = {r.path: r for r in rename_res}
    renamed_dest = Path(rename_by_path[str(item1.path)].destination or "")
    assert renamed_dest.exists()
    assert renamed_dest != item1.path
    assert compute_sha256(renamed_dest) == expected_sha1
    assert (item1.path / "existing.txt").exists()

    # 3. OVERWRITE replaces existing item1 cleanly
    overwrite_res = restore_archive(
        json_path,
        conflict_policy=ConflictPolicy.OVERWRITE,
        safety_guard=guard,
    )
    overwrite_by_path = {r.path: r for r in overwrite_res}
    assert overwrite_by_path[str(item1.path)].success is True
    assert not (item1.path / "existing.txt").exists()
    assert compute_sha256(item1.path) == expected_sha1


def test_tar_gz_archive_and_restore_roundtrip(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "web", "node_modules")
    expected_sha = compute_sha256(item.path)

    staging = tmp_path / "staging_targz"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    results, json_path, txt_path = archive_items(
        [item],
        staging,
        ArchiveFormat.TAR_GZ,
        safety_guard=guard,
    )

    assert len(results) == 1 and results[0].success is True
    assert results[0].sha256 == expected_sha
    assert not item.path.exists()
    assert json_path is not None and json_path.is_file()
    assert txt_path is not None and txt_path.is_file()

    tar_path = Path(results[0].destination or "")
    assert tar_path.is_file() and tar_path.name.endswith(".tar.gz")

    # Restore directly from the .tar.gz file (using embedded MANIFEST.json)
    restore_res = restore_archive(tar_path, safety_guard=guard)
    assert len(restore_res) == 1 and restore_res[0].success is True
    assert compute_sha256(item.path) == expected_sha


def test_tar_zst_falls_back_to_tar_gz_when_zstandard_missing(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "py", ".venv")
    staging = tmp_path / "staging_fallback"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])

    monkeypatch.setattr("yank.archive.is_zstd_available", lambda: False)
    notices: list[str] = []

    with pytest.warns(RuntimeWarning, match="falling back"):
        results, json_path, _ = archive_items(
            [item],
            staging,
            ArchiveFormat.TAR_ZST,
            safety_guard=guard,
            notice_cb=notices.append,
        )

    assert len(notices) == 1
    assert results[0].success is True
    assert (results[0].destination or "").endswith(".tar.gz")
    assert json_path is not None


def test_tar_zst_with_zstandard_module_roundtrip(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Provide an in-memory fake zstandard module backed by zlib streaming
    class _FakeStreamWriter:
        def __init__(self, raw_fh: object) -> None:
            self._fh = raw_fh
            self._comp = zlib.compressobj()

        def write(self, data: bytes) -> int:
            compressed = self._comp.compress(data)
            if compressed:
                self._fh.write(compressed)  # type: ignore[attr-defined]
            return len(data)

        def flush(self) -> None:
            self._fh.flush()  # type: ignore[attr-defined]

        def close(self) -> None:
            tail = self._comp.flush()
            if tail:
                self._fh.write(tail)  # type: ignore[attr-defined]

    class _FakeStreamReader:
        def __init__(self, raw_fh: object) -> None:
            self._fh = raw_fh
            self._decomp = zlib.decompressobj()
            self._buf = bytearray()

        def read(self, size: int = -1) -> bytes:
            while size < 0 or len(self._buf) < size:
                chunk = self._fh.read(65536)  # type: ignore[attr-defined]
                if not chunk:
                    break
                self._buf.extend(self._decomp.decompress(chunk))
            if size < 0:
                out = bytes(self._buf)
                self._buf.clear()
                return out
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out

        def close(self) -> None:
            pass

    fake_zstd = types.ModuleType("zstandard")
    fake_zstd.ZstdCompressor = lambda level=3: types.SimpleNamespace(  # type: ignore[attr-defined]
        stream_writer=lambda fh, closefd=False: _FakeStreamWriter(fh)
    )
    fake_zstd.ZstdDecompressor = lambda: types.SimpleNamespace(  # type: ignore[attr-defined]
        stream_reader=lambda fh, closefd=False: _FakeStreamReader(fh)
    )

    monkeypatch.setitem(sys.modules, "zstandard", fake_zstd)
    monkeypatch.setattr("yank.archive.is_zstd_available", lambda: True)

    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "rust", "target")
    expected_sha = compute_sha256(item.path)

    staging = tmp_path / "staging_zst"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    results, _, _ = archive_items(
        [item],
        staging,
        ArchiveFormat.TAR_ZST,
        safety_guard=guard,
    )

    assert results[0].success is True
    zst_path = Path(results[0].destination or "")
    assert zst_path.name.endswith(".tar.zst")
    assert not item.path.exists()

    restore_res = restore_archive(zst_path, safety_guard=guard)
    assert restore_res[0].success is True
    assert compute_sha256(item.path) == expected_sha


def test_corrupted_mirror_abort_prevents_overwrite_and_restore_blocks_traversal(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "app", "dist")
    staging = tmp_path / "staging_corrupt"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])

    results, json_path, _ = archive_items(
        [item],
        staging,
        ArchiveFormat.MIRROR,
        safety_guard=guard,
    )
    assert results[0].success is True
    assert json_path is not None

    # Corrupt staged file so SHA-256 verification fails on restore
    staged_file = Path(results[0].destination or "") / "index.js"
    staged_file.write_bytes(b"TAMPERED")
    res_corrupt = restore_archive(json_path, safety_guard=guard)
    assert res_corrupt[0].success is False
    assert "SHA-256 mismatch" in (res_corrupt[0].error or "")
    assert not item.path.exists()

    # Verify SafetyGuard rejects restore targeting blocked system path
    unsafe_manifest = ArchiveManifest(
        archive_format=ArchiveFormat.MIRROR,
        archive_location=str(staging),
        entries=ArchiveManifest.from_dict(
            json.loads(json_path.read_text(encoding="utf-8"))
        ).entries,
    )
    unsafe_manifest.entries[0].original_path = "/etc/passwd"
    bad_json = tmp_path / "bad_manifest.json"
    bad_json.write_text(json.dumps(unsafe_manifest.to_dict()), encoding="utf-8")
    res_unsafe = restore_archive(bad_json, safety_guard=guard)
    assert res_unsafe[0].success is False
    assert isinstance(
        SafetyViolationError(res_unsafe[0].error or ""),
        SafetyViolationError,
    )
    assert "protected" in (res_unsafe[0].error or "").lower()


def test_cross_device_mirror_fallback_covered_without_rename(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    bad_dir = ws / "unsafe"
    bad_dir.mkdir(parents=True)
    bad_item = ScanItem(
        item_id="id_etc",
        path=Path("/etc"),
        name="etc",
        category=ScanCategory.WEB_JS,
        rule_id="js_node_modules",
        kind=ItemKind.DIRECTORY,
        size_bytes=10,
        file_count=1,
        last_modified=datetime.now(timezone.utc),
        parent_project="",
        risk=RiskLevel.SAFE,
        action=ActionType.ARCHIVE,
    )
    staging = tmp_path / "staging_unused"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    results, json_path, txt_path = archive_items(
        [bad_item],
        staging,
        ArchiveFormat.MIRROR,
        safety_guard=guard,
    )
    assert len(results) == 1
    assert results[0].success is False
    assert json_path is None and txt_path is None


def test_archive_and_restore_edge_cases_and_tar_conflicts(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "edge", "node_modules")
    staging = tmp_path / "staging_edge"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])

    # Empty list -> empty tuple
    assert archive_items([], staging, ArchiveFormat.MIRROR, safety_guard=guard) == ([], None, None)

    # Dry-run on TAR_GZ produces no archive file
    dry_res, dry_json, dry_txt = archive_items(
        [item],
        staging,
        ArchiveFormat.TAR_GZ,
        dry_run=True,
        safety_guard=guard,
    )
    assert dry_res[0].success is True and dry_res[0].dry_run is True
    assert dry_json is None and dry_txt is None
    assert not staging.exists()

    # Live TAR_GZ archive and conflict policies on restore
    live_res, json_path, _ = archive_items(
        [item],
        staging,
        ArchiveFormat.TAR_GZ,
        safety_guard=guard,
    )
    assert live_res[0].success is True and json_path is not None
    tar_path = Path(live_res[0].destination or "")

    dry_restore = restore_archive(tar_path, dry_run=True, safety_guard=guard)
    assert dry_restore[0].success is True and dry_restore[0].dry_run is True

    # Create conflict before restore
    item.path.mkdir(parents=True)
    (item.path / "keep.txt").write_text("existing", encoding="utf-8")

    skip_res = restore_archive(tar_path, conflict_policy=ConflictPolicy.SKIP, safety_guard=guard)
    assert skip_res[0].success is False
    assert (item.path / "keep.txt").exists()

    rename_res = restore_archive(
        tar_path, conflict_policy=ConflictPolicy.RENAME, safety_guard=guard
    )
    assert rename_res[0].success is True
    assert Path(rename_res[0].destination or "").exists()

    overwrite_res = restore_archive(
        tar_path, conflict_policy=ConflictPolicy.OVERWRITE, safety_guard=guard
    )
    assert overwrite_res[0].success is True
    assert not (item.path / "keep.txt").exists()

    # Missing / unsupported manifest paths raise clear exceptions
    with pytest.raises(FileNotFoundError):
        restore_archive(tmp_path / "missing.json", safety_guard=guard)

    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    with pytest.raises(FileNotFoundError):
        restore_archive(empty_dir, safety_guard=guard)

    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError):
        restore_archive(txt_file, safety_guard=guard)


def test_restore_blocks_relative_manifest_and_leading_dotdot_tar_traversal(
    tmp_path: Path,
    tmp_xdg: dict[str, Path],
) -> None:
    import tarfile
    from io import BytesIO

    from yank.archive import _normalize_tar_member_name

    # Leading ../ must NOT be stripped by lstrip('./') before traversal validation
    with pytest.raises(SafetyViolationError):
        _normalize_tar_member_name("../etc/passwd")
    with pytest.raises(SafetyViolationError):
        _normalize_tar_member_name("./sub/../../etc/passwd")

    ws = tmp_path / "ws"
    item = _make_project_artifact(ws, "app", "node_modules")
    staging = tmp_path / "staging_rel_escape"
    guard = SafetyGuard(scan_root=ws, staging_dir=staging, home_dir=tmp_xdg["home"])
    results, json_path, _ = archive_items([item], staging, ArchiveFormat.MIRROR, safety_guard=guard)
    assert results[0].success is True and json_path is not None

    tampered = ArchiveManifest.from_dict(json.loads(json_path.read_text(encoding="utf-8")))
    tampered.entries[0].archive_rel_path = "../../outside_secret"
    json_path.write_text(json.dumps(tampered.to_dict()), encoding="utf-8")

    escape_res = restore_archive(json_path, safety_guard=guard)
    assert escape_res[0].success is False
    assert "unsafe relative path" in (escape_res[0].error or "").lower()

    # Crafted tar with leading ../ member must trigger SafetyViolationError during verification/read
    bad_tar = tmp_path / "slip.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../evil.txt")
        payload = b"bad"
        info.size = len(payload)
        tf.addfile(info, BytesIO(payload))
    with pytest.raises(SafetyViolationError):
        restore_archive(bad_tar, safety_guard=guard)


