"""Archive/staging engine (mirror, .tar.zst, .tar.gz), SHA-256 verification, and restore."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import logging
import os
import shutil
import socket
import tarfile
import tempfile
import warnings
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import IO

from yank import __version__
from yank.models import (
    ActionResult,
    ActionType,
    ArchiveFormat,
    ArchiveManifest,
    ArchiveManifestEntry,
    ConflictPolicy,
    ItemKind,
    ScanItem,
)
from yank.safety import InodeTracker, SafetyGuard, SafetyViolationError, is_symlink_or_junction

logger = logging.getLogger(__name__)

_HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunks
ProgressCallback = Callable[[int, int, Path], None]
NoticeCallback = Callable[[str], None]


def is_zstd_available() -> bool:
    """Return True if optional zstandard dependency is installed."""
    return importlib.util.find_spec("zstandard") is not None


def _hash_file_obj(handle: IO[bytes]) -> str:
    digest = hashlib.sha256()
    while True:
        chunk = handle.read(_HASH_CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _iter_dir_files_sorted(root_dir: Path) -> list[tuple[str, Path]]:
    """Collect regular non-symlink files sorted lexicographically by POSIX relative path."""
    collected: list[tuple[str, Path]] = []
    inodes = InodeTracker()
    try:
        inodes.visit(os.lstat(root_dir))
    except OSError:
        return collected

    stack: list[Path] = [root_dir]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            if is_symlink_or_junction(entry):
                continue
            entry_path = Path(entry.path)
            st = entry.stat(follow_symlinks=False)
            if entry.is_dir(follow_symlinks=False):
                if inodes.visit(st):
                    stack.append(entry_path)
            elif entry.is_file(follow_symlinks=False):
                rel_posix = entry_path.relative_to(root_dir).as_posix()
                collected.append((rel_posix, entry_path))

    collected.sort(key=lambda pair: pair[0])
    return collected


def compute_sha256(path: Path) -> str:
    """Compute streaming SHA-256 for a file or deterministic Merkle-style SHA-256 for a dir."""
    if is_symlink_or_junction(path):
        raise SafetyViolationError(f"Refusing to hash symlink/junction path '{path}'")

    if path.is_file():
        with path.open("rb") as handle:
            return _hash_file_obj(handle)

    if path.is_dir():
        master = hashlib.sha256()
        for rel_posix, file_path in _iter_dir_files_sorted(path):
            with file_path.open("rb") as handle:
                file_hex = _hash_file_obj(handle)
            master.update(rel_posix.encode("utf-8"))
            master.update(b"\0")
            master.update(file_hex.encode("ascii"))
            master.update(b"\n")
        return master.hexdigest()

    raise FileNotFoundError(f"Cannot compute SHA-256 for missing path '{path}'")


def _compute_dir_sha256_from_file_hashes(file_hashes: Sequence[tuple[str, str]]) -> str:
    master = hashlib.sha256()
    for rel_posix, file_hex in sorted(file_hashes, key=lambda pair: pair[0]):
        master.update(rel_posix.encode("utf-8"))
        master.update(b"\0")
        master.update(file_hex.encode("ascii"))
        master.update(b"\n")
    return master.hexdigest()


def _copy_tree_no_symlinks(src: Path, dst: Path) -> None:
    """Copy directory tree preserving metadata while strictly skipping symlinks."""
    dst.mkdir(parents=True, exist_ok=True)
    inodes = InodeTracker()
    inodes.visit(os.lstat(src))

    dirs_to_stat: list[tuple[Path, Path]] = [(src, dst)]
    stack: list[tuple[Path, Path]] = [(src, dst)]

    while stack:
        cur_src, cur_dst = stack.pop()
        with os.scandir(cur_src) as it:
            for entry in it:
                if is_symlink_or_junction(entry):
                    continue
                src_child = Path(entry.path)
                dst_child = cur_dst / entry.name
                st = entry.stat(follow_symlinks=False)
                if entry.is_dir(follow_symlinks=False):
                    if inodes.visit(st):
                        dst_child.mkdir(parents=True, exist_ok=True)
                        dirs_to_stat.append((src_child, dst_child))
                        stack.append((src_child, dst_child))
                elif entry.is_file(follow_symlinks=False):
                    shutil.copy2(src_child, dst_child, follow_symlinks=False)

    for src_dir, dst_dir in reversed(dirs_to_stat):
        try:
            shutil.copystat(src_dir, dst_dir, follow_symlinks=False)
        except OSError:
            pass


def _remove_source_no_symlinks(target: Path) -> None:
    """Remove a validated non-symlink file or directory tree safely."""
    if is_symlink_or_junction(target):
        raise SafetyViolationError(f"Refusing to remove symlink/junction '{target}'")
    if target.is_file():
        target.unlink()
        return
    if target.is_dir():
        shutil.rmtree(target)


def _unique_archive_rel_path(item: ScanItem, used_rel_paths: set[str]) -> str:
    parent_label = item.path.parent.name or item.parent_project or item.item_id
    # Guard against path-unsafe characters in folder names
    safe_parent = parent_label.replace("/", "_").replace("\\", "_")
    if safe_parent in ("", ".", ".."):
        safe_parent = item.item_id
    safe_name = item.name.replace("/", "_").replace("\\", "_")
    if safe_name in ("", ".", ".."):
        safe_name = f"item_{item.item_id}"
    candidate = f"{safe_parent}/{safe_name}"
    if candidate not in used_rel_paths:
        used_rel_paths.add(candidate)
        return candidate

    disambiguated = f"{safe_parent}_{item.item_id}/{safe_name}"
    if disambiguated not in used_rel_paths:
        used_rel_paths.add(disambiguated)
        return disambiguated

    counter = 2
    while True:
        numbered = f"{safe_parent}_{item.item_id}_{counter}/{safe_name}"
        if numbered not in used_rel_paths:
            used_rel_paths.add(numbered)
            return numbered
        counter += 1


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _format_manifest_txt(manifest: ArchiveManifest) -> str:
    lines = [
        "Yank Archive Manifest",
        "=========================",
        f"Schema Version : {manifest.schema_version}",
        f"Created At     : {manifest.created_at}",
        f"Hostname       : {manifest.hostname}",
        f"Yank       : {manifest.yank_version}",
        f"Format         : {manifest.archive_format.value}",
        f"Location       : {manifest.archive_location}",
        f"Total Size     : {manifest.total_size_bytes} bytes",
        f"Entries        : {len(manifest.entries)}",
        "",
        "Archived Items:",
    ]
    for idx, entry in enumerate(manifest.entries, start=1):
        lines.extend(
            [
                f"  [{idx}] {entry.archive_rel_path}",
                f"      Original Path : {entry.original_path}",
                f"      Kind          : {entry.kind}",
                f"      Size          : {entry.size_bytes} bytes ({entry.file_count} files)",
                f"      Original MTime: {entry.original_mtime}",
                f"      SHA-256       : {entry.sha256}",
            ]
        )
    return "\n".join(lines) + "\n"


def _write_manifest_pair(
    manifest: ArchiveManifest,
    target_dir: Path,
) -> tuple[Path, Path]:
    json_path = target_dir / "MANIFEST.json"
    txt_path = target_dir / "MANIFEST.txt"
    _atomic_write_text(
        json_path,
        json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False) + "\n",
    )
    _atomic_write_text(txt_path, _format_manifest_txt(manifest))
    return (json_path, txt_path)


def _add_bytes_to_tar(tf: tarfile.TarFile, arcname: str, payload: bytes) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(payload)
    info.mtime = int(datetime.now(timezone.utc).timestamp())
    info.mode = 0o644
    tf.addfile(info, io.BytesIO(payload))


def _add_item_to_tar(tf: tarfile.TarFile, src: Path, arc_rel: str) -> None:
    """Add a validated non-symlink file or directory tree to a TarFile without following symlinks."""
    if is_symlink_or_junction(src):
        raise SafetyViolationError(f"Refusing symlink/junction inside archive source '{src}'")

    if src.is_file():
        info = tf.gettarinfo(str(src), arcname=arc_rel)
        with src.open("rb") as handle:
            tf.addfile(info, handle)
        return

    if src.is_dir():
        root_info = tf.gettarinfo(str(src), arcname=arc_rel)
        tf.addfile(root_info)
        inodes = InodeTracker()
        inodes.visit(os.lstat(src))

        stack: list[tuple[Path, str]] = [(src, arc_rel)]
        while stack:
            cur_dir, cur_arc = stack.pop()
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
            for entry in entries:
                if is_symlink_or_junction(entry):
                    continue
                child_path = Path(entry.path)
                child_arc = f"{cur_arc}/{entry.name}"
                st = entry.stat(follow_symlinks=False)
                if entry.is_dir(follow_symlinks=False):
                    if inodes.visit(st):
                        dir_info = tf.gettarinfo(str(child_path), arcname=child_arc)
                        tf.addfile(dir_info)
                        stack.append((child_path, child_arc))
                elif entry.is_file(follow_symlinks=False):
                    file_info = tf.gettarinfo(str(child_path), arcname=child_arc)
                    with child_path.open("rb") as handle:
                        tf.addfile(file_info, handle)


@contextlib.contextmanager
def _open_tar_for_read(
    archive_path: Path,
    archive_format: ArchiveFormat,
) -> Iterator[tarfile.TarFile]:
    """Open a .tar.gz or .tar.zst archive cleanly via ExitStack for sequential read."""
    with contextlib.ExitStack() as stack:
        if archive_format == ArchiveFormat.TAR_GZ:
            yield stack.enter_context(tarfile.open(archive_path, mode="r:gz"))
            return

        if archive_format == ArchiveFormat.TAR_ZST:
            if not is_zstd_available():
                raise RuntimeError(
                    f"Cannot read '{archive_path}': optional 'zstandard' package is not installed."
                )
            import zstandard

            raw_fh = stack.enter_context(archive_path.open("rb"))
            decompressor = zstandard.ZstdDecompressor()
            zstd_reader = stack.enter_context(
                contextlib.closing(decompressor.stream_reader(raw_fh, closefd=False))
            )
            yield stack.enter_context(tarfile.open(fileobj=zstd_reader, mode="r|"))
            return

        raise ValueError(f"Unsupported tar archive format: {archive_format.value}")


@contextlib.contextmanager
def _open_tar_for_write(
    tmp_tar_path: Path,
    archive_format: ArchiveFormat,
) -> Iterator[tarfile.TarFile]:
    """Open a temporary .tar.gz or .tar.zst archive cleanly via ExitStack for streaming write."""
    with contextlib.ExitStack() as stack:
        if archive_format == ArchiveFormat.TAR_GZ:
            yield stack.enter_context(tarfile.open(tmp_tar_path, mode="w:gz"))
            return

        if archive_format == ArchiveFormat.TAR_ZST:
            import zstandard

            raw_fh = stack.enter_context(tmp_tar_path.open("wb"))
            zstd_writer = stack.enter_context(
                contextlib.closing(
                    zstandard.ZstdCompressor(level=3).stream_writer(raw_fh, closefd=False)
                )
            )
            yield stack.enter_context(tarfile.open(fileobj=zstd_writer, mode="w|"))
            return

        raise ValueError(f"Unsupported tar archive format: {archive_format.value}")


def _verify_tar_entries(
    archive_path: Path,
    archive_format: ArchiveFormat,
    entries: Sequence[ArchiveManifestEntry],
) -> dict[str, bool]:
    """Stream-verify every file/dir entry SHA-256 stored inside a tarball."""
    expected_by_rel = {entry.archive_rel_path: entry for entry in entries}
    dir_file_hashes: dict[str, list[tuple[str, str]]] = {
        entry.archive_rel_path: []
        for entry in entries
        if entry.kind == ItemKind.DIRECTORY.value
    }
    file_hashes: dict[str, str] = {}

    with _open_tar_for_read(archive_path, archive_format) as tf:
        for member in tf:
            if not member.isfile():
                continue
            member_name = _normalize_tar_member_name(member.name).as_posix()
            if member_name in ("MANIFEST.json", "MANIFEST.txt"):
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            try:
                member_sha = _hash_file_obj(extracted)
            finally:
                extracted.close()

            if member_name in expected_by_rel and expected_by_rel[member_name].kind == "file":
                file_hashes[member_name] = member_sha
                continue

            for rel_prefix, bucket in dir_file_hashes.items():
                prefix_slash = f"{rel_prefix}/"
                if member_name.startswith(prefix_slash):
                    inner_rel = member_name[len(prefix_slash) :]
                    bucket.append((inner_rel, member_sha))
                    break

    verified: dict[str, bool] = {}
    for entry in entries:
        if entry.kind == ItemKind.FILE.value:
            verified[entry.archive_rel_path] = file_hashes.get(entry.archive_rel_path) == entry.sha256
        else:
            computed = _compute_dir_sha256_from_file_hashes(
                dir_file_hashes.get(entry.archive_rel_path, [])
            )
            verified[entry.archive_rel_path] = computed == entry.sha256
    return verified


def _resolve_tar_targets(dest_dir: Path, effective_format: ArchiveFormat) -> tuple[Path, Path]:
    ext = ".tar.zst" if effective_format == ArchiveFormat.TAR_ZST else ".tar.gz"
    lower_name = dest_dir.name.lower()
    if lower_name.endswith((".tar.gz", ".tar.zst")):
        return (dest_dir.parent, dest_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return (dest_dir, dest_dir / f"yank_archive_{stamp}{ext}")


def archive_items(
    items: Sequence[ScanItem],
    dest_dir: Path,
    archive_format: ArchiveFormat = ArchiveFormat.MIRROR,
    dry_run: bool = False,
    progress_cb: ProgressCallback | None = None,
    *,
    safety_guard: SafetyGuard | None = None,
    notice_cb: NoticeCallback | None = None,
) -> tuple[list[ActionResult], Path | None, Path | None]:
    """Archive items into dest_dir using mirror, tar.zst, or tar.gz with SHA-256 verification."""
    if not items:
        return ([], None, None)

    effective_format = archive_format
    if effective_format == ArchiveFormat.TAR_ZST and not is_zstd_available():
        effective_format = ArchiveFormat.TAR_GZ
        msg = (
            "Optional 'zstandard' package is not installed; falling back from .tar.zst to .tar.gz."
        )
        warnings.warn(msg, RuntimeWarning, stacklevel=2)
        logger.warning(msg)
        if notice_cb is not None:
            notice_cb(msg)

    manifest_root, tar_file_path = (
        (dest_dir, None)
        if effective_format == ArchiveFormat.MIRROR
        else _resolve_tar_targets(dest_dir, effective_format)
    )
    guard = safety_guard or SafetyGuard(staging_dir=manifest_root)

    results_by_idx: dict[int, ActionResult] = {}
    valid_items: list[tuple[int, ScanItem]] = []

    for item_idx, item in enumerate(items):
        if item.read_only:
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=dry_run,
                error="Item is read-only and cannot be archived directly.",
            )
            continue
        try:
            guard.validate_target(item.path)
        except SafetyViolationError as exc:
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=dry_run,
                error=str(exc),
            )
            continue
        if not item.path.exists():
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=dry_run,
                error=f"Source path no longer exists: '{item.path}'",
            )
            continue
        valid_items.append((item_idx, item))

    if not valid_items:
        return ([results_by_idx[i] for i in range(len(items))], None, None)

    required_bytes = sum(max(0, item.size_bytes) for _, item in valid_items)
    has_space, needed_bytes, available_bytes = guard.check_free_space(
        manifest_root, required_bytes, effective_format
    )
    if not has_space:
        abort_msg = (
            f"Insufficient free space on target drive: required {needed_bytes} bytes, "
            f"available {available_bytes} bytes."
        )
        for item_idx, item in valid_items:
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=dry_run,
                error=abort_msg,
            )
        return ([results_by_idx[i] for i in range(len(items))], None, None)

    used_rel_paths: set[str] = set()
    rel_map: dict[int, str] = {
        item_idx: _unique_archive_rel_path(item, used_rel_paths)
        for item_idx, item in valid_items
    }

    if dry_run:
        total = len(valid_items)
        for step, (item_idx, item) in enumerate(valid_items, start=1):
            if progress_cb is not None:
                progress_cb(step, total, item.path)
            projected_dest = (
                str(manifest_root / rel_map[item_idx])
                if effective_format == ArchiveFormat.MIRROR
                else str(tar_file_path)
            )
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=True,
                dry_run=True,
                bytes_reclaimed=item.size_bytes,
                destination=projected_dest,
            )
        return ([results_by_idx[i] for i in range(len(items))], None, None)

    manifest_root.mkdir(parents=True, exist_ok=True)
    if effective_format == ArchiveFormat.MIRROR:
        manifest = ArchiveManifest(
            hostname=socket.gethostname(),
            yank_version=__version__,
            archive_format=ArchiveFormat.MIRROR,
            archive_location=str(manifest_root),
        )
        total = len(valid_items)
        for step, (item_idx, item) in enumerate(valid_items, start=1):
            if progress_cb is not None:
                progress_cb(step, total, item.path)
            rel_path = rel_map[item_idx]
            staged_path = manifest_root / rel_path
            try:
                src_sha = compute_sha256(item.path)
                if item.path.is_file():
                    staged_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item.path, staged_path, follow_symlinks=False)
                else:
                    _copy_tree_no_symlinks(item.path, staged_path)

                dst_sha = compute_sha256(staged_path)
                if dst_sha != src_sha:
                    if staged_path.exists():
                        _remove_source_no_symlinks(staged_path)
                    results_by_idx[item_idx] = ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=False,
                        error="SHA-256 verification failed after mirror copy; source left intact.",
                    )
                    continue

                _remove_source_no_symlinks(item.path)
                entry = ArchiveManifestEntry(
                    item_id=item.item_id,
                    original_path=str(item.path),
                    archive_rel_path=rel_path,
                    kind=(
                        ItemKind.FILE.value
                        if item.kind == ItemKind.FILE
                        else ItemKind.DIRECTORY.value
                    ),
                    size_bytes=item.size_bytes,
                    file_count=item.file_count,
                    original_mtime=item.last_modified.isoformat(),
                    sha256=src_sha,
                )
                manifest.entries.append(entry)
                manifest.total_size_bytes += item.size_bytes
                results_by_idx[item_idx] = ActionResult(
                    item_id=item.item_id,
                    path=str(item.path),
                    action=ActionType.ARCHIVE,
                    success=True,
                    dry_run=False,
                    bytes_reclaimed=item.size_bytes,
                    destination=str(staged_path),
                    sha256=src_sha,
                )
            except (OSError, SafetyViolationError) as exc:
                results_by_idx[item_idx] = ActionResult(
                    item_id=item.item_id,
                    path=str(item.path),
                    action=ActionType.ARCHIVE,
                    success=False,
                    dry_run=False,
                    error=str(exc),
                )

        if not manifest.entries:
            return ([results_by_idx[i] for i in range(len(items))], None, None)

        json_path, txt_path = _write_manifest_pair(manifest, manifest_root)
        return ([results_by_idx[i] for i in range(len(items))], json_path, txt_path)

    # Compressed tarball archive (.tar.gz or .tar.zst)
    assert tar_file_path is not None
    manifest = ArchiveManifest(
        hostname=socket.gethostname(),
        yank_version=__version__,
        archive_format=effective_format,
        archive_location=str(tar_file_path),
    )

    candidate_entries: list[tuple[int, ScanItem, ArchiveManifestEntry]] = []
    total = len(valid_items)

    fd, tmp_tar_name = tempfile.mkstemp(
        prefix=".yank_archive_",
        suffix=".tmp",
        dir=str(manifest_root),
    )
    os.close(fd)
    tmp_tar_path = Path(tmp_tar_name)

    try:
        with _open_tar_for_write(tmp_tar_path, effective_format) as tf:
            for step, (item_idx, item) in enumerate(valid_items, start=1):
                if progress_cb is not None:
                    progress_cb(step, total, item.path)
                rel_path = rel_map[item_idx]
                try:
                    src_sha = compute_sha256(item.path)
                    _add_item_to_tar(tf, item.path, rel_path)
                    entry = ArchiveManifestEntry(
                        item_id=item.item_id,
                        original_path=str(item.path),
                        archive_rel_path=rel_path,
                        kind=(
                            ItemKind.FILE.value
                            if item.kind == ItemKind.FILE
                            else ItemKind.DIRECTORY.value
                        ),
                        size_bytes=item.size_bytes,
                        file_count=item.file_count,
                        original_mtime=item.last_modified.isoformat(),
                        sha256=src_sha,
                    )
                    manifest.entries.append(entry)
                    manifest.total_size_bytes += item.size_bytes
                    candidate_entries.append((item_idx, item, entry))
                except (OSError, SafetyViolationError, tarfile.TarError) as exc:
                    results_by_idx[item_idx] = ActionResult(
                        item_id=item.item_id,
                        path=str(item.path),
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=False,
                        error=str(exc),
                    )

            if manifest.entries:
                manifest_json_bytes = (
                    json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False) + "\n"
                ).encode("utf-8")
                manifest_txt_bytes = _format_manifest_txt(manifest).encode("utf-8")
                _add_bytes_to_tar(tf, "MANIFEST.json", manifest_json_bytes)
                _add_bytes_to_tar(tf, "MANIFEST.txt", manifest_txt_bytes)

        if not manifest.entries:
            tmp_tar_path.unlink(missing_ok=True)
            return ([results_by_idx[i] for i in range(len(items))], None, None)

        os.replace(tmp_tar_path, tar_file_path)
    except BaseException:
        tmp_tar_path.unlink(missing_ok=True)
        raise

    verified_map = _verify_tar_entries(tar_file_path, effective_format, manifest.entries)
    for item_idx, item, entry in candidate_entries:
        if not verified_map.get(entry.archive_rel_path, False):
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=False,
                error="SHA-256 verification inside archive failed; source left intact.",
            )
            continue
        try:
            _remove_source_no_symlinks(item.path)
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=True,
                dry_run=False,
                bytes_reclaimed=item.size_bytes,
                destination=str(tar_file_path),
                sha256=entry.sha256,
            )
        except (OSError, SafetyViolationError) as exc:
            results_by_idx[item_idx] = ActionResult(
                item_id=item.item_id,
                path=str(item.path),
                action=ActionType.ARCHIVE,
                success=False,
                dry_run=False,
                error=str(exc),
            )

    json_path, txt_path = _write_manifest_pair(manifest, manifest_root)
    return ([results_by_idx[i] for i in range(len(items))], json_path, txt_path)


def _load_manifest_and_source(
    manifest_or_archive_path: Path,
) -> tuple[ArchiveManifest, Path]:
    """Load ArchiveManifest from MANIFEST.json, a staging dir, or an archive tarball."""
    target = Path(os.path.abspath(manifest_or_archive_path))
    if not target.exists():
        raise FileNotFoundError(f"Manifest or archive path not found: '{manifest_or_archive_path}'")

    if target.is_dir():
        manifest_file = target / "MANIFEST.json"
        if not manifest_file.is_file():
            raise FileNotFoundError(f"No MANIFEST.json found in staging directory '{target}'")
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        return (ArchiveManifest.from_dict(data), target)

    if target.suffix.lower() == ".json":
        data = json.loads(target.read_text(encoding="utf-8"))
        return (ArchiveManifest.from_dict(data), target.parent)

    lower = target.name.lower()
    if lower.endswith((".tar.gz", ".tar.zst")):
        fmt = ArchiveFormat.TAR_ZST if lower.endswith(".tar.zst") else ArchiveFormat.TAR_GZ
        with _open_tar_for_read(target, fmt) as tf:
            for member in tf:
                if not member.isfile():
                    continue
                member_name = _normalize_tar_member_name(member.name).as_posix()
                if member_name == "MANIFEST.json":
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    try:
                        data = json.loads(fh.read().decode("utf-8"))
                    finally:
                        fh.close()
                    return (ArchiveManifest.from_dict(data), target)

        sidecar = target.parent / "MANIFEST.json"
        if sidecar.is_file():
            data = json.loads(sidecar.read_text(encoding="utf-8"))
            return (ArchiveManifest.from_dict(data), target)

        raise FileNotFoundError(f"No embedded or sidecar MANIFEST.json found for '{target}'")

    raise ValueError(f"Unsupported manifest/archive path: '{manifest_or_archive_path}'")


def _normalize_tar_member_name(member_name: str) -> PurePosixPath:
    """Validate tar member path for traversal before removing leading './' segments."""
    raw = PurePosixPath(member_name)
    if raw.is_absolute() or ".." in raw.parts:
        raise SafetyViolationError(f"Unsafe path traversal in archive member '{member_name}'")
    parts = [part for part in raw.parts if part != "."]
    return PurePosixPath(*parts) if parts else PurePosixPath(".")


def _safe_manifest_rel_path(rel_path: str, base_dir: Path) -> Path:
    """Resolve a manifest relative path and ensure it stays within base_dir."""
    raw = PurePosixPath(rel_path)
    if raw.is_absolute() or ".." in raw.parts or not raw.parts:
        raise SafetyViolationError(f"Unsafe relative path in manifest: '{rel_path}'")
    candidate = base_dir / Path(*raw.parts)
    base_real = Path(os.path.realpath(base_dir))
    cand_real = Path(os.path.realpath(candidate))
    if cand_real != base_real and base_real not in cand_real.parents:
        raise SafetyViolationError(f"Manifest path escapes staging root: '{rel_path}'")
    return candidate


def _choose_renamed_destination(dest: Path) -> Path:
    idx = 0
    while True:
        suffix_tag = ".restored" if idx == 0 else f".restored_{idx}"
        if dest.suffix and dest.is_file():
            candidate = dest.with_name(f"{dest.stem}{suffix_tag}{dest.suffix}")
        else:
            candidate = dest.with_name(f"{dest.name}{suffix_tag}")
        if not candidate.exists() and not is_symlink_or_junction(candidate):
            return candidate
        idx += 1


def _safe_tar_member_relpath(member_name: str, entry_prefix: str) -> Path | None:
    clean = _normalize_tar_member_name(member_name)
    clean_str = clean.as_posix()
    if clean_str == entry_prefix:
        return Path(".")
    prefix_slash = f"{entry_prefix}/"
    if clean_str.startswith(prefix_slash):
        inner = clean_str[len(prefix_slash) :]
        return Path(*PurePosixPath(inner).parts) if inner else Path(".")
    return None


def _apply_mtime(path: Path, iso_mtime: str) -> None:
    try:
        ts = datetime.fromisoformat(iso_mtime).timestamp()
        os.utime(path, (ts, ts))
    except (ValueError, OSError):
        pass


def restore_archive(
    manifest_or_archive_path: Path,
    dry_run: bool = False,
    conflict_policy: ConflictPolicy = ConflictPolicy.SKIP,
    *,
    safety_guard: SafetyGuard | None = None,
) -> list[ActionResult]:
    """Restore items recorded in MANIFEST.json or an archive tarball with SHA-256 verification."""
    manifest, source_hint = _load_manifest_and_source(manifest_or_archive_path)
    guard = safety_guard or SafetyGuard()
    results: list[ActionResult] = []

    if manifest.archive_format == ArchiveFormat.MIRROR:
        mirror_base = (
            Path(manifest.archive_location)
            if Path(manifest.archive_location).is_dir()
            else source_hint
        )
        for entry in manifest.entries:
            orig_dest = Path(entry.original_path)
            try:
                guard.validate_target(orig_dest)
                staged_src = _safe_manifest_rel_path(entry.archive_rel_path, mirror_base)
            except SafetyViolationError as exc:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=dry_run,
                        error=str(exc),
                    )
                )
                continue

            if not staged_src.exists():
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=dry_run,
                        error=f"Staged source missing: '{staged_src}'",
                    )
                )
                continue

            try:
                staged_sha = compute_sha256(staged_src)
            except (OSError, SafetyViolationError) as exc:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=dry_run,
                        error=str(exc),
                    )
                )
                continue

            if staged_sha != entry.sha256:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=dry_run,
                        error="SHA-256 mismatch on staged mirror item; aborting restore.",
                    )
                )
                continue

            target_dest = orig_dest
            if orig_dest.exists() or is_symlink_or_junction(orig_dest):
                if conflict_policy == ConflictPolicy.SKIP:
                    results.append(
                        ActionResult(
                            item_id=entry.item_id,
                            path=entry.original_path,
                            action=ActionType.ARCHIVE,
                            success=False,
                            dry_run=dry_run,
                            error=f"Destination already exists (skipped): '{orig_dest}'",
                        )
                    )
                    continue
                if conflict_policy == ConflictPolicy.RENAME:
                    target_dest = _choose_renamed_destination(orig_dest)

            if dry_run:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=True,
                        dry_run=True,
                        bytes_reclaimed=entry.size_bytes,
                        destination=str(target_dest),
                        sha256=entry.sha256,
                    )
                )
                continue

            try:
                if target_dest == orig_dest and (
                    orig_dest.exists() or is_symlink_or_junction(orig_dest)
                ):
                    guard.validate_target(orig_dest)
                    _remove_source_no_symlinks(orig_dest)

                if staged_src.is_file():
                    target_dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(staged_src, target_dest, follow_symlinks=False)
                else:
                    _copy_tree_no_symlinks(staged_src, target_dest)

                restored_sha = compute_sha256(target_dest)
                if restored_sha != entry.sha256:
                    _remove_source_no_symlinks(target_dest)
                    results.append(
                        ActionResult(
                            item_id=entry.item_id,
                            path=entry.original_path,
                            action=ActionType.ARCHIVE,
                            success=False,
                            dry_run=False,
                            error="Post-restore SHA-256 verification failed.",
                        )
                    )
                    continue

                _apply_mtime(target_dest, entry.original_mtime)
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=True,
                        dry_run=False,
                        bytes_reclaimed=entry.size_bytes,
                        destination=str(target_dest),
                        sha256=restored_sha,
                    )
                )
            except (OSError, SafetyViolationError) as exc:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=False,
                        error=str(exc),
                    )
                )
        return results

    # Compressed tarball restore (.tar.gz or .tar.zst)
    archive_file = (
        source_hint
        if source_hint.is_file()
        else Path(manifest.archive_location)
    )
    if not archive_file.is_file():
        archive_file = source_hint / Path(manifest.archive_location).name
    if not archive_file.is_file():
        raise FileNotFoundError(f"Archive file not found for manifest: '{manifest.archive_location}'")

    verified_map = _verify_tar_entries(archive_file, manifest.archive_format, manifest.entries)
    resolved_targets: dict[str, tuple[ArchiveManifestEntry, Path]] = {}

    for entry in manifest.entries:
        orig_dest = Path(entry.original_path)
        try:
            guard.validate_target(orig_dest)
        except SafetyViolationError as exc:
            results.append(
                ActionResult(
                    item_id=entry.item_id,
                    path=entry.original_path,
                    action=ActionType.ARCHIVE,
                    success=False,
                    dry_run=dry_run,
                    error=str(exc),
                )
            )
            continue

        if not verified_map.get(entry.archive_rel_path, False):
            results.append(
                ActionResult(
                    item_id=entry.item_id,
                    path=entry.original_path,
                    action=ActionType.ARCHIVE,
                    success=False,
                    dry_run=dry_run,
                    error="SHA-256 verification inside archive failed; aborting restore.",
                )
            )
            continue

        target_dest = orig_dest
        if orig_dest.exists() or is_symlink_or_junction(orig_dest):
            if conflict_policy == ConflictPolicy.SKIP:
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=dry_run,
                        error=f"Destination already exists (skipped): '{orig_dest}'",
                    )
                )
                continue
            if conflict_policy == ConflictPolicy.RENAME:
                target_dest = _choose_renamed_destination(orig_dest)

        if dry_run:
            results.append(
                ActionResult(
                    item_id=entry.item_id,
                    path=entry.original_path,
                    action=ActionType.ARCHIVE,
                    success=True,
                    dry_run=True,
                    bytes_reclaimed=entry.size_bytes,
                    destination=str(target_dest),
                    sha256=entry.sha256,
                )
            )
            continue

        resolved_targets[entry.archive_rel_path] = (entry, target_dest)

    if dry_run or not resolved_targets:
        return results

    # Remove overwritten destinations only after all safety + archive SHA-256 checks pass
    for entry, target_dest in resolved_targets.values():
        if target_dest == Path(entry.original_path) and (
            target_dest.exists() or is_symlink_or_junction(target_dest)
        ):
            _remove_source_no_symlinks(target_dest)
        if entry.kind == ItemKind.DIRECTORY.value:
            target_dest.mkdir(parents=True, exist_ok=True)
        else:
            target_dest.parent.mkdir(parents=True, exist_ok=True)

    with _open_tar_for_read(archive_file, manifest.archive_format) as tf:
        for member in tf:
            if member.issym() or member.islnk() or member.isdev():
                continue
            member_clean = _normalize_tar_member_name(member.name)
            member_str = member_clean.as_posix()
            if member_str in ("MANIFEST.json", "MANIFEST.txt"):
                continue

            for prefix, (entry, target_dest) in resolved_targets.items():
                rel_sub = _safe_tar_member_relpath(member_str, prefix)
                if rel_sub is None:
                    continue
                out_path = target_dest if rel_sub == Path(".") else target_dest / rel_sub
                if member.isdir():
                    out_path.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    src_stream = tf.extractfile(member)
                    if src_stream is not None:
                        try:
                            with out_path.open("wb") as out_fh:
                                shutil.copyfileobj(src_stream, out_fh)
                        finally:
                            src_stream.close()
                        try:
                            os.utime(out_path, (member.mtime, member.mtime))
                        except OSError:
                            pass
                break

    for entry, target_dest in resolved_targets.values():
        try:
            restored_sha = compute_sha256(target_dest)
            if restored_sha != entry.sha256:
                _remove_source_no_symlinks(target_dest)
                results.append(
                    ActionResult(
                        item_id=entry.item_id,
                        path=entry.original_path,
                        action=ActionType.ARCHIVE,
                        success=False,
                        dry_run=False,
                        error="Post-restore SHA-256 verification failed.",
                    )
                )
                continue
            _apply_mtime(target_dest, entry.original_mtime)
            results.append(
                ActionResult(
                    item_id=entry.item_id,
                    path=entry.original_path,
                    action=ActionType.ARCHIVE,
                    success=True,
                    dry_run=False,
                    bytes_reclaimed=entry.size_bytes,
                    destination=str(target_dest),
                    sha256=restored_sha,
                )
            )
        except (OSError, SafetyViolationError) as exc:
            results.append(
                ActionResult(
                    item_id=entry.item_id,
                    path=entry.original_path,
                    action=ActionType.ARCHIVE,
                    success=False,
                    dry_run=False,
                    error=str(exc),
                )
            )

    return results
