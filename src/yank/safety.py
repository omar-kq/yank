"""Safety guardrails: hard-blocked paths, symlinks, .yankignore, grace period, git & disk checks."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import pathspec

from yank.config import get_global_ignore_path, is_wsl2, is_wsl_drvfs_path
from yank.models import AppConfig, ArchiveFormat

# Directories whose entire subtree must never be modified or deleted by Yank.
HARD_BLOCKED_POSIX_TREES: frozenset[str] = frozenset(
    {
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib64",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/usr",
        "/var",
    }
)

# Exact mount/root directories that must never be targeted directly.
HARD_BLOCKED_EXACT_POSIX: frozenset[str] = frozenset({"/", "/home", "/mnt", "/media"})

# Non-source directories excluded when inspecting a parent project's latest activity mtime.
_ARTIFACT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".next",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
        ".svelte-kit",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "target",
        ".gradle",
        "dist",
        "build",
    }
)


class SafetyViolationError(Exception):
    """Raised when an operation targets a protected, symlinked, or unsafe path."""


def _normalize_posix(path_str: str) -> str:
    stripped = path_str.rstrip("/")
    return stripped if stripped else "/"


def _is_posix_subpath(candidate: str, root: str) -> bool:
    if root == "/":
        return candidate == "/"
    return candidate == root or candidate.startswith(f"{root}/")


def _windows_blocked_trees() -> tuple[Path, ...]:
    if os.name != "nt":
        return ()
    candidates: list[Path] = []
    for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val).resolve(strict=False))
    return tuple(candidates)


_NT_JUNCTION_TAGS: frozenset[int] = frozenset(
    {
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    }
)


def is_symlink_or_junction(
    target: Path | os.DirEntry[str],
    *,
    is_windows: bool | None = None,
) -> bool:
    """Return True for symlinks and Windows NTFS directory junctions."""
    try:
        if target.is_symlink():
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return True

    is_junction_fn = getattr(target, "is_junction", None)
    if callable(is_junction_fn):
        try:
            if bool(is_junction_fn()):
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    check_nt = (os.name == "nt") if is_windows is None else is_windows
    if check_nt:
        try:
            st = (
                os.lstat(target)
                if isinstance(target, Path)
                else target.stat(follow_symlinks=False)
            )
        except FileNotFoundError:
            return False
        except OSError:
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            reparse_tag = getattr(st, "st_reparse_tag", 0)
            if reparse_tag in _NT_JUNCTION_TAGS:
                return True
    return False


class InodeTracker:
    """Tracks visited (st_dev, st_ino) pairs to guard against hardlinks and mount loops."""

    def __init__(self) -> None:
        self._seen: set[tuple[int, int]] = set()

    def visit(self, stat_result: os.stat_result) -> bool:
        """Record an inode and return True if it has not been visited yet."""
        if stat_result.st_ino == 0:
            return True
        key = (stat_result.st_dev, stat_result.st_ino)
        if key in self._seen:
            return False
        self._seen.add(key)
        return True


@dataclass(frozen=True, slots=True)
class _ScopedSpec:
    base_dir: Path
    spec: pathspec.PathSpec


class IgnoreMatcher:
    """Gitignore-style matcher combining global ignore, .yankignore files, and config rules."""

    def __init__(
        self,
        scan_root: Path | None = None,
        *,
        global_spec: pathspec.PathSpec | None = None,
        root_spec: pathspec.PathSpec | None = None,
        scoped_specs: tuple[_ScopedSpec, ...] = (),
        absolute_paths: tuple[Path, ...] = (),
    ) -> None:
        self.scan_root = scan_root
        self._global_spec = global_spec
        self._root_spec = root_spec
        self._scoped_specs = scoped_specs
        self._absolute_paths = absolute_paths

    @classmethod
    def from_sources(
        cls,
        *,
        scan_root: Path | None = None,
        global_ignore_path: Path | None = None,
        ignored_paths: list[str] | None = None,
    ) -> IgnoreMatcher:
        """Load ignore patterns from global ignore, root .yankignore, and AppConfig."""
        global_file = global_ignore_path or get_global_ignore_path()
        global_lines = cls._read_ignore_file(global_file)

        config_patterns: list[str] = []
        abs_paths: list[Path] = []
        for entry in ignored_paths or []:
            raw = entry.strip()
            if not raw or raw.startswith("#"):
                continue
            expanded = os.path.expanduser(raw)
            if os.path.isabs(expanded) or (len(expanded) >= 2 and expanded[1] == ":"):
                abs_paths.append(Path(os.path.abspath(expanded)))
            else:
                config_patterns.append(raw)

        combined_global = global_lines + config_patterns
        global_spec = (
            pathspec.PathSpec.from_lines("gitwildmatch", combined_global)
            if combined_global
            else None
        )

        root_spec: pathspec.PathSpec | None = None
        if scan_root is not None:
            root_ignore = scan_root / ".yankignore"
            root_lines = cls._read_ignore_file(root_ignore)
            if root_lines:
                root_spec = pathspec.PathSpec.from_lines("gitwildmatch", root_lines)

        return cls(
            scan_root=scan_root,
            global_spec=global_spec,
            root_spec=root_spec,
            scoped_specs=(),
            absolute_paths=tuple(abs_paths),
        )

    @staticmethod
    def _read_ignore_file(path: Path) -> list[str]:
        try:
            if is_symlink_or_junction(path) or not path.is_file():
                return []
            return path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []

    def with_directory(self, directory: Path) -> IgnoreMatcher:
        """Return an IgnoreMatcher updated with directory/.yankignore if present."""
        if self.scan_root is not None and directory == self.scan_root:
            return self
        ignore_file = directory / ".yankignore"
        lines = self._read_ignore_file(ignore_file)
        if not lines:
            return self
        spec = pathspec.PathSpec.from_lines("gitwildmatch", lines)
        return IgnoreMatcher(
            scan_root=self.scan_root,
            global_spec=self._global_spec,
            root_spec=self._root_spec,
            scoped_specs=self._scoped_specs + (_ScopedSpec(base_dir=directory, spec=spec),),
            absolute_paths=self._absolute_paths,
        )

    @staticmethod
    def _matches_spec(spec: pathspec.PathSpec, rel_posix: str, is_dir: bool) -> bool:
        if spec.match_file(rel_posix):
            return True
        return bool(is_dir and spec.match_file(f"{rel_posix}/"))

    def is_ignored(self, path: Path, is_dir: bool = False) -> bool:
        """Return True if path matches any configured ignore rule."""
        abs_path = Path(os.path.abspath(path))
        for ignored_abs in self._absolute_paths:
            if abs_path == ignored_abs or ignored_abs in abs_path.parents:
                return True

        rel_from_root: str
        if self.scan_root is not None:
            try:
                rel_from_root = abs_path.relative_to(
                    Path(os.path.abspath(self.scan_root))
                ).as_posix()
            except ValueError:
                rel_from_root = abs_path.as_posix().lstrip("/")
        else:
            rel_from_root = abs_path.name

        if rel_from_root and rel_from_root != ".":
            if self._global_spec is not None and self._matches_spec(
                self._global_spec, rel_from_root, is_dir
            ):
                return True
            if self._root_spec is not None and self._matches_spec(
                self._root_spec, rel_from_root, is_dir
            ):
                return True
        elif self._global_spec is not None and self._matches_spec(
            self._global_spec, abs_path.name, is_dir
        ):
            return True

        for scoped in self._scoped_specs:
            try:
                scoped_rel = abs_path.relative_to(
                    Path(os.path.abspath(scoped.base_dir))
                ).as_posix()
            except ValueError:
                continue
            if scoped_rel and scoped_rel != "." and self._matches_spec(
                scoped.spec, scoped_rel, is_dir
            ):
                return True

        return False


class SafetyGuard:
    """Enforces all filesystem, symlink, git, grace-period, and free-space safety invariants."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        scan_root: Path | None = None,
        staging_dir: Path | None = None,
        home_dir: Path | None = None,
        global_ignore_path: Path | None = None,
        ignore_matcher: IgnoreMatcher | None = None,
        wsl2_override: bool | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self.scan_root = Path(os.path.abspath(scan_root)) if scan_root is not None else None
        self.staging_dir = Path(os.path.abspath(staging_dir)) if staging_dir is not None else None
        self.home_dir = home_dir or Path.home()
        self._wsl2 = is_wsl2() if wsl2_override is None else wsl2_override
        self._windows_blocked = _windows_blocked_trees()
        self._git_cache: dict[Path, bool] = {}
        self._git_lock = threading.Lock()
        self.ignore_matcher = ignore_matcher or IgnoreMatcher.from_sources(
            scan_root=self.scan_root,
            global_ignore_path=global_ignore_path,
            ignored_paths=self.config.ignored_paths,
        )

    def validate_target(self, path: Path) -> Path:
        """Validate a target path for archival or deletion; raise SafetyViolationError if unsafe."""
        raw_posix = _normalize_posix(path.as_posix())
        abs_path = Path(os.path.abspath(path))
        abs_posix = _normalize_posix(abs_path.as_posix())
        resolved_path = Path(os.path.realpath(abs_path))
        resolved_posix = _normalize_posix(resolved_path.as_posix())

        # 1. Symlink / NTFS junction checks (never follow or delete links)
        if is_symlink_or_junction(path) or is_symlink_or_junction(abs_path):
            raise SafetyViolationError(
                f"Refusing symlink/junction target '{path}': links are never followed or deleted."
            )

        # Reject targets with symlinked or junction components below scan_root
        if self.scan_root is not None:
            try:
                rel_parts = abs_path.relative_to(self.scan_root).parts
                probe = self.scan_root
                for part in rel_parts:
                    probe = probe / part
                    if is_symlink_or_junction(probe):
                        raise SafetyViolationError(
                            f"Refusing path traversing symlink/junction component '{probe}'."
                        )
            except ValueError:
                pass

        # 2. Never touch .git directories or anything inside .git
        if ".git" in path.parts or ".git" in abs_path.parts or ".git" in resolved_path.parts:
            raise SafetyViolationError(
                f"Refusing VCS-protected path '{path}': '.git' internals are protected."
            )

        # 3. Hard-blocked POSIX system paths & mount roots (checked on raw, abs, and resolved)
        for posix_candidate in (raw_posix, abs_posix, resolved_posix):
            if posix_candidate in HARD_BLOCKED_EXACT_POSIX:
                raise SafetyViolationError(
                    f"Refusing protected system/mount root '{path}'."
                )
            for blocked_tree in HARD_BLOCKED_POSIX_TREES:
                if _is_posix_subpath(posix_candidate, blocked_tree):
                    raise SafetyViolationError(
                        f"Refusing protected system path '{path}' (inside '{blocked_tree}')."
                    )

        # 4. Windows drive roots and OS directories
        if abs_path.parent == abs_path or resolved_path.parent == resolved_path:
            raise SafetyViolationError(f"Refusing filesystem root '{path}'.")
        for win_blocked in self._windows_blocked:
            if resolved_path == win_blocked or win_blocked in resolved_path.parents:
                raise SafetyViolationError(
                    f"Refusing protected Windows system directory '{path}'."
                )

        # 5. User home directory itself must never be targeted
        protected_homes = {
            Path(os.path.abspath(self.home_dir)),
            Path(os.path.realpath(self.home_dir)),
            Path(os.path.abspath(Path.home())),
            Path(os.path.realpath(Path.home())),
        }
        if abs_path in protected_homes or resolved_path in protected_homes:
            raise SafetyViolationError(
                f"Refusing user home directory '{path}' as a direct target."
            )

        # 6. Mount point roots (e.g. /mnt/usb, /media/user/disk)
        if abs_path.exists() and os.path.ismount(abs_path):
            raise SafetyViolationError(f"Refusing mount point root '{path}'.")
        if resolved_path.exists() and os.path.ismount(resolved_path):
            raise SafetyViolationError(f"Refusing mount point root '{path}'.")

        # 7. Prevent self-archiving / staging recursion
        if self.staging_dir is not None:
            staging_real = Path(os.path.realpath(self.staging_dir))
            if (
                resolved_path == staging_real
                or staging_real in resolved_path.parents
                or resolved_path in staging_real.parents
            ):
                raise SafetyViolationError(
                    f"Refusing path '{path}' overlapping active staging directory "
                    f"'{self.staging_dir}'."
                )

        return abs_path

    def is_protected_path(self, path: Path) -> bool:
        """Non-throwing helper returning True if path violates safety rules."""
        try:
            self.validate_target(path)
        except SafetyViolationError:
            return True
        return False

    def should_skip_wsl_drvfs(self, path: Path) -> bool:
        """Skip /mnt/<drive> during traversal unless scan_root explicitly resides inside it."""
        if not self._wsl2 or os.name == "nt":
            return False
        if not is_wsl_drvfs_path(path):
            return False
        return not (self.scan_root is not None and is_wsl_drvfs_path(self.scan_root))

    def is_ignored(self, path: Path, is_dir: bool = False) -> bool:
        """Return True if path is matched by .yankignore or AppConfig.ignored_paths."""
        return self.ignore_matcher.is_ignored(path, is_dir=is_dir)

    def inspect_git_status(
        self,
        target_dir: Path,
        scan_root: Path | None = None,
    ) -> tuple[bool, bool]:
        """Return (has_git, is_git_dirty) for the parent project of target_dir."""
        bound = scan_root or self.scan_root
        repo_root = self._find_git_root(target_dir.parent, bound)
        if repo_root is None:
            return (False, False)

        repo_key = Path(os.path.realpath(repo_root))
        with self._git_lock:
            if repo_key in self._git_cache:
                return (True, self._git_cache[repo_key])

        dirty = self._run_git_status(repo_root)
        with self._git_lock:
            self._git_cache[repo_key] = dirty
        return (True, dirty)

    @staticmethod
    def _find_git_root(start_dir: Path, scan_root: Path | None) -> Path | None:
        current = Path(os.path.abspath(start_dir))
        stop_at = Path(os.path.abspath(scan_root)) if scan_root is not None else current

        while True:
            git_marker = current / ".git"
            if git_marker.exists():
                return current
            if current == stop_at or current.parent == current:
                break
            if scan_root is not None and stop_at not in current.parents:
                break
            current = current.parent
        return None

    @staticmethod
    def _run_git_status(repo_root: Path) -> bool:
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False
        if proc.returncode != 0:
            return False
        return bool(proc.stdout.strip())

    def evaluate_grace_period(
        self,
        target_path: Path,
        target_mtime: datetime,
        *,
        is_project_artifact: bool = True,
    ) -> tuple[datetime, bool]:
        """Compute effective last_modified and whether target falls within grace_period_days."""
        effective_mtime = target_mtime
        if effective_mtime.tzinfo is None:
            effective_mtime = effective_mtime.replace(tzinfo=timezone.utc)

        if is_project_artifact:
            project_mtime = self._latest_project_activity_mtime(target_path.parent)
            if project_mtime is not None and project_mtime > effective_mtime:
                effective_mtime = project_mtime

        if self.config.grace_period_days <= 0:
            return (effective_mtime, False)

        age_days = max(0, (datetime.now(timezone.utc) - effective_mtime).days)
        return (effective_mtime, age_days < self.config.grace_period_days)

    @staticmethod
    def _latest_project_activity_mtime(project_dir: Path) -> datetime | None:
        latest_ts: float | None = None

        git_index = project_dir / ".git" / "index"
        try:
            if not is_symlink_or_junction(git_index) and git_index.exists():
                latest_ts = git_index.lstat().st_mtime
        except OSError:
            pass

        # Sample non-artifact files in project root and direct src/ directory without deep traversal.
        probe_dirs: list[Path] = [project_dir]
        src_dir = project_dir / "src"
        try:
            if src_dir.is_dir() and not is_symlink_or_junction(src_dir):
                probe_dirs.append(src_dir)
        except OSError:
            pass

        checked = 0
        for probe in probe_dirs:
            try:
                with os.scandir(probe) as it:
                    for entry in it:
                        if checked >= 200:
                            break
                        if entry.name in _ARTIFACT_SKIP_DIRS:
                            continue
                        try:
                            if is_symlink_or_junction(entry):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                checked += 1
                                st = entry.stat(follow_symlinks=False)
                                if latest_ts is None or st.st_mtime > latest_ts:
                                    latest_ts = st.st_mtime
                        except OSError:
                            continue
            except OSError:
                continue

        if latest_ts is None:
            return None
        return datetime.fromtimestamp(latest_ts, tz=timezone.utc)

    @staticmethod
    def check_free_space(
        dest_dir: Path,
        required_bytes: int,
        archive_format: ArchiveFormat = ArchiveFormat.MIRROR,
    ) -> tuple[bool, int, int]:
        """Verify destination drive has sufficient space plus safety headroom.

        Returns (has_enough_space, required_with_headroom, available_bytes).
        """
        clamped = max(0, required_bytes)
        pct = 105 if archive_format == ArchiveFormat.MIRROR else 110
        needed = (clamped * pct + 99) // 100

        probe = Path(os.path.abspath(dest_dir))
        while not probe.exists():
            if probe.parent == probe:
                break
            probe = probe.parent

        available = shutil.disk_usage(probe).free
        return (available >= needed, needed, available)
