"""Core data contracts and enumerations shared across all Yank layers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class ActionType(str, Enum):
    KEEP = "keep"
    TRASH = "trash"
    ARCHIVE = "archive"
    DELETE = "delete"


class ScanCategory(str, Enum):
    WEB_JS = "web_js"
    PYTHON = "python"
    COMPILED = "compiled"
    AI_ML = "ai_ml"
    SYSTEM_CACHE = "system_cache"
    CONTAINERS = "containers"
    LARGE_FILES = "large_files"
    CUSTOM = "custom"


class RiskLevel(str, Enum):
    SAFE = "safe"              # Fully regenerable (e.g., __pycache__, node_modules)
    MODERATE = "moderate"      # Re-downloadable / slow to rebuild (e.g., AI models, Docker cache)
    CAUTION = "caution"        # Non-regenerable or custom artifacts / dirty repo / large user file
    READ_ONLY = "read_only"    # Requires root or external tool; informational + copyable command only


class ArchiveFormat(str, Enum):
    MIRROR = "mirror"          # Uncompressed directory mirror (fastest)
    TAR_ZST = "tar.zst"        # Zstandard compressed tar (fallback tar.gz if zstandard missing)
    TAR_GZ = "tar.gz"          # Portable gzip compressed tar


class ConflictPolicy(str, Enum):
    SKIP = "skip"
    OVERWRITE = "overwrite"
    RENAME = "rename"


class ItemKind(str, Enum):
    DIRECTORY = "directory"
    FILE = "file"
    CONTAINER_RESOURCE = "container_resource"
    SYSTEM_RESOURCE = "system_resource"


@dataclass(frozen=True, slots=True)
class ScanRule:
    """Declarative rule defining a scannable developer or system target."""

    rule_id: str                                # Unique slug, e.g. "rust_target", "js_node_modules"
    name: str                                   # Display label, e.g. "Rust Build Target"
    category: ScanCategory
    patterns: tuple[str, ...]                   # Dir/file names or glob patterns, e.g. ("target",) or ("cmake-build-*",)
    kind: ItemKind = ItemKind.DIRECTORY
    required_siblings: tuple[str, ...] = ()     # Match ONLY if >=1 sibling exists in parent dir (e.g. ("Cargo.toml",))
    fixed_paths: tuple[str, ...] = ()           # Explicit home/system paths (supports ~), e.g. ("~/.cache/huggingface",)
    risk: RiskLevel = RiskLevel.SAFE
    warning_message: str | None = None          # Shown in inspector, e.g. "AI Models - Re-downloadable (large bandwidth)"
    prune_on_match: bool = True                 # Do NOT recurse inside matched folder for nested rules
    read_only_non_root: bool = False            # Mark read_only if os.geteuid() != 0
    cleanup_command: str | None = None          # Command hint for system/container resources
    enabled_by_default: bool = True


@dataclass(slots=True)
class ScanItem:
    """Single discovered reclaimable target."""

    item_id: str                                # Deterministic stable ID (sha256[:12] of canonical path or resource key)
    path: Path                                  # Absolute resolved Path (or virtual identifier path for container/system)
    name: str                                   # Short display name (e.g. "node_modules", "ollama/models")
    category: ScanCategory
    rule_id: str                                # Matching ScanRule.rule_id or "large_file" / "docker_*"
    kind: ItemKind
    size_bytes: int                             # Exact recursive byte size (>= 0)
    file_count: int = 0                         # Number of files inside (1 for single file, 0 for virtual resource)
    last_modified: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    parent_project: str = ""                    # Parent project folder name (or "System" / "Docker")
    has_git: bool = False                       # True if parent project contains a .git directory/file
    is_git_dirty: bool = False                  # True if parent git repo has uncommitted changes
    within_grace_period: bool = False           # True if modified within AppConfig.grace_period_days
    risk: RiskLevel = RiskLevel.SAFE
    warning_message: str | None = None
    read_only: bool = False                     # True if item cannot be mutated directly by Yank
    cleanup_command: str | None = None          # Shell command for container/system cleanup if applicable
    action: ActionType = ActionType.KEEP        # Always defaults to KEEP

    @property
    def age_days(self) -> int:
        modified = self.last_modified
        if modified.tzinfo is None:
            modified = modified.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - modified
        return max(0, delta.days)

    def to_dict(self) -> dict[str, Any]:
        """Serialize for --json CLI output."""
        return {
            "item_id": self.item_id,
            "path": str(self.path),
            "name": self.name,
            "category": self.category.value,
            "rule_id": self.rule_id,
            "kind": self.kind.value,
            "size_bytes": self.size_bytes,
            "file_count": self.file_count,
            "last_modified": self.last_modified.isoformat(),
            "age_days": self.age_days,
            "parent_project": self.parent_project,
            "has_git": self.has_git,
            "is_git_dirty": self.is_git_dirty,
            "within_grace_period": self.within_grace_period,
            "risk": self.risk.value,
            "warning_message": self.warning_message,
            "read_only": self.read_only,
            "cleanup_command": self.cleanup_command,
            "action": self.action.value,
        }


@dataclass(slots=True)
class ScanStats:
    """Live aggregate scan telemetry."""

    scanned_dirs: int = 0
    scanned_files: int = 0
    matched_items: int = 0
    total_reclaimable_bytes: int = 0
    skipped_protected: int = 0
    skipped_symlinks: int = 0
    skipped_permissions: int = 0
    elapsed_seconds: float = 0.0
    cancelled: bool = False


@dataclass(slots=True)
class ArchiveManifestEntry:
    """Single item recorded inside MANIFEST.json."""

    item_id: str
    original_path: str                          # Absolute POSIX path prior to archiving
    archive_rel_path: str                       # Relative path inside staging dir or tarball
    kind: str                                   # "directory" or "file"
    size_bytes: int
    file_count: int
    original_mtime: str                         # ISO-8601 UTC timestamp
    sha256: str                                 # File SHA-256 or deterministic directory Merkle-style SHA-256


@dataclass(slots=True)
class ArchiveManifest:
    """Machine-readable archive manifest written as MANIFEST.json (paired with MANIFEST.txt)."""

    schema_version: str = "1.0"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hostname: str = ""
    yank_version: str = "0.2.0"
    archive_format: ArchiveFormat = ArchiveFormat.MIRROR
    archive_location: str = ""                  # Path to staging dir or .tar.zst/.tar.gz file
    total_size_bytes: int = 0
    entries: list[ArchiveManifestEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "hostname": self.hostname,
            "yank_version": self.yank_version,
            "archive_format": self.archive_format.value,
            "archive_location": self.archive_location,
            "total_size_bytes": self.total_size_bytes,
            "entries": [
                {
                    "item_id": e.item_id,
                    "original_path": e.original_path,
                    "archive_rel_path": e.archive_rel_path,
                    "kind": e.kind,
                    "size_bytes": e.size_bytes,
                    "file_count": e.file_count,
                    "original_mtime": e.original_mtime,
                    "sha256": e.sha256,
                }
                for e in self.entries
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArchiveManifest:
        entries = [
            ArchiveManifestEntry(
                item_id=str(e["item_id"]),
                original_path=str(e["original_path"]),
                archive_rel_path=str(e["archive_rel_path"]),
                kind=str(e["kind"]),
                size_bytes=int(e["size_bytes"]),
                file_count=int(e["file_count"]),
                original_mtime=str(e["original_mtime"]),
                sha256=str(e["sha256"]),
            )
            for e in data.get("entries", [])
        ]
        version_val = data.get("yank_version", data.get("devsweep_version", "0.2.0"))
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            created_at=str(data["created_at"]),
            hostname=str(data.get("hostname", "")),
            yank_version=str(version_val),
            archive_format=ArchiveFormat(data["archive_format"]),
            archive_location=str(data["archive_location"]),
            total_size_bytes=int(data.get("total_size_bytes", 0)),
            entries=entries,
        )


@dataclass(slots=True)
class AppConfig:
    """Persistent user configuration stored in ~/.config/yank/config.toml."""

    default_staging_dir: str = "~/Yank_Staging"
    theme: str = "tokyo-night"                  # "tokyo-night" | "catppuccin-mocha" | "nord" | "high-contrast"
    grace_period_days: int = 7                  # Protect/dim items modified within last N days
    large_file_min_mb: int = 500                # Threshold for Large Forgotten Files tab (MiB)
    default_archive_format: str = "mirror"      # "mirror" | "tar.zst" | "tar.gz"
    include_system_caches: bool = True
    include_ai_caches: bool = True
    include_containers: bool = True
    include_large_files: bool = True
    allow_permanent_delete: bool = False        # Must be explicitly opted in per session or config
    custom_targets: list[str] = field(default_factory=list)
    ignored_paths: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ActionResult:
    """Execution outcome for a single ScanItem."""

    item_id: str
    path: str
    action: ActionType
    success: bool
    dry_run: bool
    bytes_reclaimed: int = 0
    destination: str | None = None              # Staging path / tarball path if ARCHIVE
    sha256: str | None = None                   # Integrity digest if ARCHIVE
    error: str | None = None                    # Human-readable failure reason if success=False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass(slots=True)
class BatchExecutionSummary:
    """Aggregate summary returned after executing a batch of actions."""

    dry_run: bool
    started_at: str
    finished_at: str
    results: list[ActionResult] = field(default_factory=list)
    manifest_json_path: Path | None = None
    manifest_txt_path: Path | None = None
    total_reclaimed_bytes: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    aborted_reason: str | None = None           # e.g. "Insufficient free space on target drive"
