"""Typer CLI entrypoint for Yank (TUI launcher, headless scan, restore, history, config)."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from typer.core import TyperGroup

from yank import __version__
from yank.archive import restore_archive
from yank.config import (
    VALID_THEMES,
    ConfigError,
    get_config_path,
    load_config,
    save_config,
)
from yank.history import read_history
from yank.models import AppConfig, ConflictPolicy, ScanCategory, ScanItem, ScanStats
from yank.scanner import AsyncScanOrchestrator
from yank.updater import InstallMethod, UpdateError, check_for_update, perform_update

_SIZE_ARG_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B|[KMGT])?\s*$", re.IGNORECASE)
_AGE_ARG_RE = re.compile(r"^\s*([0-9]+)\s*([dwm]?)\s*$", re.IGNORECASE)

_SIZE_FACTORS: dict[str, int] = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "KIB": 1024,
    "M": 1024**2,
    "MB": 1024**2,
    "MIB": 1024**2,
    "G": 1024**3,
    "GB": 1024**3,
    "GIB": 1024**3,
    "T": 1024**4,
    "TB": 1024**4,
    "TIB": 1024**4,
}

_CATEGORY_ALIASES: dict[str, ScanCategory] = {
    "web": ScanCategory.WEB_JS,
    "web_js": ScanCategory.WEB_JS,
    "js": ScanCategory.WEB_JS,
    "node": ScanCategory.WEB_JS,
    "py": ScanCategory.PYTHON,
    "python": ScanCategory.PYTHON,
    "compiled": ScanCategory.COMPILED,
    "rust": ScanCategory.COMPILED,
    "go": ScanCategory.COMPILED,
    "cpp": ScanCategory.COMPILED,
    "c++": ScanCategory.COMPILED,
    "jvm": ScanCategory.COMPILED,
    "java": ScanCategory.COMPILED,
    "gradle": ScanCategory.COMPILED,
    "ai": ScanCategory.AI_ML,
    "ai_ml": ScanCategory.AI_ML,
    "ml": ScanCategory.AI_ML,
    "sys": ScanCategory.SYSTEM_CACHE,
    "system": ScanCategory.SYSTEM_CACHE,
    "system_cache": ScanCategory.SYSTEM_CACHE,
    "container": ScanCategory.CONTAINERS,
    "containers": ScanCategory.CONTAINERS,
    "docker": ScanCategory.CONTAINERS,
    "podman": ScanCategory.CONTAINERS,
    "large": ScanCategory.LARGE_FILES,
    "large_files": ScanCategory.LARGE_FILES,
    "custom": ScanCategory.CUSTOM,
}

_SUBCOMMANDS = frozenset({"scan", "restore", "history", "config", "update"})


def format_bytes(size_bytes: int) -> str:
    """Format byte count into human-readable IEC units."""
    value = float(max(0, size_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{size_bytes} B"


def parse_size_bytes(raw: str) -> int:
    """Parse CLI --min-size strings like '0', '1K', '100M', '1.5G' into bytes."""
    match = _SIZE_ARG_RE.match(raw)
    if not match:
        raise typer.BadParameter(f"Invalid size value '{raw}'. Examples: 500K, 100M, 2G.")
    amount = float(match.group(1))
    unit = (match.group(2) or "").upper()
    factor = _SIZE_FACTORS.get(unit)
    if factor is None:
        raise typer.BadParameter(f"Unsupported size unit in '{raw}'.")
    return max(0, int(amount * factor))


def parse_older_than_days(raw: str) -> int:
    """Parse CLI --older-than strings like '0d', '14d', '2w', '1m' into days."""
    match = _AGE_ARG_RE.match(raw)
    if not match:
        raise typer.BadParameter(f"Invalid age value '{raw}'. Examples: 0d, 14d, 2w, 1m.")
    count = int(match.group(1))
    unit = match.group(2).lower()
    multiplier = {"": 1, "d": 1, "w": 7, "m": 30}[unit]
    return max(0, count * multiplier)


def parse_categories(raw: str | None) -> set[ScanCategory] | None:
    """Parse comma-separated category names/aliases into ScanCategory values."""
    if raw is None or not raw.strip():
        return None
    selected: set[ScanCategory] = set()
    for token in raw.split(","):
        key = token.strip().lower()
        if not key:
            continue
        cat = _CATEGORY_ALIASES.get(key)
        if cat is None:
            valid = ", ".join(sorted(c.value for c in ScanCategory))
            raise typer.BadParameter(
                f"Unknown category '{token.strip()}'. Valid categories: {valid}"
            )
        selected.add(cat)
    return selected or None


class DefaultTUIGroup(TyperGroup):
    """Typer group that routes `yank [PATH]` to the default TUI launcher."""

    def resolve_command(
        self, ctx: Any, args: list[str]
    ) -> tuple[str | None, Any, list[str]]:
        if args and args[0] not in _SUBCOMMANDS and not args[0].startswith("-"):
            cmd = self.get_command(ctx, "_tui")
            return ("_tui", cmd, args)
        return super().resolve_command(ctx, args)


app = typer.Typer(
    cls=DefaultTUIGroup,
    name="yank",
    help="Modern Linux Developer Disk Cleaner, Archiver & System Bloat TUI/CLI.",
    invoke_without_command=True,
    no_args_is_help=False,
)


def _stats_to_dict(stats: ScanStats) -> dict[str, Any]:
    return {
        "scanned_dirs": stats.scanned_dirs,
        "scanned_files": stats.scanned_files,
        "matched_items": stats.matched_items,
        "total_reclaimable_bytes": stats.total_reclaimable_bytes,
        "skipped_protected": stats.skipped_protected,
        "skipped_symlinks": stats.skipped_symlinks,
        "skipped_permissions": stats.skipped_permissions,
        "elapsed_seconds": round(stats.elapsed_seconds, 4),
        "cancelled": stats.cancelled,
    }


def _load_effective_config(
    *,
    theme: str | None = None,
    no_system: bool = False,
    no_containers: bool = False,
    no_ai: bool = False,
) -> AppConfig:
    try:
        cfg = load_config()
    except ConfigError as exc:
        raise typer.BadParameter(str(exc)) from exc

    if theme is not None:
        if theme not in VALID_THEMES:
            raise typer.BadParameter(
                f"Invalid theme '{theme}'. Choose from: {', '.join(VALID_THEMES)}"
            )
        cfg.theme = theme
    if no_system:
        cfg.include_system_caches = False
    if no_containers:
        cfg.include_containers = False
    if no_ai:
        cfg.include_ai_caches = False
    return cfg


def _launch_tui(
    target_path: Path,
    *,
    config: AppConfig,
    dry_run: bool,
    min_size_bytes: int,
    older_than_days: int,
) -> None:
    from yank.ui.app import YankApp

    tui = YankApp(
        scan_root=target_path,
        config=config,
        dry_run=dry_run,
        min_size_bytes=min_size_bytes,
        older_than_days=older_than_days,
    )
    tui.run()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"yank {__version__}")
        raise typer.Exit(code=0)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Simulate all actions safely.")
    ] = False,
    theme: Annotated[str | None, typer.Option("--theme", help="Override TUI theme.")] = None,
    min_size: Annotated[
        str, typer.Option("--min-size", help="Minimum item size (e.g. 10M).")
    ] = "0",
    older_than: Annotated[
        str, typer.Option("--older-than", help="Minimum age (e.g. 14d).")
    ] = "0d",
    no_system: Annotated[
        bool, typer.Option("--no-system", help="Skip Linux system caches.")
    ] = False,
    no_containers: Annotated[
        bool, typer.Option("--no-containers", help="Skip Docker/Podman inspection.")
    ] = False,
    no_ai: Annotated[
        bool, typer.Option("--no-ai", help="Skip AI/ML model caches.")
    ] = False,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show Yank version and exit.",
        ),
    ] = None,
) -> None:
    """Launch Yank interactive TUI when invoked without a subcommand."""
    _ = version
    if ctx.invoked_subcommand is not None:
        return

    cfg = _load_effective_config(
        theme=theme,
        no_system=no_system,
        no_containers=no_containers,
        no_ai=no_ai,
    )
    min_bytes = parse_size_bytes(min_size)
    age_days = parse_older_than_days(older_than)
    _launch_tui(
        Path.cwd(),
        config=cfg,
        dry_run=dry_run,
        min_size_bytes=min_bytes,
        older_than_days=age_days,
    )


@app.command(name="_tui", hidden=True)
def tui_with_path(
    ctx: typer.Context,
    path: Annotated[
        Path | None, typer.Argument(help="Target directory to scan in TUI.")
    ] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    theme: Annotated[str | None, typer.Option("--theme")] = None,
    min_size: Annotated[str, typer.Option("--min-size")] = "0",
    older_than: Annotated[str, typer.Option("--older-than")] = "0d",
    no_system: Annotated[bool, typer.Option("--no-system")] = False,
    no_containers: Annotated[bool, typer.Option("--no-containers")] = False,
    no_ai: Annotated[bool, typer.Option("--no-ai")] = False,
) -> None:
    """Internal hidden command allowing `yank [PATH]` alongside subcommands."""
    parent_params = ctx.parent.params if ctx.parent else {}
    eff_theme = theme or parent_params.get("theme")
    eff_dry_run = dry_run or bool(parent_params.get("dry_run", False))
    eff_no_system = no_system or bool(parent_params.get("no_system", False))
    eff_no_containers = no_containers or bool(parent_params.get("no_containers", False))
    eff_no_ai = no_ai or bool(parent_params.get("no_ai", False))
    eff_min_size = min_size if min_size != "0" else str(parent_params.get("min_size", "0"))
    eff_older = older_than if older_than != "0d" else str(parent_params.get("older_than", "0d"))

    cfg = _load_effective_config(
        theme=eff_theme,
        no_system=eff_no_system,
        no_containers=eff_no_containers,
        no_ai=eff_no_ai,
    )
    _launch_tui(
        path or Path.cwd(),
        config=cfg,
        dry_run=eff_dry_run,
        min_size_bytes=parse_size_bytes(eff_min_size),
        older_than_days=parse_older_than_days(eff_older),
    )


def _render_scan_table(items: list[ScanItem], stats: ScanStats, target: Path) -> None:
    console = Console()
    table = Table(title=f"Yank Scan — {target}")
    table.add_column("Category", style="cyan", no_wrap=True)
    table.add_column("Name", style="bold")
    table.add_column("Project", style="magenta")
    table.add_column("Size", justify="right", style="green")
    table.add_column("Age", justify="right")
    table.add_column("Risk", no_wrap=True)
    table.add_column("Path / Notes")

    for item in items:
        flags: list[str] = []
        if item.within_grace_period:
            flags.append("RECENT")
        if item.is_git_dirty:
            flags.append("GIT-DIRTY")
        if item.read_only:
            flags.append("READ-ONLY")
        note = str(item.path)
        if flags:
            note = f"{note} [{', '.join(flags)}]"
        if item.cleanup_command:
            note = f"{note} (cmd: {item.cleanup_command})"

        table.add_row(
            item.category.value,
            item.name,
            item.parent_project,
            format_bytes(item.size_bytes),
            f"{item.age_days}d",
            item.risk.value,
            note,
        )

    console.print(table)
    console.print(
        f"Found [bold]{len(items)}[/bold] items | "
        f"Reclaimable: [bold green]{format_bytes(stats.total_reclaimable_bytes)}[/bold green] | "
        f"Dirs scanned: {stats.scanned_dirs} | "
        f"Elapsed: {stats.elapsed_seconds:.2f}s"
    )


@app.command()
def scan(
    path: Annotated[
        Path | None, typer.Argument(help="Directory to scan (defaults to CWD).")
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON.")
    ] = False,
    min_size: Annotated[
        str, typer.Option("--min-size", help="Minimum size filter (e.g. 100M).")
    ] = "0",
    older_than: Annotated[
        str, typer.Option("--older-than", help="Minimum age filter (e.g. 14d).")
    ] = "0d",
    category: Annotated[
        str | None,
        typer.Option(
            "--category",
            help="Comma-separated categories (e.g. python,rust,ai,web_js).",
        ),
    ] = None,
    include_large: Annotated[
        bool,
        typer.Option("--include-large", help="Include large forgotten files scan."),
    ] = False,
    no_system: Annotated[
        bool, typer.Option("--no-system", help="Skip Linux system caches.")
    ] = False,
    no_containers: Annotated[
        bool, typer.Option("--no-containers", help="Skip Docker/Podman inspection.")
    ] = False,
    no_ai: Annotated[
        bool, typer.Option("--no-ai", help="Skip AI/ML model caches.")
    ] = False,
) -> None:
    """Scan a directory headlessly and display a Rich table or JSON report."""
    target = path or Path.cwd()
    if not target.exists():
        typer.echo(f"Error: path does not exist: '{target}'", err=True)
        raise typer.Exit(code=2)
    if not target.is_dir():
        typer.echo(f"Error: path is not a directory: '{target}'", err=True)
        raise typer.Exit(code=2)

    min_bytes = parse_size_bytes(min_size)
    age_days = parse_older_than_days(older_than)
    categories = parse_categories(category)
    cfg = _load_effective_config(
        no_system=no_system,
        no_containers=no_containers,
        no_ai=no_ai,
    )

    want_large = include_large or (
        categories is not None and ScanCategory.LARGE_FILES in categories
    )
    large_threshold = (
        min_bytes
        if (want_large and min_size != "0")
        else (cfg.large_file_min_mb * 1024 * 1024)
    )

    orchestrator = AsyncScanOrchestrator(config=cfg)
    items, stats = asyncio.run(
        orchestrator.scan_all(
            target,
            categories=categories,
            min_size_bytes=min_bytes,
            older_than_days=age_days,
            include_system=not no_system and cfg.include_system_caches,
            include_containers=not no_containers and cfg.include_containers,
            include_ai=not no_ai and cfg.include_ai_caches,
            include_large_files=want_large,
            large_file_min_bytes=large_threshold,
        )
    )

    if json_output:
        payload = {
            "stats": _stats_to_dict(stats),
            "items": [item.to_dict() for item in items],
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    _render_scan_table(items, stats, target)


@app.command()
def restore(
    manifest_path: Annotated[
        Path,
        typer.Argument(
            help="Path to MANIFEST.json, staging folder, or .tar.gz/.tar.zst archive."
        ),
    ],
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview restore without modifying disk.")
    ] = False,
    on_conflict: Annotated[
        ConflictPolicy,
        typer.Option(
            "--on-conflict",
            case_sensitive=False,
            help="Conflict policy when target exists (skip, overwrite, rename).",
        ),
    ] = ConflictPolicy.SKIP,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Confirm restore without prompting.")
    ] = False,
) -> None:
    """Restore archived items using MANIFEST.json or an archive tarball."""
    if not manifest_path.exists():
        typer.echo(f"Error: archive or manifest not found: '{manifest_path}'", err=True)
        raise typer.Exit(code=2)

    if (
        not dry_run
        and not yes
        and not typer.confirm(
            f"Restore archive from '{manifest_path}' (conflict policy: {on_conflict.value})?"
        )
    ):
        typer.echo("Restore cancelled.")
        raise typer.Exit(code=0)

    try:
        results = restore_archive(
            manifest_path,
            dry_run=dry_run,
            conflict_policy=on_conflict,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        typer.echo(f"Restore failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    console = Console()
    for res in results:
        status = "[green]OK[/green]" if res.success else "[yellow]SKIP/FAIL[/yellow]"
        if dry_run and res.success:
            status = "[cyan]DRY-RUN[/cyan]"
        detail = res.destination or res.error or ""
        console.print(f"{status} {res.path} -> {detail}")

    failures = [
        r for r in results if not r.success and "skipped" not in (r.error or "").lower()
    ]
    if failures:
        raise typer.Exit(code=1)


@app.command()
def history(
    limit: Annotated[
        int, typer.Option("--limit", min=1, help="Maximum history entries to show.")
    ] = 20,
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit history entries as JSON.")
    ] = False,
) -> None:
    """Display recent cleanup and archive audit history."""
    records = read_history(limit=limit)
    if json_output:
        typer.echo(json.dumps(records, indent=2))
        return

    console = Console()
    if not records:
        console.print("No audit history recorded yet.")
        return

    table = Table(title=f"Yank Audit History (latest {len(records)})")
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Action", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Size", justify="right")
    table.add_column("Path / Destination")

    for rec in records:
        ok = bool(rec.get("success", False))
        status = "[green]OK[/green]" if ok else "[red]FAILED[/red]"
        target_str = str(rec.get("path", ""))
        if rec.get("destination"):
            target_str = f"{target_str} -> {rec['destination']}"
        if rec.get("error"):
            target_str = f"{target_str} ({rec['error']})"
        table.add_row(
            str(rec.get("timestamp", ""))[:19],
            str(rec.get("action", "")).upper(),
            status,
            format_bytes(int(rec.get("bytes_reclaimed", 0))),
            target_str,
        )
    console.print(table)


@app.command()
def config(
    show: Annotated[
        bool, typer.Option("--show", help="Display current configuration.")
    ] = False,
    set_theme: Annotated[
        str | None, typer.Option("--set-theme", help="Persist TUI theme.")
    ] = None,
    set_grace_days: Annotated[
        int | None,
        typer.Option("--set-grace-days", help="Persist grace period days (>= 0)."),
    ] = None,
    set_staging_dir: Annotated[
        str | None,
        typer.Option("--set-staging-dir", help="Persist default staging directory."),
    ] = None,
) -> None:
    """View or update persistent Yank configuration."""
    try:
        cfg = load_config()
    except ConfigError as exc:
        typer.echo(f"Config error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    changed = False
    if set_theme is not None:
        cfg.theme = set_theme
        changed = True
    if set_grace_days is not None:
        cfg.grace_period_days = set_grace_days
        changed = True
    if set_staging_dir is not None:
        cfg.default_staging_dir = set_staging_dir
        changed = True

    if changed:
        try:
            save_config(cfg)
        except ConfigError as exc:
            raise typer.BadParameter(str(exc)) from exc

    if show or changed or (set_theme is None and set_grace_days is None and set_staging_dir is None):
        console = Console()
        table = Table(title=f"Yank Config ({get_config_path()})")
        table.add_column("Key", style="cyan")
        table.add_column("Value")
        table.add_row("default_staging_dir", cfg.default_staging_dir)
        table.add_row("theme", cfg.theme)
        table.add_row("grace_period_days", str(cfg.grace_period_days))
        table.add_row("large_file_min_mb", str(cfg.large_file_min_mb))
        table.add_row("default_archive_format", cfg.default_archive_format)
        table.add_row("include_system_caches", str(cfg.include_system_caches))
        table.add_row("include_ai_caches", str(cfg.include_ai_caches))
        table.add_row("include_containers", str(cfg.include_containers))
        table.add_row("include_large_files", str(cfg.include_large_files))
        table.add_row("allow_permanent_delete", str(cfg.allow_permanent_delete))
        table.add_row("custom_targets", ", ".join(cfg.custom_targets) or "(none)")
        table.add_row("ignored_paths", ", ".join(cfg.ignored_paths) or "(none)")
        console.print(table)


@app.command()
def update(
    check: Annotated[
        bool,
        typer.Option("--check", help="Check GitHub Releases without modifying anything."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview the exact upgrade command and checksum."),
    ] = False,
    force: Annotated[
        bool,
        typer.Option("--force", help="Reinstall even if already on the latest version."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Confirm upgrade without prompting."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit update check or execution result as JSON."),
    ] = False,
) -> None:
    """Check for new Yank releases on GitHub and upgrade safely."""
    try:
        status = check_for_update()
    except UpdateError as exc:
        typer.echo(f"Update check failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if check:
        if json_output:
            typer.echo(json.dumps(status.to_dict(), indent=2))
            return
        console = Console()
        if status.update_available:
            console.print(
                f"[bold green]Update available:[/bold green] "
                f"v{status.current_version} -> v{status.latest_version} "
                f"(install method: {status.install_method.value})"
            )
            console.print(f"Release: {status.release.html_url}")
        else:
            console.print(
                f"Yank v{status.current_version} is up to date "
                f"(latest: v{status.latest_version}, method: {status.install_method.value})."
            )
        return

    if (
        not dry_run
        and not yes
        and (status.update_available or force)
        and status.install_method != InstallMethod.EDITABLE
        and not typer.confirm(
            f"Upgrade Yank from v{status.current_version} to v{status.latest_version} "
            f"via {status.install_method.value}?"
        )
    ):
        typer.echo("Update cancelled.")
        raise typer.Exit(code=0)

    try:
        result = perform_update(dry_run=dry_run, force=force)
    except UpdateError as exc:
        typer.echo(f"Update failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    console = Console()
    if result.updated:
        console.print(f"[bold green]{result.message}[/bold green]")
    else:
        console.print(result.message)
    if result.verified_sha256:
        console.print(f"SHA-256 verified: {result.verified_sha256}")

