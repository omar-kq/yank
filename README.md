# DevSweep

[![CI](https://github.com/omar-kq/devsweep/actions/workflows/ci.yml/badge.svg)](https://github.com/omar-kq/devsweep/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ruff](https://img.shields.io/badge/lint-ruff-purple.svg)](https://docs.astral.sh/ruff/)
[![Typed: mypy strict](https://img.shields.io/badge/types-mypy%20strict-informational.svg)](https://mypy-lang.org/)

**A safe, fast, Linux-first TUI & CLI for reclaiming developer disk bloat (`node_modules`, Rust `target/`, `.venv`, AI model caches, Docker/Podman waste, and distro package caches) without risking `rm -rf` disasters.**

<p align="center">
  <img src="assets/demo.gif" alt="DevSweep Interactive TUI Walkthrough" width="900">
</p>

---

## Why DevSweep?

Every Linux and WSL2 developer eventually hits the same wall: your SSD is full, `ncdu` shows gigabytes scattered across dozens of `node_modules/`, Cargo `target/` directories, stale `.venv`s, Hugging Face / Ollama model weights, Docker build caches, and `/var/cache/apt/archives` — and manually running `rm -rf` one folder at a time is tedious and error-prone.

Existing disk utilities either:
- **Show raw directories without developer context** (no awareness of `Cargo.toml` / `CMakeLists.txt` siblings, dirty Git repos, or recently touched projects), or
- **Default to irreversible deletion** with no staging/archival path to an external drive and no checksum verification.

**DevSweep** solves this with a non-blocking `os.scandir` streaming engine, a Vim-friendly Textual TUI, a JSON-scriptable CLI, and strict guardrails built around reversible XDG Trash and SHA-256 verified archive/restore workflows.

---

## Screenshots

| Interactive TUI & Inspector (`Tokyo Night`) | Live Theme Switching (`Catppuccin Mocha`) |
| :---: | :---: |
| ![DevSweep Main TUI](assets/tui-main.png) | ![DevSweep Catppuccin Mocha](assets/tui-themes.png) |

| Execution Review, Space Pre-Flight & 3-Format Archiver |
| :---: |
| ![DevSweep Execution Modal](assets/tui-execute.png) |

---

## Installation

Install globally in an isolated environment using [`pipx`](https://pipx.pypa.io/) or [`uv`](https://docs.astral.sh/uv/):

```bash
# Using pipx (recommended)
pipx install "git+https://github.com/omar-kq/devsweep.git"

# With optional fast Zstandard (.tar.zst) compression support
pipx install "devsweep[zstd] @ git+https://github.com/omar-kq/devsweep.git"

# Using uv
uv tool install "git+https://github.com/omar-kq/devsweep.git"
```

> **Note:** For editable local development, clone the repo and run `pip install -e ".[dev]"`.

---

## Quick Start

```bash
# 1. Launch interactive TUI in dry-run preview mode (zero disk writes)
devsweep ~/projects --dry-run

# 2. Launch interactively in your home or project tree
devsweep ~

# 3. Headless JSON scan for scripts, cron, or CI audits
devsweep scan ~/projects --json --min-size 100M --older-than 14d --category python,rust,ai
```

---

## What It Finds

| Category (`1`–`8`) | Targets & Detection Rules |
| :--- | :--- |
| **Web / JS** (`2`) | `node_modules`, `.next`, `.nuxt`, `.turbo`, `.parcel-cache`, `.svelte-kit`, JS `dist`/`build` (only when `package.json` is a sibling), `~/.npm`, `~/.cache/yarn`, `~/.local/share/pnpm/store`, `~/.bun/install/cache` |
| **Python** (`3`) | `.venv` / `venv` (verified via `pyvenv.cfg` inside), `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `~/.cache/pip`, `~/.cache/uv`, `~/.cache/pypoetry/cache` |
| **Compiled** (`4`) | Rust `target/` (requires sibling `Cargo.toml`), `~/.cargo/registry/{cache,src}`, Go caches (`$GOCACHE`, `$GOMODCACHE`), Gradle `.gradle` & `build` (with `build.gradle*`), `~/.m2/repository`, CMake `build` & `cmake-build-*` (requires `CMakeLists.txt`) |
| **AI / ML** (`5`) | `~/.cache/huggingface` (`$HF_HOME`), `~/.ollama/models` (`$OLLAMA_MODELS`), `~/.cache/torch`, `~/.cache/whisper` (flagged as re-downloadable large bandwidth items) |
| **System** (`6`) | `~/.cache/thumbnails`, plus read-only inspection of `apt`, `pacman`, `dnf`, `zypper`, `apk` caches, unused Flatpak runtimes, disabled Snap revisions, and `journalctl --disk-usage` with exact copyable cleanup commands |
| **Containers** (`7`) | Docker & Podman `system df --format json` inspection for dangling images, build cache, stopped containers, and unused volumes (silently skipped if CLI or daemon is unavailable) |
| **Large Files** (`8`) | Forgotten single files `>= 500 MiB` (`.iso`, `.tar.gz`, `.tar.xz`, `.qcow2`, `.vdi`, `.AppImage`, `.log`, etc.) |

---

## Safety Architecture

DevSweep is engineered around defense-in-depth guardrails:

1. **`KEEP` by Default:** Every discovered item defaults to `KEEP`. Pressing `Space` toggles `TRASH` (XDG Trash via `send2trash`), **never** permanent deletion — and DevSweep never silently falls back to `rm -rf` if Trash fails across mount points.
2. **Double-Gated Permanent Delete:** Permanent deletion (`DELETE`) requires both an explicit opt-in switch and typing `DELETE` into a confirmation modal.
3. **Hard-Blocked Paths:** `/`, `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var`, `Path.home()`, `/home`, `/mnt`, `/media`, mount-point roots, `.git` internals, and active staging paths are rejected by `SafetyGuard.validate_target()`.
4. **Symlink & Inode Loop Protection:** Traversal and sizing use `follow_symlinks=False` and track `(st_dev, st_ino)` pairs so symlinks are never followed or deleted and hardlinks/bind-mounts never loop or double-count.
5. **`.devsweepignore` Exclusions:** Gitignore-style (`gitwildmatch`) exclusion rules supported globally at `~/.config/devsweep/ignore` and per-directory via `.devsweepignore` (see [`.devsweepignore.example`](.devsweepignore.example)).
6. **Git-Dirty & Grace Period Awareness:** Items inside repositories with uncommitted changes (`git status --porcelain`) or modified within `grace_period_days` (default `7`) are flagged (`GIT-DIRTY`, `RECENT`) and automatically excluded from bulk presets.
7. **WSL2 Compatibility:** Detects WSL2 via `/proc/version` and automatically avoids traversing `/mnt/<drive>` Windows DrvFs mounts unless explicitly targeted.
8. **Non-Root System Caches:** Package caches and `journalctl` metrics requiring root are inspected read-only (`read_only=True`) and display copyable commands (`sudo apt clean`, `sudo pacman -Sc`, etc.) instead of escalating privileges.

---

## Archive & Restore Workflow

Offload large build trees or AI model caches to an external USB drive or NAS instead of deleting them:

1. Mark items with `a` (`ARCHIVE`) and press `x` to open `ExecuteModal`.
2. Choose a staging path (e.g., `/mnt/usb_backup/DevSweep_Staging`) — DevSweep verifies destination free space (+5% headroom for `mirror`, +10% for `.tar.zst`/`.tar.gz`) **before** moving a single byte.
3. Pick an archive format:
   - **`mirror`**: Uncompressed directory mirror (fastest)
   - **`tar.zst`**: Zstandard compressed archive (falls back cleanly to `.tar.gz` if `zstandard` is not installed)
   - **`tar.gz`**: Portable gzip tarball
4. DevSweep computes streaming SHA-256 checksums, writes both `MANIFEST.json` and `MANIFEST.txt` (and embeds them inside tarballs), verifies the destination copy, and only then removes the original path.

Restore archived artifacts back to their original paths anytime:

```bash
# Preview restore without modifying disk
devsweep restore /mnt/usb_backup/DevSweep_Staging/2026-12-22_15-30/MANIFEST.json --dry-run

# Restore with conflict resolution (skip | overwrite | rename)
devsweep restore /mnt/usb_backup/DevSweep_Staging/2026-12-22_15-30/devsweep_archive.tar.gz --on-conflict rename --yes
```

---

## Headless CLI Reference

```bash
# Scan and emit Rich table
devsweep scan ~/projects

# Emit strict JSON for automation / jq pipelines
devsweep scan ~/projects --json --min-size 50M --older-than 30d --category web_js,python,compiled

# Include oversized standalone files (>= 250 MiB)
devsweep scan ~/Downloads --include-large --min-size 250M --category large_files

# Inspect audit history (~/.local/share/devsweep/history.log)
devsweep history --limit 20 --json

# View or update persistent config (~/.config/devsweep/config.toml)
devsweep config --show
devsweep config --set-theme nord --set-grace-days 14 --set-staging-dir ~/DevSweep_Staging
```

---

## TUI Keybindings

| Key(s) | Action |
| :--- | :--- |
| `j` / `Down`, `k` / `Up` | Move cursor down / up |
| `g` / `G` | Jump to top / bottom |
| `Space` | Toggle selected item `KEEP` <-> `TRASH` |
| `t` / `a` / `d` / `c` | Mark item `TRASH` / `ARCHIVE` / `DELETE` / `KEEP` |
| `/` | Focus live search filter (`Esc` clears & refocuses table) |
| `1` – `8` | Quick category tabs (`1` All ... `8` Large Files) |
| `s` | Cycle sort (`Size Desc` -> `Age Desc` -> `Name Asc` -> `Category`) |
| `b` | Open Bulk Selection Presets modal (skips `RECENT` & `READ-ONLY`) |
| `x` | Open Execution Review modal |
| `r` | Re-scan target directory |
| `T` (`Shift+T`) | Cycle live theme (`tokyo-night`, `catppuccin-mocha`, `nord`, `high-contrast`) and save |
| `Esc` | Cancel active scan immediately or close active modal |
| `?` / `q` | Help / Quit |

---

## Development & Contributing

```bash
git clone https://github.com/omar-kq/devsweep.git
cd devsweep
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

ruff check src tests
mypy src
pytest -v --cov=devsweep --cov-report=term-missing
```

All tests run exclusively inside isolated `tmp_path` directories with mocked system calls. Contributions, bug reports, and new distro/language rule PRs are welcome!

Licensed under the [MIT License](LICENSE).
