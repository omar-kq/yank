# Yank (`yank`)

[![CI](https://github.com/omar-kq/yank/actions/workflows/ci.yml/badge.svg)](https://github.com/omar-kq/yank/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**A Linux, WSL2 & Windows developer disk cleaner, archiver, and system bloat TUI/CLI — built to reclaim gigabytes of build caches, AI weights, and container waste without risking `rm -rf` mistakes.**

<p align="center">
  <img src="assets/demo.gif" alt="Yank Interactive TUI Walkthrough" width="900">
</p>

---

## Why Yank? (vs. `kondo`, `npkill`, `cargo-sweep`, `ncdu`)

- **`ncdu` / `dust`** show raw folder sizes without developer context (no awareness of `Cargo.toml` / `CMakeLists.txt` siblings, dirty Git repos, or recently active projects).
- **`npkill` / `cargo-sweep`** target a single ecosystem at a time, leaving `.venv`, Hugging Face / Ollama caches, Docker/Podman layers, and `/var/cache/apt` untouched.
- **`kondo`** scans project folders fast, but defaults to deleting them in place with no archival workflow, checksum verification, or system/container inspection.

**Yank** unifies all of those into one non-blocking Textual TUI and JSON-scriptable CLI: it defaults every item to `KEEP`, routes safe cleanups through XDG Trash, flags dirty Git repos and active projects, and lets you **offload artifacts to an external drive in `mirror`, `.tar.zst`, or `.tar.gz` with SHA-256 verification and one-command restore**.

---

## Screenshots

| Interactive TUI & Inspector (`Tokyo Night`) | Live Theme Switching (`Catppuccin Mocha`) |
| :---: | :---: |
| ![Yank Main TUI](assets/tui-main.png) | ![Yank Catppuccin Mocha](assets/tui-themes.png) |

| Execution Review, Space Pre-Flight & 3-Format Archiver |
| :---: |
| ![Yank Execution Modal](assets/tui-execute.png) |

---

## Installation & Updating

### Linux & WSL2 (`pipx` / `uv`)

Install in an isolated environment using [`pipx`](https://pipx.pypa.io/) or [`uv`](https://docs.astral.sh/uv/):

```bash
# Using pipx (recommended)
pipx install "git+https://github.com/omar-kq/yank.git"

# With optional fast Zstandard (.tar.zst) compression support
pipx install "yank[zstd] @ git+https://github.com/omar-kq/yank.git"

# Using uv
uv tool install "git+https://github.com/omar-kq/yank.git"
```

> **Tip:** Some Debian/Ubuntu repos ship a tiny stdin picker at `/usr/bin/yank`. `pipx` and `uv` install into `~/.local/bin/yank`, which takes precedence on `$PATH` on most distros (`which yank` confirms which binary runs).

### Windows (`pip` / Microsoft Store Python)

No `git` or `pipx` required — install the signed wheel directly from GitHub Releases and launch via `python -m yank`:

```powershell
# Install directly from the latest release wheel
python -m pip install "https://github.com/omar-kq/yank/releases/download/v0.2.2/yank-0.2.2-py3-none-any.whl"

# Launch the TUI (works even if your Python Scripts\ folder is not on PATH)
python -m yank --dry-run
```

> **Note:** Microsoft Store Python installs `yank.exe` into `%LOCALAPPDATA%\Packages\PythonSoftwareFoundation.Python...\LocalCache\local-packages\Python3xx\Scripts`, which is not added to Windows `PATH` by default. Use `python -m yank` (or `py -m yank`), or add that `Scripts` folder to your User `PATH` to invoke `yank` directly.

### Self-Update (`yank update`)

Yank includes an explicit, zero-telemetry `update` command that checks GitHub Releases only when invoked, pins HTTPS exclusively to trusted GitHub hosts (including redirect validation), and verifies SHA-256 checksums before upgrading wheel installs:

```bash
# Check if a newer release exists (read-only)
yank update --check

# Preview the exact upgrade command and SHA-256 digest
yank update --dry-run

# Upgrade in place (auto-detects pipx, uv tool, pip, or editable checkout)
yank update
```

---

## Quick Start

```bash
# 1. Preview safely in interactive TUI (zero disk writes)
yank ~/projects --dry-run

# 2. Scan interactively from your home or workspace directory
yank ~

# 3. Headless JSON scan for scripts, cron, or disk audits
yank scan ~/projects --json --min-size 100M --older-than 14d --category python,rust,ai
```

---

## What It Finds

| Category (`1`–`8`) | Targets & Detection Rules |
| :--- | :--- |
| **Web / JS** (`2`) | `node_modules`, `.next`, `.nuxt`, `.turbo`, `.parcel-cache`, `.svelte-kit`, JS `dist`/`build` (only when `package.json` is a sibling), `~/.npm`, `~/.cache/yarn`, `~/.local/share/pnpm/store`, `~/.bun/install/cache` |
| **Python** (`3`) | `.venv` / `venv` (verified via `pyvenv.cfg`), `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `~/.cache/pip`, `~/.cache/uv`, `~/.cache/pypoetry/cache` |
| **Compiled** (`4`) | Rust `target/` (requires sibling `Cargo.toml`), `~/.cargo/registry/{cache,src}`, Go caches (`$GOCACHE`, `$GOMODCACHE`), Gradle `.gradle` & `build` (with `build.gradle*`), `~/.m2/repository`, CMake `build` & `cmake-build-*` (requires `CMakeLists.txt`) |
| **AI / ML** (`5`) | `~/.cache/huggingface` (`$HF_HOME`), `~/.ollama/models` (`$OLLAMA_MODELS`), `~/.cache/torch`, `~/.cache/whisper` (flagged as re-downloadable large bandwidth items) |
| **System** (`6`) | `~/.cache/thumbnails`, plus read-only inspection of `apt`, `pacman`, `dnf`, `zypper`, `apk` caches, unused Flatpak runtimes, disabled Snap revisions, and `journalctl --disk-usage` with copyable cleanup commands |
| **Containers** (`7`) | Docker & Podman `system df --format json` inspection for dangling images, build cache, stopped containers, and unused volumes (silently skipped if CLI or daemon is unavailable) |
| **Large Files** (`8`) | Forgotten single files `>= 500 MiB` (`.iso`, `.tar.gz`, `.tar.xz`, `.qcow2`, `.vdi`, `.AppImage`, `.log`, etc.) |

---

## Safety Architecture

1. **`KEEP` by Default:** Every discovered item defaults to `KEEP`. Pressing `Space` toggles `TRASH` (XDG Trash via `send2trash`), **never** permanent deletion — and Yank never silently falls back to `rm -rf` if Trash fails across mount points.
2. **Double-Gated Permanent Delete:** Permanent deletion (`DELETE`) requires both an explicit opt-in switch and typing `DELETE` into a confirmation modal.
3. **Hard-Blocked Paths:** `/`, `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var`, `Path.home()`, `/home`, `/mnt`, `/media`, mount-point roots, `.git` internals, and active staging paths are rejected by `SafetyGuard.validate_target()`.
4. **Symlink, Junction & Inode Loop Protection:** Traversal and sizing use `follow_symlinks=False`, skip both symlinks and Windows NTFS directory junctions, and track `(st_dev, st_ino)` pairs so links are never followed or deleted and hardlinks/bind-mounts never loop or double-count.
5. **`.yankignore` Exclusions:** Gitignore-style (`gitwildmatch`) exclusion rules supported globally at `~/.config/yank/ignore` and per-directory via `.yankignore` (see [`.yankignore.example`](.yankignore.example)).
6. **Git-Dirty & Grace Period Awareness:** Items inside repositories with uncommitted changes (`git status --porcelain`) or modified within `grace_period_days` (default `7`) are flagged (`GIT-DIRTY`, `RECENT`) and automatically excluded from bulk presets.
7. **WSL2 Safeguards:** Detects WSL2 via `/proc/version` and automatically avoids traversing `/mnt/<drive>` Windows DrvFs mounts unless explicitly targeted.
8. **Non-Root System Caches:** Package caches and `journalctl` metrics requiring root are inspected read-only (`read_only=True`) and display copyable commands (`sudo apt clean`, `sudo pacman -Sc`, etc.) instead of escalating privileges.

---

## Archive & Restore Workflow

Offload large build trees or AI model caches to an external USB drive or NAS instead of deleting them:

1. Mark items with `a` (`ARCHIVE`) and press `x` to open `ExecuteModal`.
2. Choose a staging path (e.g., `/mnt/usb_backup/Yank_Staging`) — Yank verifies destination free space (+5% headroom for `mirror`, +10% for `.tar.zst`/`.tar.gz`) **before** moving a single byte.
3. Pick an archive format: `mirror` (uncompressed, fastest), `tar.zst` (Zstandard, falls back cleanly to `.tar.gz` if `zstandard` is not installed), or `tar.gz` (portable).
4. Yank computes streaming SHA-256 checksums, writes `MANIFEST.json` and `MANIFEST.txt` (also embedded inside tarballs), verifies the destination copy, and only then removes the original path.

Restore archived artifacts back to their original paths anytime:

```bash
# Preview restore without modifying disk
yank restore /mnt/usb_backup/Yank_Staging/2026-12-22_15-30/MANIFEST.json --dry-run

# Restore with conflict resolution (skip | overwrite | rename)
yank restore /mnt/usb_backup/Yank_Staging/2026-12-22_15-30/yank_archive.tar.gz --on-conflict rename --yes
```

---

## Headless CLI Reference

```bash
# Scan and emit Rich table
yank scan ~/projects

# Emit strict JSON for automation / jq pipelines
yank scan ~/projects --json --min-size 50M --older-than 30d --category web_js,python,compiled

# Include oversized standalone files (>= 250 MiB)
yank scan ~/Downloads --include-large --min-size 250M --category large_files

# Check or apply updates safely
yank update --check --json
yank update --dry-run

# Inspect audit history (~/.local/share/yank/history.log)
yank history --limit 20 --json

# View or update persistent config (~/.config/yank/config.toml)
yank config --show
yank config --set-theme nord --set-grace-days 14 --set-staging-dir ~/Yank_Staging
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
git clone https://github.com/omar-kq/yank.git
cd yank
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

ruff check src tests
mypy src
pytest -v --cov=yank --cov-report=term-missing
```

All tests run exclusively inside isolated `tmp_path` directories with mocked system calls. Bug reports and PRs for new Linux package managers or language rules are welcome.

Licensed under the [MIT License](LICENSE).
