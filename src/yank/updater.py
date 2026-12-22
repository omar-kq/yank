"""Security-hardened self-update checker and installer for Yank."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.metadata
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from yank import __version__

GITHUB_REPO = "omar-kq/yank"
RELEASES_LATEST_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
REPO_GIT_URL = f"https://github.com/{GITHUB_REPO}.git"

ALLOWED_UPDATE_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)

MAX_API_RESPONSE_BYTES = 1024 * 1024       # 1 MiB cap for JSON/checksum metadata
MAX_WHEEL_DOWNLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB cap for wheel downloads
_CHUNK_SIZE = 64 * 1024

_SEMVER_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)\.([0-9]+)$")
_SHA256_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_WHEEL_NAME_RE = re.compile(r"^yank-[0-9A-Za-z._+-]+-py3-none-any\.whl$")

WhichFn = Callable[[str], str | None]
RunFn = Callable[..., subprocess.CompletedProcess[str]]


class InstallMethod(str, Enum):
    PIPX = "pipx"
    UV = "uv"
    EDITABLE = "editable"
    PIP = "pip"


class UpdateError(RuntimeError):
    """Raised when update checking, verification, or installation fails safely."""


@dataclass(frozen=True, slots=True)
class ReleaseInfo:
    """Validated metadata for a published Yank GitHub Release."""

    tag_name: str
    version: str
    html_url: str
    wheel_url: str | None = None
    wheel_name: str | None = None
    wheel_sha256: str | None = None
    published_at: str = ""


@dataclass(frozen=True, slots=True)
class UpdateCheckResult:
    """Result of comparing the local Yank version against the latest GitHub Release."""

    current_version: str
    latest_version: str
    update_available: bool
    install_method: InstallMethod
    release: ReleaseInfo

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "update_available": self.update_available,
            "install_method": self.install_method.value,
            "tag_name": self.release.tag_name,
            "release_url": self.release.html_url,
            "wheel_name": self.release.wheel_name,
            "wheel_sha256": self.release.wheel_sha256,
            "published_at": self.release.published_at,
        }


@dataclass(frozen=True, slots=True)
class UpdateResult:
    """Outcome of running `yank update`."""

    updated: bool
    dry_run: bool
    from_version: str
    to_version: str
    install_method: InstallMethod
    command: tuple[str, ...]
    verified_sha256: str | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "updated": self.updated,
            "dry_run": self.dry_run,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "install_method": self.install_method.value,
            "command": list(self.command),
            "verified_sha256": self.verified_sha256,
            "message": self.message,
        }


def validate_https_url(url: str) -> str:
    """Enforce HTTPS-only URLs pinned to trusted GitHub release/API hosts."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise UpdateError(f"Refusing insecure update URL scheme: '{url}'")
    if parsed.username or parsed.password:
        raise UpdateError("Refusing update URL containing embedded credentials.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_UPDATE_HOSTS:
        raise UpdateError(f"Refusing untrusted update host '{host}'.")
    return url


class _SafeHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects pointing to insecure schemes or non-GitHub hosts."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_https_opener() -> urllib.request.OpenerDirector:
    ssl_ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        _SafeHTTPSRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )


def parse_semver(raw: str) -> tuple[int, int, int]:
    """Strictly parse `MAJOR.MINOR.PATCH` (with optional leading `v`)."""
    match = _SEMVER_RE.match(raw.strip())
    if not match:
        raise UpdateError(f"Invalid semantic version string: '{raw}'")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_newer_version(current: str, candidate: str) -> bool:
    """Return True if candidate version is strictly newer than current."""
    return parse_semver(candidate) > parse_semver(current)


def _normalize_sha256(raw: str | None) -> str | None:
    if not raw:
        return None
    match = _SHA256_DIGEST_RE.match(raw.strip())
    if not match:
        return None
    return match.group(1).lower()


def _http_get_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: float,
    accept: str,
    opener: urllib.request.OpenerDirector | None = None,
) -> bytes:
    safe_url = validate_https_url(url)
    req = urllib.request.Request(
        safe_url,
        headers={
            "Accept": accept,
            "User-Agent": f"yank/{__version__}",
        },
        method="GET",
    )
    active_opener = opener or _build_https_opener()
    try:
        with active_opener.open(req, timeout=timeout) as resp:
            final_url = getattr(resp, "geturl", lambda: safe_url)()
            validate_https_url(final_url)
            buf = bytearray()
            while True:
                chunk = resp.read(_CHUNK_SIZE)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise UpdateError(
                        f"Update response exceeded safety limit ({max_bytes} bytes)."
                    )
            return bytes(buf)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"GitHub update request failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise UpdateError(f"Network error contacting GitHub: {exc.reason}") from exc
    except OSError as exc:
        raise UpdateError(f"Update request failed: {exc}") from exc


def _parse_sha256sums(payload: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in payload.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        digest = _normalize_sha256(parts[0])
        filename = Path(parts[-1].lstrip("*")).name
        if digest and filename:
            mapping[filename] = digest
    return mapping


def fetch_latest_release(
    *,
    api_url: str = RELEASES_LATEST_API,
    timeout: float = 10.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> ReleaseInfo:
    """Query GitHub Releases API for the latest non-draft, non-prerelease version."""
    raw = _http_get_bytes(
        api_url,
        max_bytes=MAX_API_RESPONSE_BYTES,
        timeout=timeout,
        accept="application/vnd.github+json",
        opener=opener,
    )
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError(f"Invalid JSON returned by GitHub Releases API: {exc}") from exc

    if not isinstance(data, dict):
        raise UpdateError("Unexpected payload type from GitHub Releases API.")
    if data.get("draft") or data.get("prerelease"):
        raise UpdateError("Latest GitHub release is marked draft or prerelease.")

    raw_tag = str(data.get("tag_name") or "").strip()
    major, minor, patch = parse_semver(raw_tag)
    version = f"{major}.{minor}.{patch}"
    canonical_tag = f"v{version}"

    raw_html_url = str(data.get("html_url") or "").strip()
    html_url = (
        validate_https_url(raw_html_url)
        if raw_html_url
        else f"https://github.com/{GITHUB_REPO}/releases/tag/{canonical_tag}"
    )

    assets_raw = data.get("assets")
    wheel_url: str | None = None
    wheel_name: str | None = None
    wheel_sha256: str | None = None
    checksums_url: str | None = None

    if isinstance(assets_raw, list):
        for asset in assets_raw:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").strip()
            dl_url = str(asset.get("browser_download_url") or "").strip()
            if name in ("SHA256SUMS", "SHA256SUMS.txt") and dl_url:
                checksums_url = validate_https_url(dl_url)
                continue
            if _WHEEL_NAME_RE.fullmatch(name) and dl_url and wheel_url is None:
                wheel_url = validate_https_url(dl_url)
                wheel_name = name
                wheel_sha256 = _normalize_sha256(
                    str(asset.get("digest") or "")
                )

    if wheel_name and wheel_sha256 is None and checksums_url is not None:
        sums_bytes = _http_get_bytes(
            checksums_url,
            max_bytes=MAX_API_RESPONSE_BYTES,
            timeout=timeout,
            accept="text/plain",
            opener=opener,
        )
        sums_map = _parse_sha256sums(sums_bytes.decode("utf-8", errors="ignore"))
        wheel_sha256 = sums_map.get(wheel_name)

    return ReleaseInfo(
        tag_name=canonical_tag,
        version=version,
        html_url=html_url,
        wheel_url=wheel_url,
        wheel_name=wheel_name,
        wheel_sha256=wheel_sha256,
        published_at=str(data.get("published_at") or ""),
    )


def _is_editable_direct_url() -> bool:
    try:
        dist = importlib.metadata.distribution("yank")
        raw = dist.read_text("direct_url.json")
    except (importlib.metadata.PackageNotFoundError, OSError):
        return False
    if not raw:
        return False
    try:
        info = json.loads(raw)
    except json.JSONDecodeError:
        return False
    if not isinstance(info, dict):
        return False
    dir_info = info.get("dir_info")
    return isinstance(dir_info, dict) and bool(dir_info.get("editable"))


def detect_install_method(
    *,
    sys_prefix: str | None = None,
    package_path: Path | None = None,
    which_fn: WhichFn | None = None,
    editable_override: bool | None = None,
) -> InstallMethod:
    """Detect how Yank was installed (editable, pipx, uv, or standard pip)."""
    which = which_fn or shutil.which
    pkg_file = package_path or Path(__file__).resolve()

    if editable_override is True or (
        editable_override is None
        and ((pkg_file.parent.parent.parent / ".git").exists() or _is_editable_direct_url())
    ):
        return InstallMethod.EDITABLE

    prefix_str = sys_prefix or sys.prefix
    parts_lower = [part.lower() for part in Path(prefix_str).parts]

    if "pipx" in parts_lower and which("pipx") is not None:
        return InstallMethod.PIPX

    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == "uv" and parts_lower[idx + 1] == "tools":
            if which("uv") is not None:
                return InstallMethod.UV
            break

    return InstallMethod.PIP


def check_for_update(
    *,
    current_version: str = __version__,
    api_url: str = RELEASES_LATEST_API,
    timeout: float = 10.0,
    opener: urllib.request.OpenerDirector | None = None,
    install_method: InstallMethod | None = None,
) -> UpdateCheckResult:
    """Check GitHub Releases and compare against the running Yank version."""
    release = fetch_latest_release(api_url=api_url, timeout=timeout, opener=opener)
    method = install_method or detect_install_method()
    newer = is_newer_version(current_version, release.version)
    return UpdateCheckResult(
        current_version=current_version,
        latest_version=release.version,
        update_available=newer,
        install_method=method,
        release=release,
    )


def _download_and_verify_wheel(
    release: ReleaseInfo,
    dest_dir: Path,
    *,
    timeout: float = 30.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[Path, str]:
    if not release.wheel_url or not release.wheel_name:
        raise UpdateError("Release does not provide a binary wheel asset for pip upgrade.")
    if not release.wheel_sha256:
        raise UpdateError(
            "Refusing unverified wheel install: release is missing a SHA-256 digest."
        )
    if not _WHEEL_NAME_RE.fullmatch(release.wheel_name):
        raise UpdateError(f"Refusing unexpected wheel filename '{release.wheel_name}'.")

    safe_url = validate_https_url(release.wheel_url)
    target_path = dest_dir / release.wheel_name
    req = urllib.request.Request(
        safe_url,
        headers={"User-Agent": f"yank/{__version__}"},
        method="GET",
    )
    active_opener = opener or _build_https_opener()
    hasher = hashlib.sha256()
    total_bytes = 0

    try:
        with active_opener.open(req, timeout=timeout) as resp:
            final_url = getattr(resp, "geturl", lambda: safe_url)()
            validate_https_url(final_url)
            with target_path.open("wb") as out_fh:
                while True:
                    chunk = resp.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_WHEEL_DOWNLOAD_BYTES:
                        raise UpdateError(
                            f"Wheel download exceeded max allowed size ({MAX_WHEEL_DOWNLOAD_BYTES} bytes)."
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
    except UpdateError:
        target_path.unlink(missing_ok=True)
        raise
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        target_path.unlink(missing_ok=True)
        raise UpdateError(f"Failed to download wheel '{release.wheel_name}': {exc}") from exc

    actual_sha = hasher.hexdigest().lower()
    if not hmac.compare_digest(actual_sha, release.wheel_sha256.lower()):
        target_path.unlink(missing_ok=True)
        raise UpdateError(
            f"SHA-256 verification failed for '{release.wheel_name}': "
            f"expected {release.wheel_sha256}, got {actual_sha}."
        )

    return (target_path, actual_sha)


@contextlib.contextmanager
def _windows_unblock_running_exe(
    argv0: str | None = None,
    *,
    is_windows: bool | None = None,
    python_executable: str | None = None,
    force: bool = False,
) -> Iterator[None]:
    """Ensure a running Windows ``yank.exe`` is unlocked before ``pip`` runs."""
    check_nt = (os.name == "nt") if is_windows is None else is_windows
    if not check_nt:
        yield
        return

    raw_argv0 = argv0 if argv0 is not None else (sys.argv[0] if sys.argv else "")
    if not raw_argv0:
        yield
        return

    p = Path(raw_argv0)
    if p.name.lower() not in ("yank", "yank.exe"):
        yield
        return

    target_exe = p if p.suffix.lower() == ".exe" else p.with_suffix(".exe")
    if not target_exe.is_file():
        yield
        return

    backup_exe = target_exe.with_name("yank.exe.old")
    try:
        backup_exe.unlink(missing_ok=True)
    except OSError:
        pass

    try:
        os.replace(target_exe, backup_exe)
    except OSError as exc:
        py_exe = python_executable or sys.executable
        extra = " --force --yes" if force else " --yes"
        raise UpdateError(
            "Windows locks yank.exe while it is running. "
            f'Upgrade safely with: "{py_exe}" -m yank update{extra}'
        ) from exc

    try:
        yield
    finally:
        if backup_exe.exists():
            if not target_exe.exists():
                try:
                    os.replace(backup_exe, target_exe)
                except OSError:
                    pass
            else:
                try:
                    backup_exe.unlink(missing_ok=True)
                except OSError:
                    pass


def perform_update(
    *,
    dry_run: bool = False,
    force: bool = False,
    current_version: str = __version__,
    api_url: str = RELEASES_LATEST_API,
    timeout: float = 10.0,
    opener: urllib.request.OpenerDirector | None = None,
    install_method: InstallMethod | None = None,
    which_fn: WhichFn | None = None,
    run_fn: RunFn | None = None,
    python_executable: str | None = None,
) -> UpdateResult:
    """Perform a verified upgrade of Yank without invoking shell interpolation."""
    which = which_fn or shutil.which
    runner = run_fn or subprocess.run
    py_exe = python_executable or sys.executable

    check = check_for_update(
        current_version=current_version,
        api_url=api_url,
        timeout=timeout,
        opener=opener,
        install_method=install_method,
    )
    release = check.release

    if not check.update_available and not force:
        return UpdateResult(
            updated=False,
            dry_run=dry_run,
            from_version=check.current_version,
            to_version=release.version,
            install_method=check.install_method,
            command=(),
            message=f"Yank is already up to date (v{check.current_version}).",
        )

    if check.install_method == InstallMethod.EDITABLE:
        return UpdateResult(
            updated=False,
            dry_run=dry_run,
            from_version=check.current_version,
            to_version=release.version,
            install_method=InstallMethod.EDITABLE,
            command=("git", "pull", "--ff-only"),
            message=(
                f"v{release.version} is available ({release.html_url}). "
                "Editable/source checkout detected — run 'git pull --ff-only && pip install -e .[dev]'."
            ),
        )

    tag_ref = f"git+{REPO_GIT_URL}@{release.tag_name}"

    if check.install_method in (InstallMethod.PIPX, InstallMethod.UV) and which("git") is not None:
        if check.install_method == InstallMethod.PIPX:
            cmd: tuple[str, ...] = ("pipx", "install", "--force", tag_ref)
        else:
            cmd = ("uv", "tool", "install", "--force", tag_ref)

        if dry_run:
            return UpdateResult(
                updated=False,
                dry_run=True,
                from_version=check.current_version,
                to_version=release.version,
                install_method=check.install_method,
                command=cmd,
                message=f"Dry-run: would run {' '.join(cmd)}",
            )

        try:
            proc = runner(list(cmd), capture_output=True, text=True, timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(f"Update command failed: {exc}") from exc

        if proc.returncode != 0:
            err_detail = (proc.stderr or proc.stdout or "").strip()
            raise UpdateError(f"Upgrade failed (exit {proc.returncode}): {err_detail}")

        return UpdateResult(
            updated=True,
            dry_run=False,
            from_version=check.current_version,
            to_version=release.version,
            install_method=check.install_method,
            command=cmd,
            message=f"Updated Yank from v{check.current_version} to v{release.version}.",
        )

    # Verified wheel path (for pip or pipx/uv without git)
    if dry_run:
        if not release.wheel_url or not release.wheel_sha256:
            raise UpdateError(
                "Release does not provide a SHA-256 verified wheel asset for upgrade."
            )
        preview_cmd: tuple[str, ...]
        if check.install_method == InstallMethod.PIPX:
            preview_cmd = ("pipx", "install", "--force", str(release.wheel_name))
        elif check.install_method == InstallMethod.UV:
            preview_cmd = ("uv", "tool", "install", "--force", str(release.wheel_name))
        elif force:
            preview_cmd = (
                py_exe,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--force-reinstall",
                "--no-deps",
                str(release.wheel_name),
            )
        else:
            preview_cmd = (py_exe, "-m", "pip", "install", "--upgrade", str(release.wheel_name))
        return UpdateResult(
            updated=False,
            dry_run=True,
            from_version=check.current_version,
            to_version=release.version,
            install_method=check.install_method,
            command=preview_cmd,
            verified_sha256=release.wheel_sha256,
            message=(
                f"Dry-run: would download {release.wheel_name}, verify SHA-256 "
                f"({release.wheel_sha256[:12]}...), and upgrade to v{release.version}."
            ),
        )

    with tempfile.TemporaryDirectory(prefix="yank_update_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        wheel_path, verified_sha = _download_and_verify_wheel(
            release,
            tmp_dir,
            timeout=max(30.0, timeout),
            opener=opener,
        )
        if check.install_method == InstallMethod.PIPX:
            exec_cmd: tuple[str, ...] = ("pipx", "install", "--force", str(wheel_path))
        elif check.install_method == InstallMethod.UV:
            exec_cmd = ("uv", "tool", "install", "--force", str(wheel_path))
        elif force:
            exec_cmd = (
                py_exe,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--force-reinstall",
                "--no-deps",
                str(wheel_path),
            )
        else:
            exec_cmd = (py_exe, "-m", "pip", "install", "--upgrade", str(wheel_path))

        try:
            with _windows_unblock_running_exe(python_executable=py_exe, force=force):
                proc = runner(
                    list(exec_cmd),
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                if proc.returncode != 0:
                    err_detail = (proc.stderr or proc.stdout or "").strip()
                    raise UpdateError(f"Upgrade failed (exit {proc.returncode}): {err_detail}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(f"Package upgrade command failed: {exc}") from exc

    return UpdateResult(
        updated=True,
        dry_run=False,
        from_version=check.current_version,
        to_version=release.version,
        install_method=check.install_method,
        command=exec_cmd,
        verified_sha256=verified_sha,
        message=f"Updated Yank from v{check.current_version} to v{release.version}.",
    )
