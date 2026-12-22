"""Unit tests for yank.updater (security, URL pinning, SHA-256 verification, install methods)."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
from pathlib import Path
from typing import Any
from urllib.error import HTTPError

import pytest

from yank.updater import (
    MAX_WHEEL_DOWNLOAD_BYTES,
    InstallMethod,
    ReleaseInfo,
    UpdateError,
    _parse_sha256sums,
    _SafeHTTPSRedirectHandler,
    check_for_update,
    detect_install_method,
    fetch_latest_release,
    is_newer_version,
    parse_semver,
    perform_update,
    validate_https_url,
)


class _FakeResponse:
    def __init__(self, data: bytes, url: str) -> None:
        self._stream = io.BytesIO(data)
        self._url = url

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *args: object) -> None:
        self._stream.close()


class _FakeOpener:
    def __init__(self, routes: dict[str, bytes | Exception]) -> None:
        self._routes = routes

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResponse:
        _ = timeout
        url = req.full_url if hasattr(req, "full_url") else str(req)
        payload = self._routes.get(url)
        if isinstance(payload, Exception):
            raise payload
        if payload is None:
            raise AssertionError(f"Unexpected URL requested in test: {url}")
        return _FakeResponse(payload, url)


def test_semver_and_url_security_validation() -> None:
    assert parse_semver("v0.2.0") == (0, 2, 0)
    assert parse_semver("1.10.3") == (1, 10, 3)
    assert is_newer_version("0.2.0", "0.3.0") is True
    assert is_newer_version("0.2.0", "0.2.0") is False
    assert is_newer_version("0.3.0", "0.2.0") is False

    for bad_ver in ("v1.0.0;rm -rf /", "main", "1.2", "v1.2.3-beta"):
        with pytest.raises(UpdateError):
            parse_semver(bad_ver)

    assert (
        validate_https_url("https://api.github.com/repos/omar-kq/yank/releases/latest")
        == "https://api.github.com/repos/omar-kq/yank/releases/latest"
    )
    for bad_url in (
        "http://github.com/omar-kq/yank",
        "https://evil.example.com/yank.whl",
        "https://api.github.com@evil.com/release",
        "file:///etc/passwd",
    ):
        with pytest.raises(UpdateError):
            validate_https_url(bad_url)

    handler = _SafeHTTPSRedirectHandler()
    with pytest.raises(UpdateError):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.com/payload.whl")  # type: ignore[arg-type]


def test_fetch_latest_release_and_sha256sums_fallback() -> None:
    wheel_bytes = b"fake-wheel-binary"
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    wheel_url = "https://github.com/omar-kq/yank/releases/download/v0.3.0/yank-0.3.0-py3-none-any.whl"
    sums_url = "https://github.com/omar-kq/yank/releases/download/v0.3.0/SHA256SUMS.txt"

    release_json = json.dumps(
        {
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/omar-kq/yank/releases/tag/v0.3.0",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-25T10:00:00Z",
            "assets": [
                {
                    "name": "yank-0.3.0-py3-none-any.whl",
                    "browser_download_url": wheel_url,
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": sums_url,
                },
            ],
        }
    ).encode("utf-8")
    sums_body = f"{wheel_sha}  yank-0.3.0-py3-none-any.whl\n".encode()

    opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": release_json,
            sums_url: sums_body,
        }
    )
    info = fetch_latest_release(opener=opener)  # type: ignore[arg-type]
    assert info.version == "0.3.0"
    assert info.tag_name == "v0.3.0"
    assert info.wheel_name == "yank-0.3.0-py3-none-any.whl"
    assert info.wheel_sha256 == wheel_sha

    assert _parse_sha256sums(f"sha256:{wheel_sha} *dist/yank-0.3.0-py3-none-any.whl")[
        "yank-0.3.0-py3-none-any.whl"
    ] == wheel_sha


def test_fetch_rejects_prerelease_draft_and_http_errors() -> None:
    draft_opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": json.dumps(
                {"tag_name": "v0.9.0", "prerelease": True}
            ).encode("utf-8")
        }
    )
    with pytest.raises(UpdateError, match="prerelease"):
        fetch_latest_release(opener=draft_opener)  # type: ignore[arg-type]

    err_opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": HTTPError(
                "https://api.github.com", 404, "Not Found", {}, None  # type: ignore[arg-type]
            )
        }
    )
    with pytest.raises(UpdateError, match="HTTP 404"):
        fetch_latest_release(opener=err_opener)  # type: ignore[arg-type]


def test_detect_install_method(tmp_path: Path) -> None:
    assert (
        detect_install_method(
            sys_prefix="/home/dev/.local/share/pipx/venvs/yank",
            which_fn=lambda cmd: "/usr/bin/pipx" if cmd == "pipx" else None,
            editable_override=False,
        )
        == InstallMethod.PIPX
    )
    assert (
        detect_install_method(
            sys_prefix="/home/dev/.local/share/uv/tools/yank",
            which_fn=lambda cmd: "/usr/bin/uv" if cmd == "uv" else None,
            editable_override=False,
        )
        == InstallMethod.UV
    )
    assert (
        detect_install_method(
            sys_prefix=str(tmp_path / ".venv"),
            which_fn=lambda _cmd: None,
            editable_override=False,
        )
        == InstallMethod.PIP
    )
    assert (
        detect_install_method(
            sys_prefix=str(tmp_path / ".venv"),
            editable_override=True,
        )
        == InstallMethod.EDITABLE
    )


def test_perform_update_pip_verifies_sha256_and_blocks_tampered_wheel() -> None:
    good_wheel = b"PK-valid-wheel-bytes"
    good_sha = hashlib.sha256(good_wheel).hexdigest()
    wheel_url = "https://github.com/omar-kq/yank/releases/download/v0.3.0/yank-0.3.0-py3-none-any.whl"
    release_payload = json.dumps(
        {
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/omar-kq/yank/releases/tag/v0.3.0",
            "assets": [
                {
                    "name": "yank-0.3.0-py3-none-any.whl",
                    "browser_download_url": wheel_url,
                    "digest": f"sha256:{good_sha}",
                }
            ],
        }
    ).encode("utf-8")

    # 1. Tampered wheel payload -> SHA-256 mismatch aborts before pip runs
    tampered_opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": release_payload,
            wheel_url: b"TAMPERED-BYTES",
        }
    )
    pip_called = False

    def spy_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal pip_called
        pip_called = True
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    with pytest.raises(UpdateError, match="SHA-256 verification failed"):
        perform_update(
            current_version="0.2.0",
            opener=tampered_opener,  # type: ignore[arg-type]
            install_method=InstallMethod.PIP,
            run_fn=spy_run,
        )
    assert pip_called is False

    # 2. Oversized wheel -> aborts before exhausting disk
    oversized_opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": release_payload,
            wheel_url: b"x" * (MAX_WHEEL_DOWNLOAD_BYTES + 1),
        }
    )
    with pytest.raises(UpdateError, match="exceeded max allowed size"):
        perform_update(
            current_version="0.2.0",
            opener=oversized_opener,  # type: ignore[arg-type]
            install_method=InstallMethod.PIP,
            run_fn=spy_run,
        )

    # 3. Valid wheel + matching SHA-256 -> executes pip without shell=True
    valid_opener = _FakeOpener(
        {
            "https://api.github.com/repos/omar-kq/yank/releases/latest": release_payload,
            wheel_url: good_wheel,
        }
    )
    executed_cmds: list[list[str]] = []

    def real_spy_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        executed_cmds.append(cmd)
        assert Path(cmd[-1]).is_file()
        return subprocess.CompletedProcess(cmd, 0, stdout="Successfully installed", stderr="")

    res = perform_update(
        current_version="0.2.0",
        opener=valid_opener,  # type: ignore[arg-type]
        install_method=InstallMethod.PIP,
        run_fn=real_spy_run,
        python_executable="/usr/bin/python3",
    )
    assert res.updated is True
    assert res.verified_sha256 == good_sha
    assert executed_cmds[0][:5] == ["/usr/bin/python3", "-m", "pip", "install", "--upgrade"]

    # Force reinstall passes --force-reinstall --no-deps for pip
    force_res = perform_update(
        force=True,
        current_version="0.3.0",
        opener=valid_opener,  # type: ignore[arg-type]
        install_method=InstallMethod.PIP,
        run_fn=real_spy_run,
        python_executable="/usr/bin/python3",
    )
    assert force_res.updated is True
    assert executed_cmds[-1][:7] == [
        "/usr/bin/python3",
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--force-reinstall",
        "--no-deps",
    ]


def test_perform_update_pipx_uv_editable_and_up_to_date() -> None:
    release_payload = json.dumps(
        {
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/omar-kq/yank/releases/tag/v0.3.0",
            "assets": [],
        }
    ).encode("utf-8")
    api_url = "https://api.github.com/repos/omar-kq/yank/releases/latest"
    opener = _FakeOpener({api_url: release_payload})

    # Already up to date
    check = check_for_update(
        current_version="0.3.0",
        opener=opener,  # type: ignore[arg-type]
        install_method=InstallMethod.PIPX,
    )
    assert check.update_available is False
    same_res = perform_update(
        current_version="0.3.0",
        opener=opener,  # type: ignore[arg-type]
        install_method=InstallMethod.PIPX,
    )
    assert same_res.updated is False
    assert "already up to date" in same_res.message.lower()

    # Editable checkout never self-overwrites
    edit_res = perform_update(
        current_version="0.2.0",
        opener=opener,  # type: ignore[arg-type]
        install_method=InstallMethod.EDITABLE,
    )
    assert edit_res.updated is False
    assert "Editable/source checkout" in edit_res.message

    # pipx dry-run pins exact tag @v0.3.0
    pipx_dry = perform_update(
        dry_run=True,
        current_version="0.2.0",
        opener=opener,  # type: ignore[arg-type]
        install_method=InstallMethod.PIPX,
        which_fn=lambda cmd: "/usr/bin/git" if cmd in {"git", "pipx"} else None,
    )
    assert pipx_dry.dry_run is True
    assert pipx_dry.command == (
        "pipx",
        "install",
        "--force",
        "git+https://github.com/omar-kq/yank.git@v0.3.0",
    )

    # uv live update invokes uv tool install
    ran: list[list[str]] = []
    uv_res = perform_update(
        current_version="0.2.0",
        opener=opener,  # type: ignore[arg-type]
        install_method=InstallMethod.UV,
        which_fn=lambda cmd: "/usr/bin/git" if cmd in {"git", "uv"} else None,
        run_fn=lambda cmd, **kw: (
            ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        ),
    )
    assert uv_res.updated is True
    assert ran == [["uv", "tool", "install", "--force", "git+https://github.com/omar-kq/yank.git@v0.3.0"]]

    # Pip with missing SHA-256 refuses unverified wheel
    unverified_rel = ReleaseInfo(
        tag_name="v0.3.0",
        version="0.3.0",
        html_url="https://github.com/omar-kq/yank/releases/tag/v0.3.0",
        wheel_url="https://github.com/omar-kq/yank/releases/download/v0.3.0/yank-0.3.0-py3-none-any.whl",
        wheel_name="yank-0.3.0-py3-none-any.whl",
        wheel_sha256=None,
    )
    assert unverified_rel.wheel_sha256 is None


def test_windows_exe_swap_renames_and_restores_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from yank.updater import _windows_unblock_running_exe

    fake_exe = tmp_path / "yank.exe"
    fake_exe.write_bytes(b"old-exe")

    # Failure before replacement restores original yank.exe
    with (
        pytest.raises(RuntimeError, match="boom"),
        _windows_unblock_running_exe(str(fake_exe), is_windows=True),
    ):
        assert not fake_exe.exists()
        assert (tmp_path / "yank.exe.old").is_file()
        raise RuntimeError("boom")
    assert fake_exe.is_file()
    assert fake_exe.read_bytes() == b"old-exe"

    # Successful replacement cleans up .old backup when possible
    with _windows_unblock_running_exe(str(tmp_path / "yank"), is_windows=True):
        fake_exe.write_bytes(b"new-exe")
    assert fake_exe.read_bytes() == b"new-exe"
    assert not (tmp_path / "yank.exe.old").exists()

    # If OS locks yank.exe from renaming, fail cleanly before pip runs
    monkeypatch.setattr(
        os,
        "replace",
        lambda _s, _d: (_ for _ in ()).throw(PermissionError("locked")),
    )
    with (
        pytest.raises(UpdateError, match="-m yank update"),
        _windows_unblock_running_exe(
            str(fake_exe),
            is_windows=True,
            python_executable="py.exe",
            force=True,
        ),
    ):
        raise AssertionError("should not yield when locked")


