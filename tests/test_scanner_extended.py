"""Unit tests for AI/ML rules, SystemScanner, ContainerScanner, LargeFileScanner, and orchestrator."""

from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path

import pytest

from yank.models import ActionType, AppConfig, ItemKind, RiskLevel, ScanCategory
from yank.scanner import (
    AsyncScanOrchestrator,
    ContainerScanner,
    FilesystemScanner,
    LargeFileScanner,
    SystemScanner,
)
from yank.scanner.system import parse_human_size


def test_ai_ml_and_thumbnail_caches_with_env_overrides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "fake_home"
    hf_env = tmp_path / "custom_hf_home"
    ollama_env = tmp_path / "custom_ollama"
    torch_dir = fake_home / ".cache" / "torch"
    whisper_dir = fake_home / ".cache" / "whisper"
    thumbs_dir = fake_home / ".cache" / "thumbnails"

    for d, payload in (
        (hf_env, b"h" * 2048),
        (ollama_env, b"o" * 4096),
        (torch_dir, b"t" * 1024),
        (whisper_dir, b"w" * 512),
        (thumbs_dir, b"p" * 256),
    ):
        d.mkdir(parents=True)
        (d / "weights.bin").write_bytes(payload)

    monkeypatch.setenv("HF_HOME", str(hf_env))
    monkeypatch.setenv("OLLAMA_MODELS", str(ollama_env))

    scanner = FilesystemScanner(AppConfig(grace_period_days=0), home_dir=fake_home)
    items, _ = scanner.scan(fake_home)

    by_rule = {item.rule_id: item for item in items}
    assert "ai_huggingface" in by_rule
    assert "ai_ollama" in by_rule
    assert "ai_torch" in by_rule
    assert "ai_whisper" in by_rule
    assert "sys_thumbnails" in by_rule

    for ai_rule_id in ("ai_huggingface", "ai_ollama", "ai_torch", "ai_whisper"):
        ai_item = by_rule[ai_rule_id]
        assert ai_item.category == ScanCategory.AI_ML
        assert ai_item.risk == RiskLevel.MODERATE
        assert ai_item.warning_message is not None
        assert "AI Models - Re-downloadable" in ai_item.warning_message
        assert ai_item.action == ActionType.KEEP

    # Disabling include_ai_caches excludes AI/ML items
    no_ai_scanner = FilesystemScanner(
        AppConfig(grace_period_days=0, include_ai_caches=False),
        home_dir=fake_home,
    )
    no_ai_items, _ = no_ai_scanner.scan(fake_home)
    assert all(i.category != ScanCategory.AI_ML for i in no_ai_items)


@pytest.mark.parametrize(
    ("os_release_body", "binary_name", "cache_rel", "expected_cmd"),
    [
        ("ID=ubuntu\nID_LIKE=debian\n", "apt", "var/cache/apt/archives", "sudo apt clean"),
        ("ID=arch\n", "pacman", "var/cache/pacman/pkg", "sudo pacman -Sc"),
        ("ID=fedora\n", "dnf", "var/cache/dnf", "sudo dnf clean all"),
        ("ID=opensuse-tumbleweed\n", "zypper", "var/cache/zypp/packages", "sudo zypper clean --all"),
    ],
)
def test_system_scanner_detects_distro_package_caches_read_only(
    tmp_path: Path,
    os_release_body: str,
    binary_name: str,
    cache_rel: str,
    expected_cmd: str,
) -> None:
    os_rel = tmp_path / "os-release"
    os_rel.write_text(os_release_body, encoding="utf-8")

    cache_root = tmp_path / "sysroot"
    cache_dir = cache_root / cache_rel
    cache_dir.mkdir(parents=True)
    (cache_dir / "pkg1.bin").write_bytes(b"p" * 4096)

    scanner = SystemScanner(
        AppConfig(),
        os_release_path=os_rel,
        cache_root_override=cache_root,
        which_fn=lambda cmd: f"/usr/bin/{cmd}" if cmd == binary_name else None,
        is_root=False,
    )
    items = scanner.scan()
    assert len(items) == 1
    item = items[0]
    assert item.category == ScanCategory.SYSTEM_CACHE
    assert item.rule_id == "sys_pkg_cache"
    assert item.kind == ItemKind.SYSTEM_RESOURCE
    assert item.read_only is True
    assert item.risk == RiskLevel.READ_ONLY
    assert item.cleanup_command == expected_cmd
    assert item.size_bytes == 4096


def test_system_scanner_flatpak_snap_journald_and_missing_binaries(tmp_path: Path) -> None:
    cache_root = tmp_path / "sysroot"
    snap_dir = cache_root / "var" / "lib" / "snapd" / "snaps"
    snap_dir.mkdir(parents=True)
    (snap_dir / "firefox_4173.snap").write_bytes(b"s" * 2048)

    def fake_which(cmd: str) -> str | None:
        return f"/usr/bin/{cmd}" if cmd in {"flatpak", "snap", "journalctl"} else None

    def fake_run(
        cmd: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        exe = cmd[0]
        if exe == "flatpak":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "org.gnome.Platform\t450.0 MB\n"
                    "org.freedesktop.Sdk\t1.0 GB\n"
                ),
                stderr="",
            )
        if exe == "snap":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Name     Version  Rev   Tracking       Publisher  Notes\n"
                    "firefox  120.0    4173  latest/stable  mozilla    disabled\n"
                    "firefox  121.0    4200  latest/stable  mozilla    -\n"
                ),
                stderr="",
            )
        if exe == "journalctl":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Archived and active journals take up 256.0M in the file system.\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="missing")

    scanner = SystemScanner(
        AppConfig(),
        os_release_path=tmp_path / "missing-os-release",
        cache_root_override=cache_root,
        which_fn=fake_which,
        run_fn=fake_run,
        is_root=False,
    )
    items = scanner.scan()
    by_rule = {i.rule_id: i for i in items}

    assert "sys_flatpak" in by_rule
    assert by_rule["sys_flatpak"].cleanup_command == "flatpak uninstall --unused"
    assert by_rule["sys_flatpak"].size_bytes > 1_000_000_000
    assert by_rule["sys_flatpak"].read_only is True

    assert "sys_snap" in by_rule
    assert by_rule["sys_snap"].cleanup_command == "sudo snap remove firefox --revision=4173"
    assert by_rule["sys_snap"].size_bytes == 2048
    assert by_rule["sys_snap"].read_only is True

    assert "sys_journald" in by_rule
    assert by_rule["sys_journald"].cleanup_command == "sudo journalctl --vacuum-time=7d"
    assert by_rule["sys_journald"].size_bytes == 256 * 1024 * 1024
    assert by_rule["sys_journald"].read_only is True

    # Missing all binaries -> empty list with zero errors
    empty_scanner = SystemScanner(
        AppConfig(),
        os_release_path=tmp_path / "missing-os-release",
        cache_root_override=cache_root,
        which_fn=lambda _cmd: None,
        is_root=False,
    )
    assert empty_scanner.scan() == []
    assert parse_human_size("1.5 GiB") == int(1.5 * 1024**3)


def test_container_scanner_docker_podman_and_graceful_failure(tmp_path: Path) -> None:
    docker_ndjson = "\n".join(
        [
            json.dumps({"Type": "Images", "TotalCount": "5", "Reclaimable": "1.5GB (50%)"}),
            json.dumps({"Type": "Build Cache", "TotalCount": "12", "Reclaimable": "500MB"}),
            json.dumps({"Type": "Local Volumes", "TotalCount": "2", "Reclaimable": "0B"}),
        ]
    )
    podman_json = json.dumps(
        {
            "Images": [{"Size": 200_000_000}],
            "Containers": [],
            "Volumes": [{"Size": 50_000_000}],
        }
    )

    def fake_run(
        cmd: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "docker":
            return subprocess.CompletedProcess(cmd, 0, stdout=docker_ndjson, stderr="")
        if cmd[0] == "podman":
            return subprocess.CompletedProcess(cmd, 0, stdout=podman_json, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    scanner = ContainerScanner(
        AppConfig(),
        which_fn=lambda exe: f"/usr/bin/{exe}" if exe in {"docker", "podman"} else None,
        run_fn=fake_run,
    )
    items = scanner.scan()
    by_id = {i.rule_id: i for i in items}

    assert "docker_images" in by_id
    assert by_id["docker_images"].cleanup_command == "docker image prune -f"
    assert by_id["docker_images"].size_bytes == 1_500_000_000
    assert by_id["docker_images"].category == ScanCategory.CONTAINERS

    assert "docker_build_cache" in by_id
    assert by_id["docker_build_cache"].cleanup_command == "docker builder prune -f"
    assert "docker_volumes" not in by_id  # 0B skipped

    assert "podman_images" in by_id
    assert by_id["podman_images"].size_bytes == 200_000_000
    assert "podman_volumes" in by_id
    assert by_id["podman_volumes"].cleanup_command == "podman volume prune -f"

    # Stopped daemon / missing CLI -> zero errors and empty results
    stopped_scanner = ContainerScanner(
        AppConfig(),
        which_fn=lambda exe: "/usr/bin/docker" if exe == "docker" else None,
        run_fn=lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 1, stdout="", stderr="Cannot connect to the Docker daemon"
        ),
    )
    assert stopped_scanner.scan() == []
    assert ContainerScanner(AppConfig(), which_fn=lambda _exe: None).scan() == []


def test_large_file_scanner_threshold_ignore_and_cancellation(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    big_iso = ws / "ubuntu.iso"
    big_iso.write_bytes(b"I" * 8192)
    small_txt = ws / "notes.txt"
    small_txt.write_bytes(b"s" * 512)
    ignored_dir = ws / "isos"
    ignored_dir.mkdir()
    (ignored_dir / "ignored.iso").write_bytes(b"X" * 16384)
    (ws / ".yankignore").write_text("isos/\n", encoding="utf-8")

    scanner = LargeFileScanner(
        AppConfig(grace_period_days=0),
        home_dir=tmp_path / "home",
    )
    items = scanner.scan(ws, min_size_bytes=4096)
    assert len(items) == 1
    assert items[0].path == big_iso
    assert items[0].category == ScanCategory.LARGE_FILES
    assert items[0].kind == ItemKind.FILE
    assert items[0].risk == RiskLevel.CAUTION
    assert items[0].action == ActionType.KEEP

    cancel = threading.Event()
    cancel.set()
    assert scanner.scan(ws, min_size_bytes=1, cancel_event=cancel) == []


@pytest.mark.asyncio
async def test_orchestrator_combines_all_scanners_cleanly(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    proj = ws / "app"
    proj.mkdir(parents=True)
    (proj / "node_modules").mkdir()
    (proj / "node_modules" / "a.js").write_bytes(b"a" * 1024)
    (ws / "big.qcow2").write_bytes(b"q" * 8192)

    sys_scanner = SystemScanner(
        AppConfig(),
        os_release_path=tmp_path / "no-os-rel",
        which_fn=lambda cmd: "/usr/bin/journalctl" if cmd == "journalctl" else None,
        run_fn=lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 0, stdout="Journals take up 10.0M in the file system.", stderr=""
        ),
        is_root=False,
    )
    ctr_scanner = ContainerScanner(
        AppConfig(),
        which_fn=lambda cmd: "/usr/bin/docker" if cmd == "docker" else None,
        run_fn=lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"Type": "Images", "TotalCount": "1", "Reclaimable": "100MB"}),
            stderr="",
        ),
    )

    orchestrator = AsyncScanOrchestrator(
        AppConfig(grace_period_days=0),
        home_dir=tmp_path / "home",
        system_scanner=sys_scanner,
        container_scanner=ctr_scanner,
    )
    items, stats = await orchestrator.scan_all(
        ws,
        include_large_files=True,
        large_file_min_bytes=4096,
    )
    categories = {item.category for item in items}
    assert ScanCategory.WEB_JS in categories
    assert ScanCategory.LARGE_FILES in categories
    assert ScanCategory.SYSTEM_CACHE in categories
    assert ScanCategory.CONTAINERS in categories
    assert stats.matched_items == len(items)


def test_extended_scanners_error_and_timeout_resilience(tmp_path: Path) -> None:
    # ContainerScanner: list JSON format, timeout, and malformed JSON
    list_ctr = ContainerScanner(
        AppConfig(),
        which_fn=lambda exe: "/usr/bin/podman" if exe == "podman" else None,
        run_fn=lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps([{"Type": "Containers", "TotalCount": 2, "Reclaimable": "20MB"}]),
            stderr="",
        ),
    )
    items = list_ctr.scan()
    assert len(items) == 1 and items[0].rule_id == "podman_containers"

    timeout_ctr = ContainerScanner(
        AppConfig(),
        which_fn=lambda exe: "/usr/bin/docker" if exe == "docker" else None,
        run_fn=lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 5.0)),
    )
    assert timeout_ctr.scan() == []

    bad_json_ctr = ContainerScanner(
        AppConfig(),
        which_fn=lambda exe: "/usr/bin/docker" if exe == "docker" else None,
        run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="not-json", stderr=""),
    )
    assert bad_json_ctr.scan() == []

    # LargeFileScanner: invalid paths & older_than_days filter
    lf_scanner = LargeFileScanner(AppConfig(grace_period_days=0), home_dir=tmp_path / "home")
    with pytest.raises(FileNotFoundError):
        lf_scanner.scan(tmp_path / "missing")
    file_p = tmp_path / "file.bin"
    file_p.write_bytes(b"a" * 100)
    with pytest.raises(NotADirectoryError):
        lf_scanner.scan(file_p)

    ws = tmp_path / "lf_ws"
    ws.mkdir()
    (ws / "recent_big.bin").write_bytes(b"b" * 2048)
    assert lf_scanner.scan(ws, min_size_bytes=1024, older_than_days=5) == []

