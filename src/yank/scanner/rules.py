"""Built-in ScanRule registry and custom_targets rule builder."""

from __future__ import annotations

import os
import re
from pathlib import Path

from yank.models import AppConfig, ItemKind, RiskLevel, ScanCategory, ScanRule

DEFAULT_RULES: tuple[ScanRule, ...] = (
    # --- Web / JavaScript ---
    ScanRule(
        rule_id="js_node_modules",
        name="Node Modules",
        category=ScanCategory.WEB_JS,
        patterns=("node_modules",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_next",
        name="Next.js Cache",
        category=ScanCategory.WEB_JS,
        patterns=(".next",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_nuxt",
        name="Nuxt Build Cache",
        category=ScanCategory.WEB_JS,
        patterns=(".nuxt",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_turbo",
        name="Turborepo Cache",
        category=ScanCategory.WEB_JS,
        patterns=(".turbo",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_parcel",
        name="Parcel Cache",
        category=ScanCategory.WEB_JS,
        patterns=(".parcel-cache",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_svelte_kit",
        name="SvelteKit Generated",
        category=ScanCategory.WEB_JS,
        patterns=(".svelte-kit",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_dist_build",
        name="JS Build Output",
        category=ScanCategory.WEB_JS,
        patterns=("dist", "build"),
        kind=ItemKind.DIRECTORY,
        required_siblings=("package.json",),
        risk=RiskLevel.CAUTION,
        warning_message="Build output in JS project — verify before removing",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="js_global_caches",
        name="JS Package Manager Caches",
        category=ScanCategory.WEB_JS,
        patterns=(),
        fixed_paths=(
            "~/.npm",
            "~/.cache/yarn",
            "~/.local/share/pnpm/store",
            "~/.bun/install/cache",
        ),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    # --- Python ---
    ScanRule(
        rule_id="py_venv",
        name="Python Virtualenv",
        category=ScanCategory.PYTHON,
        patterns=(".venv", "venv"),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="py_pycache",
        name="Python Bytecode Cache",
        category=ScanCategory.PYTHON,
        patterns=("__pycache__",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="py_tool_caches",
        name="Python Tool Caches",
        category=ScanCategory.PYTHON,
        patterns=(".pytest_cache", ".mypy_cache", ".ruff_cache"),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="py_global_caches",
        name="Python Global Package Caches",
        category=ScanCategory.PYTHON,
        patterns=(),
        fixed_paths=(
            "~/.cache/pip",
            "~/.cache/uv",
            "~/.cache/pypoetry/cache",
        ),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    # --- Compiled / Systems ---
    ScanRule(
        rule_id="rust_target",
        name="Rust Build Target",
        category=ScanCategory.COMPILED,
        patterns=("target",),
        kind=ItemKind.DIRECTORY,
        required_siblings=("Cargo.toml",),
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="rust_cargo_cache",
        name="Cargo Registry Cache",
        category=ScanCategory.COMPILED,
        patterns=(),
        fixed_paths=(
            "~/.cargo/registry/cache",
            "~/.cargo/registry/src",
        ),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="go_caches",
        name="Go Build & Module Caches",
        category=ScanCategory.COMPILED,
        patterns=(),
        fixed_paths=(
            "~/.cache/go-build",
            "~/go/pkg/mod/cache",
        ),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="jvm_gradle_maven",
        name="Gradle / Maven Caches",
        category=ScanCategory.COMPILED,
        patterns=(".gradle",),
        fixed_paths=(
            "~/.gradle/caches",
            "~/.m2/repository",
        ),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.MODERATE,
        warning_message="Re-downloadable JVM artifacts",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="jvm_gradle_build",
        name="Gradle Build Output",
        category=ScanCategory.COMPILED,
        patterns=("build",),
        kind=ItemKind.DIRECTORY,
        required_siblings=("build.gradle", "build.gradle.kts"),
        risk=RiskLevel.MODERATE,
        warning_message="Gradle build output — re-creatable via Gradle",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="cpp_cmake_build",
        name="CMake Build Directory",
        category=ScanCategory.COMPILED,
        patterns=("build", "cmake-build-*"),
        kind=ItemKind.DIRECTORY,
        required_siblings=("CMakeLists.txt",),
        risk=RiskLevel.CAUTION,
        warning_message="CMake build output — verify before removing",
        prune_on_match=True,
    ),
    # --- AI / ML Caches ---
    ScanRule(
        rule_id="ai_huggingface",
        name="Hugging Face Model Cache",
        category=ScanCategory.AI_ML,
        patterns=(),
        fixed_paths=("~/.cache/huggingface",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.MODERATE,
        warning_message="AI Models - Re-downloadable (large bandwidth)",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="ai_ollama",
        name="Ollama Local Models",
        category=ScanCategory.AI_ML,
        patterns=(),
        fixed_paths=("~/.ollama/models",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.MODERATE,
        warning_message="AI Models - Re-downloadable (large bandwidth)",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="ai_torch",
        name="PyTorch Model Cache",
        category=ScanCategory.AI_ML,
        patterns=(),
        fixed_paths=("~/.cache/torch",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.MODERATE,
        warning_message="AI Models - Re-downloadable (large bandwidth)",
        prune_on_match=True,
    ),
    ScanRule(
        rule_id="ai_whisper",
        name="Whisper Model Cache",
        category=ScanCategory.AI_ML,
        patterns=(),
        fixed_paths=("~/.cache/whisper",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.MODERATE,
        warning_message="AI Models - Re-downloadable (large bandwidth)",
        prune_on_match=True,
    ),
    # --- System User Cache ---
    ScanRule(
        rule_id="sys_thumbnails",
        name="Desktop Thumbnails Cache",
        category=ScanCategory.SYSTEM_CACHE,
        patterns=(),
        fixed_paths=("~/.cache/thumbnails",),
        kind=ItemKind.DIRECTORY,
        risk=RiskLevel.SAFE,
        prune_on_match=True,
    ),
)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(raw: str) -> str:
    slug = _SLUG_RE.sub("_", raw.lower()).strip("_")
    return slug[:32] if slug else "target"


def _looks_like_path(target: str) -> bool:
    if target.startswith(("~", "/", "./", "../", ".\\", "..\\")):
        return True
    if "/" in target or "\\" in target:
        return True
    return len(target) >= 2 and target[1] == ":"


def build_custom_rules(custom_targets: list[str]) -> tuple[ScanRule, ...]:
    """Convert user-configured custom_targets strings into ScanRule objects."""
    rules: list[ScanRule] = []
    for index, raw in enumerate(custom_targets, start=1):
        target = raw.strip()
        if not target:
            continue
        rule_id = f"custom_{index}_{_slugify(target)}"
        if _looks_like_path(target):
            rules.append(
                ScanRule(
                    rule_id=rule_id,
                    name=f"Custom Target ({target})",
                    category=ScanCategory.CUSTOM,
                    patterns=(),
                    fixed_paths=(target,),
                    kind=ItemKind.DIRECTORY,
                    risk=RiskLevel.CAUTION,
                    warning_message="Custom configured target",
                    prune_on_match=True,
                )
            )
        else:
            rules.append(
                ScanRule(
                    rule_id=rule_id,
                    name=f"Custom Target ({target})",
                    category=ScanCategory.CUSTOM,
                    patterns=(target,),
                    kind=ItemKind.DIRECTORY,
                    risk=RiskLevel.CAUTION,
                    warning_message="Custom configured target",
                    prune_on_match=True,
                )
            )
    return tuple(rules)


def get_all_rules(config: AppConfig | None = None) -> tuple[ScanRule, ...]:
    """Return all active built-in and custom ScanRules."""
    if config is None or not config.custom_targets:
        return DEFAULT_RULES
    return DEFAULT_RULES + build_custom_rules(config.custom_targets)


def resolve_rule_fixed_paths(rule: ScanRule, home_dir: Path | None = None) -> tuple[Path, ...]:
    """Expand fixed_paths (and environment overrides like GOCACHE) for a rule."""
    home = home_dir or Path.home()
    candidates: list[str] = list(rule.fixed_paths)

    if rule.rule_id == "go_caches":
        for env_key in ("GOCACHE", "GOMODCACHE"):
            env_val = os.environ.get(env_key, "").strip()
            if env_val:
                candidates.append(env_val)
    elif rule.rule_id == "ai_huggingface":
        hf_home = os.environ.get("HF_HOME", "").strip()
        if hf_home:
            candidates.append(hf_home)
    elif rule.rule_id == "ai_ollama":
        ollama_models = os.environ.get("OLLAMA_MODELS", "").strip()
        if ollama_models:
            candidates.append(ollama_models)

    resolved: list[Path] = []
    seen: set[str] = set()
    for raw in candidates:
        if raw == "~":
            expanded = home
        elif raw.startswith(("~/", "~\\")):
            expanded = home / raw[2:]
        else:
            expanded = Path(os.path.expanduser(raw))
        abs_path = Path(os.path.abspath(expanded))
        key = str(abs_path)
        if key not in seen:
            seen.add(key)
            resolved.append(abs_path)
    return tuple(resolved)
