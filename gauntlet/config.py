"""Pinned tool versions, paths, and per-target config loading."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

VERSION = "0.2.0"


class ConfigError(Exception):
    """Bad user configuration (config file, accept rules). The CLI reports it and exits 2."""

# Every container image is pinned. Bump here, then `gauntlet setup` pulls them.
IMAGES = {
    # fully qualified: podman refuses short names without a search registry (docker reads them the same)
    "sonarqube": "docker.io/library/sonarqube:26.10.0.133078-community",
    "sonar-scanner": "docker.io/sonarsource/sonar-scanner-cli:12.1.0.3233_8.0.1",
    "semgrep": "docker.io/semgrep/semgrep:1.180.0",
    "trivy": "docker.io/aquasec/trivy:0.75.0",
    "gitleaks": "docker.io/zricethezav/gitleaks:v8.30.1",
    "clamav": "docker.io/clamav/clamav:1.5.4-debian",
}

# Built locally from tools/Dockerfile. The tag follows the toolkit version so a
# Dockerfile change plus a VERSION bump forces a rebuild.
TOOLS_IMAGE = f"gauntlet-tools:{VERSION}"

# YARA Forge "core" ruleset (low false-positive rules). Pinned + checksummed.
YARA_FORGE_RELEASE = "20261011"
YARA_FORGE_SHA256 = "bf0cc68e60df44bee4e9906713160889e7c2142b14621394860a45e629035147"

SONAR_CONTAINER = "gauntlet-sonarqube"
SONAR_NETWORK = "gauntlet"
SONAR_PORT = int(os.environ.get("GAUNTLET_SONAR_PORT", "9000"))
SONAR_HOST_URL = f"http://127.0.0.1:{SONAR_PORT}"

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"

_xdg = lambda var, default: Path(os.environ.get(var) or Path.home() / default)
CONFIG_HOME = _xdg("XDG_CONFIG_HOME", ".config") / "gauntlet"
CACHE_HOME = _xdg("XDG_CACHE_HOME", ".cache") / "gauntlet"
DATA_HOME = _xdg("XDG_DATA_HOME", ".local/share") / "gauntlet"
RUNS_HOME = DATA_HOME / "runs"
SONAR_CREDS = CONFIG_HOME / "sonar.json"
TARGETS_DIR = CONFIG_HOME / "targets"

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Skipped by the code scanners (semgrep, sonar, gitleaks working tree). Trivy
# still reads lockfiles, so dependency results are unaffected.
DEFAULT_EXCLUDES = [
    "**/node_modules/**",
    "**/.git/**",
    "**/*.min.js",
    "**/*.map",
    "**/__pycache__/**",
    "**/.venv*/**",
    "**/venv/**",
]

DEFAULT_SEMGREP_PACKS = ["p/default"]


def load_target_config(name: str, src_dir: Path | None, explicit: Path | None) -> tuple[dict, Path | None]:
    """First match wins: --config, <src>/.gauntlet.toml, ~/.config/gauntlet/targets/<name>.toml."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    if src_dir:
        candidates.append(src_dir / ".gauntlet.toml")
    candidates.append(TARGETS_DIR / f"{name}.toml")
    for path in candidates:
        if path.is_file():
            try:
                with open(path, "rb") as fh:
                    return tomllib.load(fh), path
            except (tomllib.TOMLDecodeError, OSError) as exc:
                raise ConfigError(f"cannot read config {path}: {exc}") from exc
        if path is explicit:
            raise ConfigError(f"config not found: {path}")
    return {}, None
