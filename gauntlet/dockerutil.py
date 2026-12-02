"""Thin wrapper over the container CLI: docker, or rootless podman.

Host paths are mounted at the SAME absolute path inside containers, so tool
output paths line up with the host and git worktrees resolve.

The engine is GAUNTLET_ENGINE (docker | podman), else docker when it is installed,
else podman (headless servers can run gauntlet under rootless podman without the
docker group). Under rootless podman a container that runs as the host
uid gets --userns=keep-id, so files it writes to rw mounts belong to the user
(plain --user there would map to a subordinate uid instead).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def engine() -> str:
    """The container CLI to run: GAUNTLET_ENGINE, else docker if installed, else podman ("docker" if neither)."""
    forced = os.environ.get("GAUNTLET_ENGINE", "").strip()
    if forced in ("docker", "podman"):
        return forced
    if shutil.which("docker"):
        return "docker"
    return "podman" if shutil.which("podman") else "docker"


def rootless_podman() -> bool:
    return engine() == "podman" and os.getuid() != 0


def git_common_dir(path: Path) -> Path | None:
    """For a git worktree (.git is a file), the main repo's .git dir lives elsewhere and must be mounted too."""
    dotgit = path / ".git"
    if not dotgit.is_file():
        return None
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        return Path(out)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def run(
    image: str,
    args: list[str],
    *,
    ro: list[Path] = (),
    rw: list[Path] = (),
    binds: list[tuple[Path, str, str]] = (),
    env: dict[str, str] | None = None,
    network: str | None = None,
    as_user: bool = True,
    entrypoint: str | None = None,
    workdir: Path | str | None = None,
    timeout: int | None = None,
    log_path: Path | None = None,
    name: str | None = None,
) -> subprocess.CompletedProcess:
    cmd = [engine(), "run", "--rm", "--security-opt", "no-new-privileges"]
    if name:
        cmd += ["--name", name]
    if as_user:
        if rootless_podman():
            cmd += ["--userns", "keep-id"]
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    if network:
        cmd += ["--network", network]
    if entrypoint is not None:
        cmd += ["--entrypoint", entrypoint]
    if workdir:
        cmd += ["--workdir", str(workdir)]
    seen = set()
    for p, mode in [(p, "ro") for p in ro] + [(p, "rw") for p in rw]:
        p = Path(p).resolve()
        if p in seen:
            continue
        seen.add(p)
        cmd += ["-v", f"{p}:{p}:{mode}"]
        if mode == "ro":
            common = git_common_dir(p)
            if common and common not in seen:
                seen.add(common)
                cmd += ["-v", f"{common}:{common}:ro"]
    for host, inside, mode in binds:
        cmd += ["-v", f"{Path(host).resolve()}:{inside}:{mode}"]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    cmd.append(image)
    cmd += [str(a) for a in args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if log_path:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a") as fh:
            fh.write("$ " + " ".join(cmd) + "\n")
            fh.write(proc.stdout[-200_000:])
            fh.write(proc.stderr[-200_000:])
            fh.write(f"\n[exit {proc.returncode}]\n\n")
    return proc


def image_present(image: str) -> bool:
    return subprocess.run([engine(), "image", "inspect", image], capture_output=True).returncode == 0


def container_state(name: str) -> str | None:
    p = subprocess.run([engine(), "container", "inspect", "-f", "{{.State.Status}}", name], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([engine(), *args], capture_output=True, text=True, check=check)
