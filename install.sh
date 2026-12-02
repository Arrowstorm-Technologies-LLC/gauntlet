#!/usr/bin/env bash
# Symlink the gauntlet CLI onto PATH (repo edits are live; no reinstall needed).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${GAUNTLET_BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$bin"
ln -sfn "$here/bin/gauntlet" "$bin/gauntlet"
echo "linked $bin/gauntlet -> $here/bin/gauntlet"
case ":$PATH:" in *":$bin:"*) ;; *) echo "note: $bin is not on PATH";; esac
command -v docker >/dev/null || command -v podman >/dev/null || echo "note: neither docker nor podman found (Arch: sudo pacman -S docker; Ubuntu: apt install podman, used rootless)"
echo "next: gauntlet setup && gauntlet selftest"
