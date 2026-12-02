"""Recursively unpack a binary/installer/archive into a directory (runs inside gauntlet-tools, no network).

Handles: PyInstaller (pyinstxtractor-ng), zip-family incl. zips appended to executables, Electron .asar,
tar/gz/xz/bz2, 7-Zip formats (7z, MSI, CAB, NSIS installers, RAR, ISO, deb), Inno Setup (innoextract).
Writes <out>/_gauntlet_manifest.json.
"""

from __future__ import annotations

import json
import mmap
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

MAX_DEPTH = 4
MAX_TOTAL_BYTES = 30 * 1024**3
MAX_FILES = 400_000

ZIP_EXT = {".zip", ".jar", ".war", ".ear", ".apk", ".aab", ".whl", ".egg", ".nupkg", ".vsix", ".appx",
           ".msix", ".xpi", ".crx", ".ipa", ".pyz"}
SEVENZ_EXT = {".7z", ".msi", ".cab", ".rar", ".iso", ".deb", ".rpm", ".dmg", ".xz", ".lzma", ".wim"}
TAR_EXT = {".tar", ".tgz", ".gz", ".bz2", ".tbz", ".txz"}
# containers that happen to be zips but hold no code worth unpacking
SKIP_EXT = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".glb", ".gltf", ".usdz", ".kmz", ".unitypackage"}

PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
EXE_MAGIC = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

state = {"files": 0, "bytes": 0}
manifest = {"extracted": [], "binaries": [], "warnings": []}


def head(path: Path, n: int = 8) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def is_exe(path: Path) -> bool:
    h = head(path, 4)
    return any(h.startswith(m) for m in EXE_MAGIC)


def contains(path: Path, needle: bytes) -> bool:
    try:
        with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return mm.find(needle) != -1
    except (OSError, ValueError):
        return False


def safe_dest(base: Path, name: str) -> Path | None:
    dest = (base / name).resolve()
    return dest if str(dest).startswith(str(base.resolve()) + os.sep) else None


def account(n_bytes: int) -> None:
    state["files"] += 1
    state["bytes"] += n_bytes
    if state["files"] > MAX_FILES or state["bytes"] > MAX_TOTAL_BYTES:
        raise RuntimeError("unpack limits exceeded (possible archive bomb)")


def unzip(src: Path, dest: Path) -> None:
    with zipfile.ZipFile(src) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = safe_dest(dest, info.filename)
            if target is None:
                manifest["warnings"].append(f"{src.name}: skipped unsafe path {info.filename!r}")
                continue
            account(info.file_size)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as fin, open(target, "wb") as fout:
                shutil.copyfileobj(fin, fout)


def untar(src: Path, dest: Path) -> None:
    with tarfile.open(src) as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            target = safe_dest(dest, m.name)
            if target is None:
                continue
            account(m.size)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tf.extractfile(m) as fin, open(target, "wb") as fout:
                shutil.copyfileobj(fin, fout)


def unasar(src: Path, dest: Path) -> None:
    """Electron asar: 16-byte pickle prefix, JSON header, then concatenated file bodies."""
    with open(src, "rb") as fh:
        _, header_size, _, json_size = struct.unpack("<4I", fh.read(16))
        header = json.loads(fh.read(json_size))
        base = 8 + header_size

        def walk(node: dict, rel: str):
            for name, entry in node.get("files", {}).items():
                path = f"{rel}/{name}" if rel else name
                if "files" in entry:
                    walk(entry, path)
                elif entry.get("unpacked") or "offset" not in entry:
                    continue   # lives in app.asar.unpacked next to the archive
                else:
                    target = safe_dest(dest, path)
                    if target is None:
                        continue
                    size = int(entry["size"])
                    account(size)
                    fh.seek(base + int(entry["offset"]))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(fh.read(size))
        walk(header, "")


def run_tool(cmd: list[str], cwd: Path | None = None) -> bool:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=3600)
    if p.returncode != 0:
        manifest["warnings"].append(f"{cmd[0]} exit {p.returncode}: {(p.stderr or p.stdout).strip()[-300:]}")
    return p.returncode == 0


def methods_for(path: Path) -> list[str]:
    ext = path.suffix.lower()
    if ext in SKIP_EXT:
        return []
    if ext == ".asar":
        return ["asar"]
    if is_exe(path):
        found = []
        if contains(path, PYI_MAGIC):
            found.append("pyinstaller")
        if contains(path, b"Inno Setup Setup Data"):
            found.append("inno")
        elif contains(path, b"NullsoftInst"):
            found.append("7z")
        if zipfile.is_zipfile(path):
            found.append("zip")      # zip appended to an executable (self-extractors, content bundles)
        return found
    if ext in ZIP_EXT or (ext not in TAR_EXT | SEVENZ_EXT and head(path, 4) == b"PK\x03\x04"):
        return ["zip"] if zipfile.is_zipfile(path) else []
    if ext in TAR_EXT or path.name.endswith((".tar.gz", ".tar.xz", ".tar.bz2")):
        try:
            if tarfile.is_tarfile(path):
                return ["tar"]
        except OSError:
            pass
    if ext in SEVENZ_EXT or head(path, 6) == b"7z\xbc\xaf\x27\x1c" or head(path, 8) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return ["7z"]
    return []


def extract(path: Path, out: Path, depth: int) -> None:
    if depth > MAX_DEPTH:
        manifest["warnings"].append(f"max depth reached at {path}")
        return
    for method in methods_for(path):
        dest = out / f"{path.name}.{method}"
        n = 1
        while dest.exists():
            n += 1
            dest = out / f"{path.name}.{method}{n}"
        dest.mkdir(parents=True)
        ok = True
        try:
            if method == "zip":
                unzip(path, dest)
            elif method == "tar":
                untar(path, dest)
            elif method == "asar":
                unasar(path, dest)
            elif method == "7z":
                ok = run_tool(["7zz", "x", "-y", "-snl-", f"-o{dest}", str(path)])
            elif method == "inno":
                ok = run_tool(["innoextract", "--silent", "-d", str(dest), str(path)])
            elif method == "pyinstaller":
                tmp = dest / "_pyi"
                tmp.mkdir()
                shutil.copy(path, tmp / path.name)     # extractor writes next to cwd; keep the source read-only
                ok = run_tool(["pyinstxtractor-ng", path.name], cwd=tmp)
                (tmp / path.name).unlink()
                for child in tmp.iterdir():
                    child.rename(dest / child.name)
                tmp.rmdir()
        except Exception as exc:   # corrupt or hostile input: record and keep going
            ok = False
            manifest["warnings"].append(f"{method} on {path.name}: {exc}")
        files = [p for p in dest.rglob("*") if p.is_file()]
        if not files:
            shutil.rmtree(dest, ignore_errors=True)
            continue
        manifest["extracted"].append({"source": str(path), "method": method, "dest": str(dest),
                                      "files": len(files), "ok": ok})
        for child in files:
            if child.suffix == ".pyc" or child.name == "base_library.zip" or child.stat().st_size < 64:
                continue
            extract(child, child.parent, depth + 1)


def main() -> int:
    target, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    targets = [p for p in sorted(target.rglob("*")) if p.is_file()] if target.is_dir() else [target]
    for t in targets:
        if t.is_dir() or not methods_for(t):
            continue
        extract(t, out, 1)
    for t in targets:
        if is_exe(t):
            manifest["binaries"].append(str(t))
    for p in sorted(out.rglob("*")):
        if p.is_file() and not p.is_symlink() and is_exe(p):
            manifest["binaries"].append(str(p))
    manifest["stats"] = dict(state)
    (out / "_gauntlet_manifest.json").write_text(json.dumps(manifest, indent=1))
    print(json.dumps({"extracted": len(manifest["extracted"]), "binaries": len(manifest["binaries"]),
                      "warnings": len(manifest["warnings"]), **state}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
