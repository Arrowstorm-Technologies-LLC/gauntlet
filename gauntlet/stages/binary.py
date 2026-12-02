"""Binary stages: unpack, exploit-mitigation/signature checks, YARA, capa (--deep), ClamAV.

Everything that parses the untrusted binary runs in a container with no network.
"""

from __future__ import annotations

import hashlib
import io
import json
import urllib.request
import zipfile
from pathlib import Path

from .. import dockerutil as d
from ..config import CACHE_HOME, IMAGES, TOOLS_DIR, TOOLS_IMAGE, YARA_FORGE_RELEASE, YARA_FORGE_SHA256
from ..context import Run, StageError
from ..findings import Finding

YARA_DIR = CACHE_HOME / "yara"
CLAM_DB = CACHE_HOME / "clamav"


def _tools(ctx: Run | None, args: list, ro: list, rw: list, timeout=7200, log="tools.log"):
    return d.run(TOOLS_IMAGE, ["python", *args] if str(args[0]).endswith(".py") else args,
                 ro=[TOOLS_DIR, *ro], rw=rw, network="none", timeout=timeout,
                 env={"USER": "gauntlet", "LOGNAME": "gauntlet"},   # host uid has no passwd entry in the image
                 log_path=(ctx.logs / log) if ctx else None)


def _primary(ctx: Run) -> list[Path]:
    """The binaries the user pointed at (vs ones bundled inside them)."""
    if ctx.target.is_file():
        return [ctx.target]
    return [p for p in ctx.binaries if p.parent == ctx.target]


# ---------- unpack ----------

def unpack(ctx: Run) -> list[Finding]:
    ctx.unpack_dir.mkdir(parents=True, exist_ok=True)
    proc = _tools(ctx, [TOOLS_DIR / "unpack.py", ctx.target, ctx.unpack_dir], ro=[ctx.target], rw=[ctx.unpack_dir],
                  log="unpack.log")
    manifest_path = ctx.unpack_dir / "_gauntlet_manifest.json"
    if proc.returncode != 0 or not manifest_path.exists():
        raise StageError(f"unpack failed (exit {proc.returncode}): {proc.stderr.strip()[-300:]}")
    m = json.loads(manifest_path.read_text())
    ctx.binaries = [Path(p) for p in m["binaries"]]
    (ctx.run_dir / "unpack.json").write_text(json.dumps(m, indent=1))
    for e in m["extracted"]:
        src = e["source"]
        shown = ctx.target.name if src == str(ctx.target) else ctx.rel(src, ctx.unpack_dir)
        ctx.note(f"unpacked {shown} via {e['method']}: {e['files']} files")
    for w in m["warnings"]:
        ctx.note(f"unpack warning: {w}")
        if "skipped unsafe path" not in w:     # a deliberately refused path is not a coverage gap; the rest are
            ctx.mark_incomplete(f"unpack: {w}")
    if any(e["method"] == "pyinstaller" for e in m["extracted"]):
        ctx.note("PyInstaller bundle: Python code ships as bytecode (.pyc), which the code scanners cannot read. "
                 "Pass the project tree with --source to analyse the Python itself.")
    ctx.log(f"unpack   {len(m['extracted'])} layers, {len(ctx.binaries)} executables, {m['stats']['files']} files")
    return []


# ---------- hardening + signatures ----------

PE_CHECKS = {
    # check: (title, primary severity, bundled severity)
    "aslr": ("ASLR (DYNAMIC_BASE) disabled", "medium", "low"),
    "dep": ("DEP (NX_COMPAT) disabled", "medium", "low"),
    "cfg": ("Control Flow Guard not enabled", "low", None),
    "high_entropy_va": ("High-entropy (64-bit) ASLR disabled", "low", None),
    "safeseh": ("SafeSEH missing (32-bit)", "low", None),
}
ELF_CHECKS = {
    "pie": ("Not position-independent (no PIE)", "medium", "low"),
    "nx": ("Executable stack (no NX)", "medium", "low"),
    "canary": ("No stack canaries", "low", None),
    "fortify": ("No FORTIFY_SOURCE", "info", None),
}


def hardening(ctx: Run) -> list[Finding]:
    if not ctx.binaries:
        return []
    listing = ctx.run_dir / "binaries.txt"
    listing.write_text("\n".join(map(str, ctx.binaries)) + "\n")
    out = ctx.run_dir / "binaries.json"
    proc = _tools(ctx, [TOOLS_DIR / "bincheck.py", listing, out], ro=[ctx.target, *([ctx.unpack_dir] if ctx.unpack_dir else [])],
                  rw=[ctx.run_dir], log="bincheck.log")
    if not out.exists():
        raise StageError(f"bincheck failed (exit {proc.returncode}): {proc.stderr.strip()[-300:]}")
    results = json.loads(out.read_text())
    primary = {str(p) for p in _primary(ctx)}
    findings, bundled = [], {}
    for r in results:
        if "error" in r:
            continue
        is_primary = r["path"] in primary
        rel = _display(ctx, r["path"])
        table = PE_CHECKS if r["format"] == "PE" else ELF_CHECKS if r["format"] == "ELF" else {}
        for check, (title, sev_p, sev_b) in table.items():
            if r["checks"].get(check) is not False:
                continue
            if is_primary:
                findings.append(Finding(tool="bincheck", category="hardening", severity=sev_p, rule=check,
                                        title=title, path=rel, extra={"format": r["format"]}))
            elif sev_b:
                bundled.setdefault((check, title, sev_b), []).append(rel)
        if r["format"] == "ELF" and is_primary and r["checks"].get("relro") != "full":
            findings.append(Finding(tool="bincheck", category="hardening", severity="low", rule="relro",
                                    title=f"RELRO {r['checks'].get('relro')} (not full)", path=rel))
        if r["format"] == "ELF" and r.get("rpath"):
            findings.append(Finding(tool="bincheck", category="hardening", severity="low" if is_primary else "info",
                                    rule="rpath", title="RPATH/RUNPATH set (library search hijack risk if writable)",
                                    path=rel, detail="\n".join(r["rpath"])))
        sig = r.get("signature")
        if sig and is_primary:
            if not sig["signed"]:
                findings.append(Finding(
                    tool="bincheck", category="hardening", severity="medium", rule="unsigned",
                    title="Executable is not Authenticode-signed", path=rel,
                    detail="Windows SmartScreen / Defender will warn on first run and nobody can verify the file "
                           "came from you or was not modified in transit."))
            elif not sig["valid"]:
                findings.append(Finding(tool="bincheck", category="hardening", severity="high", rule="bad-signature",
                                        title="Authenticode signature present but INVALID", path=rel, detail=sig.get("detail", "")))
    for (check, title, sev), paths in bundled.items():
        findings.append(Finding(
            tool="bincheck", category="hardening", severity=sev, rule=check,
            title=f"{title} in {len(paths)} bundled binar{'y' if len(paths) == 1 else 'ies'}",
            path=paths[0] if len(paths) == 1 else "(bundled)", detail="\n".join(sorted(paths)[:200])))
    signed = sum(1 for r in results if r.get("signature", {}).get("signed"))
    pe = sum(1 for r in results if r.get("format") == "PE")
    ctx.log(f"bincheck {len(results)} binaries ({pe} PE, {signed} signed)")
    return findings


def _display(ctx: Run, path: str) -> str:
    if ctx.unpack_dir and path.startswith(str(ctx.unpack_dir)):
        return ctx.rel(path, ctx.unpack_dir)
    if ctx.target.is_dir():
        return ctx.rel(path, ctx.target)
    return Path(path).name


# ---------- YARA ----------

def yara_rules(ctx_log=print, force: bool = False) -> Path:
    YARA_DIR.mkdir(parents=True, exist_ok=True)
    compiled = YARA_DIR / f"forge-core-{YARA_FORGE_RELEASE}.yarc"
    if compiled.exists() and not force:
        return compiled
    src = YARA_DIR / f"forge-core-{YARA_FORGE_RELEASE}.yar"
    if not src.exists() or force:
        url = f"https://github.com/YARAHQ/yara-forge/releases/download/{YARA_FORGE_RELEASE}/yara-forge-rules-core.zip"
        ctx_log(f"yara: downloading YARA Forge core {YARA_FORGE_RELEASE}")
        with urllib.request.urlopen(url, timeout=120) as resp:
            blob = resp.read()
        if hashlib.sha256(blob).hexdigest() != YARA_FORGE_SHA256:
            raise StageError("YARA Forge zip checksum mismatch; refusing to use it")
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            name = next(n for n in zf.namelist() if n.endswith(".yar"))
            src.write_bytes(zf.read(name))
    proc = _tools(None, [TOOLS_DIR / "yarascan.py", "compile", src, compiled], ro=[src], rw=[YARA_DIR], timeout=900)
    if proc.returncode != 0:
        raise StageError(f"yara compile failed: {proc.stderr.strip()[-400:]}")
    return compiled


def yara(ctx: Run) -> list[Finding]:
    rules = yara_rules(ctx.log)
    files = [ctx.target] if ctx.target.is_file() else []
    for base in [ctx.unpack_dir, ctx.target if ctx.target.is_dir() else None]:
        if base and base.is_dir():
            files += [p for p in base.rglob("*") if p.is_file() and not p.is_symlink() and p.name != "_gauntlet_manifest.json"]
    listing = ctx.run_dir / "yara-files.txt"
    listing.write_text("\n".join(map(str, files)) + "\n")
    out = ctx.raw / "yara.json"
    proc = _tools(ctx, [TOOLS_DIR / "yarascan.py", "scan", rules, listing, out],
                  ro=[rules, ctx.target, *([ctx.unpack_dir] if ctx.unpack_dir else [])], rw=[ctx.raw, ctx.run_dir], log="yara.log")
    if not out.exists():
        raise StageError(f"yara scan failed (exit {proc.returncode}): {proc.stderr.strip()[-300:]}")
    data = json.loads(out.read_text())
    findings = []
    for m in data["matches"]:
        meta = m["meta"]
        score = int(meta.get("score", 50) or 50)
        sev = "high" if score >= 75 else "medium" if score >= 50 else "low"
        findings.append(Finding(
            tool="yara", category="malware", severity=sev, rule=m["rule"],
            title=f"YARA {m['rule']}: {meta.get('description', '')}"[:200], path=_display(ctx, m["path"]),
            detail=f"score {score}; author {meta.get('author', '?')}\nYARA rules flag patterns; packers, installers "
                   f"and hack-tool signatures can match legitimate software. Check the rule before acting.",
            url=str(meta.get("reference", "")), extra={"score": score, "tags": m["tags"]},
        ))
    if data["errors"]:
        ctx.mark_incomplete(f"yara: {len(data['errors'])} file(s) could not be scanned (raw/yara.json)")
    ctx.log(f"yara     {len(files)} files, {len(findings)} matches")
    return findings


# ---------- capa (deep) ----------

def capa(ctx: Run) -> list[Finding]:
    findings = []
    for exe in _primary(ctx):
        out = ctx.raw / f"capa-{exe.name}.json"
        proc = _tools(ctx, ["sh", "-c", f'capa -q -j "$0" > "$1"', exe, out], ro=[exe], rw=[ctx.raw],
                      timeout=1800, log="capa.log")
        if proc.returncode != 0 or not out.exists() or out.stat().st_size == 0:
            ctx.mark_incomplete(f"capa on {exe.name} failed (exit {proc.returncode}); see logs/capa.log")
            continue
        rules = json.loads(out.read_text()).get("rules", {})
        caps = sorted(name for name, r in rules.items() if not r.get("meta", {}).get("lib"))
        attack = sorted({f"{a.get('technique', '')} {a.get('id', '')}".strip()
                         for r in rules.values() for a in r.get("meta", {}).get("attack", [])})
        findings.append(Finding(
            tool="capa", category="info", severity="info", rule="capabilities",
            title=f"capa: {len(caps)} capabilities, {len(attack)} ATT&CK techniques", path=exe.name,
            detail="Capabilities:\n" + "\n".join(f"- {c}" for c in caps) +
                   ("\n\nATT&CK:\n" + "\n".join(f"- {a}" for a in attack) if attack else ""),
        ))
        ctx.log(f"capa     {exe.name}: {len(caps)} capabilities")
    return findings


# ---------- ClamAV ----------

def clam_update(log=print) -> None:
    CLAM_DB.mkdir(parents=True, exist_ok=True)
    proc = d.run(IMAGES["clamav"], ["freshclam", "--stdout", "--foreground", f"--datadir={CLAM_DB}",
                                    "--log=/dev/null", "--config-file=/etc/clamav/freshclam.conf"],
                 rw=[CLAM_DB], entrypoint="", timeout=1800)
    if proc.returncode not in (0, 1):
        raise SystemExit(f"freshclam failed: {(proc.stdout + proc.stderr)[-600:]}")
    log("clamav: signatures up to date")


def clamav(ctx: Run) -> list[Finding]:
    paths = [ctx.target] + ([ctx.unpack_dir] if ctx.unpack_dir and ctx.unpack_dir.is_dir() else [])
    have_db = any(CLAM_DB.glob("main.c?d"))
    args = ["clamscan", "-r", "-i", "--max-filesize=1000M", "--max-scansize=4000M", "--alert-exceeds-max=no"]
    if have_db:
        args.append(f"--database={CLAM_DB}")
    else:
        ctx.note("ClamAV used the signatures baked into its image; run `gauntlet update` for a fresh database")
    proc = d.run(IMAGES["clamav"], args + paths, ro=paths + ([CLAM_DB] if have_db else []), entrypoint="",
                 log_path=ctx.logs / "clamav.log", timeout=7200)
    if proc.returncode not in (0, 1):
        raise StageError(f"clamscan exit {proc.returncode}: {proc.stderr.strip()[-300:]}")
    findings = []
    for line in proc.stdout.splitlines():
        if line.endswith(" FOUND"):
            path, sig = line[:-6].rsplit(": ", 1)
            findings.append(Finding(tool="clamav", category="malware", severity="critical", rule=sig,
                                    title=f"ClamAV detection: {sig}", path=_display(ctx, path)))
    scanned = next((l.split(":", 1)[1].strip() for l in proc.stdout.splitlines() if l.startswith("Scanned files")), "?")
    ctx.log(f"clamav   {scanned} files, {len(findings)} detections")
    return findings
