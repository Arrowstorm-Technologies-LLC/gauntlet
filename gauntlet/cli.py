"""gauntlet: push a project tree or a built binary through a stack of security scanners."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import traceback
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import dockerutil as d
from .config import (CONFIG_HOME, DEFAULT_EXCLUDES, IMAGES, RUNS_HOME, SEVERITIES, SONAR_CREDS, SONAR_HOST_URL,
                     TARGETS_DIR, TOOLS_DIR, TOOLS_IMAGE, VERSION, ConfigError, load_target_config)
from .context import Run, StageError
from .findings import apply_accepts, at_least, counts, sort_key, validate_accepts
from .report import write_all
from .stages import binary, gitleaks, policy, semgrep, sonar, trivy

# name -> (function, applies(ctx), parallel?)
STAGES = {
    "unpack":   (binary.unpack,     lambda c: c.mode == "binary"),
    "semgrep":  (semgrep.run,       lambda c: bool(c.code_roots())),
    "sonar":    (sonar.run,         lambda c: bool(c.code_roots())),
    "trivy":    (trivy.run,         lambda c: bool(c.roots())),
    "gitleaks": (gitleaks.run,      lambda c: bool(c.roots())),
    "bincheck": (binary.hardening,  lambda c: c.mode == "binary"),
    "yara":     (binary.yara,       lambda c: c.mode == "binary"),
    "clamav":   (binary.clamav,     lambda c: c.mode == "binary"),
    "capa":     (binary.capa,       lambda c: c.mode == "binary" and c.deep),
    "policy":   (policy.run,        lambda c: c.mode == "binary"),
}

# Exit codes (documented in the README; keep in sync)
EXIT_OK = 0              # scan complete, no failed stages, nothing at or above --fail-on
EXIT_FINDINGS = 1        # an open finding at or above --fail-on
EXIT_USAGE = 2           # usage, configuration or setup error (nothing was scanned)
EXIT_INCOMPLETE = 3      # a stage failed or the scan was incomplete (default; --lenient opts out)
EXIT_INTERNAL = 4        # unexpected internal error in gauntlet itself (a bug; not a scan result)
EXIT_INTERRUPTED = 130

EXE_SUFFIXES = {".exe", ".dll", ".msi", ".apk", ".appimage", ".so", ".dylib", ".app", ".asar", ".zip", ".jar", ".deb", ".rpm"}


def say(msg: str = "") -> None:
    print(msg, flush=True)


# ---------- setup / update / doctor ----------

def cmd_setup(args) -> int:
    if shutil.which(d.engine()) is None:
        say("docker or podman is required (Arch: sudo pacman -S docker; Ubuntu server: apt install podman, rootless)")
        return EXIT_USAGE
    for key, image in IMAGES.items():
        if args.no_sonar and key in ("sonarqube", "sonar-scanner"):
            continue
        if not d.image_present(image):
            say(f"pull  {image}")
            subprocess.run([d.engine(), "pull", "-q", image], check=True)
    build_tools(force=args.rebuild)
    cmd_update(args)
    if not args.no_sonar:
        sonar.up(say)
        say(f"sonarqube: UI at {SONAR_HOST_URL} (login admin, password in {SONAR_CREDS})")
    TARGETS_DIR.mkdir(parents=True, exist_ok=True)
    say("setup complete")
    return 0


def build_tools(force: bool = False) -> None:
    if force or not d.image_present(TOOLS_IMAGE):
        say(f"build {TOOLS_IMAGE}")
        subprocess.run([d.engine(), "build", "-q", "-t", TOOLS_IMAGE, str(TOOLS_DIR)], check=True)


def cmd_update(args) -> int:
    say("update: semgrep rule packs")
    semgrep.fetch_rules(semgrep.DEFAULT_SEMGREP_PACKS, force=True)
    say("update: trivy vulnerability DB")
    trivy.update_db()
    say("update: YARA rules")
    binary.yara_rules(say)
    say("update: ClamAV signatures")
    binary.clam_update(say)
    return 0


def cmd_doctor(args) -> int:
    ok = True
    def line(good, what, hint=""):
        nonlocal ok
        ok &= bool(good)
        say(f"  {'ok ' if good else 'NO '} {what}{'' if good else '  → ' + hint}")
    eng = d.engine()
    line(shutil.which(eng) and d.docker("info", check=False).returncode == 0,
         f"{eng} reachable" + (" (rootless)" if d.rootless_podman() else ""),
         "podman: check `podman info`" if eng == "podman" else "start docker / add yourself to the docker group")
    for key, image in IMAGES.items():
        line(d.image_present(image), f"image {image}", "gauntlet setup")
    line(d.image_present(TOOLS_IMAGE), f"image {TOOLS_IMAGE}", "gauntlet setup")
    mmc = int(Path("/proc/sys/vm/max_map_count").read_text())
    line(mmc >= 262144, f"vm.max_map_count = {mmc} (SonarQube needs ≥ 262144)",
         "echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-sonarqube.conf && sudo sysctl --system")
    line(SONAR_CREDS.exists(), f"sonar credentials {SONAR_CREDS}", "gauntlet setup")
    say(f"  ..  sonarqube container: {sonar.status()}")
    line(any(binary.CLAM_DB.glob("main.c?d")), "ClamAV database cached", "gauntlet update")
    line(any(binary.YARA_DIR.glob("*.yarc")), "YARA rules compiled", "gauntlet update")
    return 0 if ok else 1


# ---------- scan ----------

def default_name(target: Path) -> str:
    if target.is_dir():
        return target.name.lower()
    stem = target.name
    for suf in (".tar.gz", ".tar.xz"):
        stem = stem.removesuffix(suf)
    stem = Path(stem).stem
    # drop version/build tails: Foo-v332-whatever -> Foo, bar_1.2.3 -> bar
    trimmed = re.sub(r"[-_ ]v?\d+(?:[.\-_]\d+)*(?:[-_ ].*)?$", "", stem)
    return (trimmed or stem).lower()[:60]


def detect_mode(target: Path) -> str:
    if target.is_file():
        return "binary"
    if (target / ".git").exists():
        return "source"
    top = [p for p in target.iterdir() if p.is_file()]
    if any(p.suffix.lower() in EXE_SUFFIXES or _is_exe(p) for p in top) and not any(
            (target / f).exists() for f in ("package.json", "pyproject.toml", "go.mod", "Cargo.toml", "setup.py", "pom.xml")):
        return "binary"
    return "source"


def git_ignored(src: Path) -> list[str]:
    """Locally present but git-ignored paths (build output, venvs, local certs): not part of the project."""
    if not (src / ".git").exists():
        return []
    p = subprocess.run(["git", "-C", str(src), "ls-files", "-oi", "--exclude-standard", "--directory"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return []
    out = [l.rstrip("/") + "/**" if l.endswith("/") else l for l in p.stdout.splitlines() if l]
    if len(out) > 500:     # keep tool command lines sane; fall back to top-level dirs
        out = sorted({l.split("/", 1)[0] + ("/**" if "/" in l else "") for l in out})
    return out


def _is_exe(p: Path) -> bool:
    try:
        with open(p, "rb") as fh:
            h = fh.read(4)
    except OSError:
        return False
    return h[:2] == b"MZ" or h == b"\x7fELF"


def exit_code(findings, results, incomplete, fail_on, lenient: bool) -> int:
    """The scan gate. Findings at/above fail_on win; then failed or incomplete stages; else 0."""
    if fail_on and any(at_least(f.severity, fail_on) for f in findings if not f.accepted):
        return EXIT_FINDINGS
    failed = [r for r in results if r["status"] == "failed"]
    if (failed or incomplete) and not lenient:
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_scan(args) -> int:
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        say(f"no such target: {target}")
        return EXIT_USAGE
    mode = args.mode or detect_mode(target)
    source = Path(args.source).expanduser().resolve() if args.source else (target if mode == "source" else None)
    name = args.name or (default_name(source) if mode == "source" else default_name(target))
    cfg, cfg_path = load_target_config(name, source, Path(args.config).expanduser() if args.config else None)
    name = args.name or cfg.get("name", name)
    accept_warnings = validate_accepts(cfg.get("accept", []))     # ConfigError -> exit 2 before anything runs

    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = Path(args.out).expanduser().resolve() if args.out else RUNS_HOME / name / stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    ignored = git_ignored(source) if source else []
    ctx = Run(name=name, target=target, mode=mode, run_dir=run_dir, cfg=cfg,
              excludes=DEFAULT_EXCLUDES + ignored + list(cfg.get("exclude", [])),
              secret_excludes=DEFAULT_EXCLUDES + ignored + list(cfg.get("gitleaks", {}).get("exclude", [])),
              source=source,
              unpack_dir=run_dir / "unpacked" if mode == "binary" else None,
              artifact_dir=target if mode == "binary" and target.is_dir() else None, deep=args.deep)
    ctx.raw.mkdir(exist_ok=True)
    ctx.logs.mkdir(exist_ok=True)

    only = set(args.only.split(",")) if args.only else None
    skip = set(args.skip.split(",")) if args.skip else set()
    skip |= set(cfg.get("skip", []))
    unknown = ((only or set()) | skip) - set(STAGES)
    if unknown:
        say(f"unknown stage(s): {', '.join(sorted(unknown))}; stages are {', '.join(STAGES)}")
        return EXIT_USAGE

    say(f"gauntlet {VERSION} · {name} · {mode} · {target}")
    if source and source != target:
        say(f"  source {source}")
    say(f"  config {cfg_path or 'none'}")
    say(f"  run    {run_dir}")

    t0 = time.time()
    results, findings = [], []

    def run_stage(stage: str):
        fn, applies = STAGES[stage]
        if (only and stage not in only) or stage in skip:
            return {"name": stage, "status": "skipped", "findings": 0, "seconds": 0}, []
        if not applies(ctx):
            return {"name": stage, "status": "skipped", "findings": 0, "seconds": 0, "error": "not applicable"}, []
        st = time.time()
        try:
            found = fn(ctx)
            return {"name": stage, "status": "ok", "findings": len(found), "seconds": time.time() - st}, found
        except Exception as exc:   # noqa: BLE001  a stage must never take the whole scan down or escape as a traceback
            known = isinstance(exc, (StageError, OSError, subprocess.SubprocessError, ValueError, KeyError))
            what = str(exc) if known else f"unexpected {type(exc).__name__}: {exc}"
            ctx.log(f"{stage}: FAILED: {what}")
            if not known:
                try:
                    (ctx.logs / f"{stage}.traceback").write_text(traceback.format_exc())
                except OSError:
                    pass
            return {"name": stage, "status": "failed", "error": what[:400], "findings": 0,
                    "seconds": time.time() - st}, []

    order = list(STAGES)
    first = run_stage("unpack")      # everything else reads what unpack produced
    results.append(first[0]); findings += first[1]
    with ThreadPoolExecutor(max_workers=len(order)) as pool:
        for res, found in pool.map(run_stage, order[1:]):
            results.append(res)
            findings += found

    warnings = accept_warnings + apply_accepts(findings, cfg.get("accept", []))
    dur = time.time() - t0
    meta = {"name": name, "target": str(target), "mode": mode, "source": str(source) if source else "",
            "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)), "duration": f"{dur / 60:.1f} min",
            "version": VERSION, "config": str(cfg_path) if cfg_path else "", "deep": args.deep,
            "images": IMAGES, "tools_image": TOOLS_IMAGE}
    meta["lenient"] = bool(args.lenient)
    doc = write_all(run_dir, meta, findings, results, ctx.notes, warnings, incomplete=ctx.incomplete)

    latest = run_dir.parent / "latest"
    if not args.out:
        if latest.is_symlink() or latest.exists():
            latest.unlink()
        latest.symlink_to(run_dir.name)

    _print_summary(doc, run_dir)
    if args.open:
        webbrowser.open((run_dir / "report.html").as_uri())

    fail_on = args.fail_on or cfg.get("fail_on")
    code = exit_code(findings, results, ctx.incomplete, fail_on, bool(args.lenient))
    if args.lenient and code == EXIT_OK and (ctx.incomplete or any(r["status"] == "failed" for r in results)):
        say("  --lenient: failed or incomplete stages did not change the exit code; do not treat this scan as clean")
    return code


def _print_summary(doc: dict, run_dir: Path) -> None:
    s = doc["summary"]
    say("")
    say("  " + "  ".join(f"{k}: {s[k]}" for k in SEVERITIES) + f"  accepted: {doc['accepted']}")
    failed = [r["name"] for r in doc["stages"] if r["status"] == "failed"]
    if failed:
        say(f"  FAILED stages: {', '.join(failed)} (see {run_dir}/logs)")
    if doc.get("incomplete"):
        say(f"  INCOMPLETE scan: {len(doc['incomplete'])} coverage gap(s); the results above do not cover everything")
        for msg in doc["incomplete"][:10]:
            say(f"    - {msg}")
    top = [f for f in doc["findings"] if not f["accepted"] and f["severity"] in ("critical", "high")][:12]
    for f in top:
        loc = f["path"] + (f":{f['line']}" if f.get("line") else "")
        say(f"  [{f['severity'][:4].upper()}] {f['tool']:<9} {f['title'][:80]}  {loc}")
    for w in doc["warnings"]:
        say(f"  ⚠ {w}")
    say(f"\n  report  {run_dir / 'report.html'}")
    say(f"          {run_dir / 'report.md'}")


# ---------- misc ----------

def cmd_sonar(args) -> int:
    if args.action == "up":
        sonar.up(say)
    elif args.action == "down":
        sonar.down(say)
    elif args.action == "status":
        say(sonar.status())
    elif args.action == "reset":
        sonar.reset(say)
    elif args.action == "open":
        webbrowser.open(SONAR_HOST_URL)
        say(f"{SONAR_HOST_URL}  (admin / password in {SONAR_CREDS})")
    return 0


def cmd_runs(args) -> int:
    base = RUNS_HOME / args.name if args.name else RUNS_HOME
    for doc_path in sorted(base.rglob("findings.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:args.limit]:
        doc = json.loads(doc_path.read_text())
        s = doc["summary"]
        say(f"{doc['meta']['started']}  {doc['meta']['name']:<28} C{s['critical']} H{s['high']} M{s['medium']} "
            f"L{s['low']}  {doc_path.parent}")
    return 0


STARTER = '''# gauntlet config. Lives at <project>/.gauntlet.toml, or privately at
# ~/.config/gauntlet/targets/<name>.toml (keeps it out of the project repo).
name = "{name}"

# Paths the code scanners skip (gitignore-style globs, relative to the project root).
exclude = [
  # "tmp/**",
  # "web/vendor/**",
]

# Exit non-zero when an un-accepted finding is at or above this severity (critical|high|medium|low).
# fail_on = "high"

# Stages to always skip: unpack semgrep sonar trivy gitleaks bincheck yara clamav capa
# skip = []

# [semgrep]
# packs = ["p/default"]          # registry packs, or paths to local rule files

# [sonar]
# project_key = "{name}"
# [sonar.properties]
# "sonar.python.version" = "3.12"

# Known, deliberate findings. reason is required, plus at least one matching glob
# (tool, category, rule, path, title, severity). Unknown keys are an error.
# [[accept]]
# tool = "gitleaks"
# rule = "generic-api-key"
# path = "config/example.env"
# reason = "placeholder value, not a real key"
# expires = 2027-01-01
'''


def cmd_init(args) -> int:
    target = Path(args.target).expanduser().resolve()
    name = args.name or default_name(target)
    dest = TARGETS_DIR / f"{name}.toml" if args.private else (target if target.is_dir() else target.parent) / ".gauntlet.toml"
    if dest.exists():
        say(f"exists: {dest}")
        return 1
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(STARTER.format(name=name))
    say(f"wrote {dest}")
    return 0


SELFTEST_EXPECT = [
    ("semgrep", lambda f: "sql" in f["title"].lower()),
    ("semgrep", lambda f: "subprocess" in f["title"].lower()),
    ("gitleaks", lambda f: f["path"] == "config.js"),
    ("trivy", lambda f: f["extra"].get("pkg") == "lodash"),
    ("trivy", lambda f: f["category"] == "config"),
    ("sonarqube", lambda f: f["path"] == "app.py"),
]


def cmd_selftest(args) -> int:
    """Scan the planted-vulnerability fixture and check every source stage still catches its issue."""
    import tempfile
    fixture = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "vulnapp"
    with tempfile.TemporaryDirectory(prefix="gauntlet-selftest-") as tmp:
        ns = argparse.Namespace(target=str(fixture), source=None, name="gauntlet-selftest", config=None, mode="source",
                                only=None, skip="sonar" if args.no_sonar else None, deep=False, fail_on=None,
                                strict=False, lenient=False, out=tmp, open=False)
        cmd_scan(ns)
        doc = json.loads((Path(tmp) / "findings.json").read_text())
    ok = True
    say("")
    for tool, pred in SELFTEST_EXPECT:
        if args.no_sonar and tool == "sonarqube":
            continue
        hit = any(f["tool"] == tool and pred(f) for f in doc["findings"])
        ok &= hit
        say(f"  {'ok ' if hit else 'NO '} {tool}: planted issue {'found' if hit else 'MISSED'}")
    failed = [st["name"] for st in doc["stages"] if st["status"] == "failed"]
    if failed:
        ok = False
        say(f"  NO  failed stages: {', '.join(failed)}")
    say("selftest " + ("passed" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="gauntlet", description=__doc__)
    p.add_argument("--version", action="version", version=f"gauntlet {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a project directory, build folder, or binary/installer/archive")
    s.add_argument("target")
    s.add_argument("--source", help="project tree that produced the binary (code scanners run on it)")
    s.add_argument("--name", help="report/project name (default: derived from the target)")
    s.add_argument("--config", help="config TOML (default: <src>/.gauntlet.toml, then ~/.config/gauntlet/targets/<name>.toml)")
    s.add_argument("--mode", choices=["source", "binary"], help="override auto-detection")
    s.add_argument("--only", help=f"comma list of stages ({','.join(STAGES)})")
    s.add_argument("--skip", help="comma list of stages to skip")
    s.add_argument("--deep", action="store_true", help="also run capa capability analysis (slow)")
    s.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 1 if an open finding is at/above this severity")
    gate = s.add_mutually_exclusive_group()
    gate.add_argument("--lenient", action="store_true",
                      help="exit 0 even if a stage failed or the scan was incomplete (still reported)")
    gate.add_argument("--strict", action="store_true",
                      help="accepted for compatibility; failed or incomplete stages exit 3 by default since 0.2.0")
    s.add_argument("--out", help="run directory (default ~/.local/share/gauntlet/runs/<name>/<time>)")
    s.add_argument("--open", action="store_true", help="open the HTML report when done")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("setup", help="pull/build images, fetch rules + DBs, start + bootstrap SonarQube")
    s.add_argument("--no-sonar", action="store_true")
    s.add_argument("--rebuild", action="store_true", help="rebuild the gauntlet-tools image")
    s.set_defaults(fn=cmd_setup)
    sub.add_parser("update", help="refresh semgrep rules, trivy DB, YARA rules, ClamAV signatures").set_defaults(fn=cmd_update)
    sub.add_parser("doctor", help="check prerequisites").set_defaults(fn=cmd_doctor)
    s = sub.add_parser("selftest", help="scan the planted-vulnerability fixture; proves each scanner still fires")
    s.add_argument("--no-sonar", action="store_true")
    s.set_defaults(fn=cmd_selftest)

    s = sub.add_parser("sonar", help="manage the local SonarQube server")
    s.add_argument("action", choices=["up", "down", "status", "open", "reset"])
    s.set_defaults(fn=cmd_sonar)

    s = sub.add_parser("runs", help="list recent runs")
    s.add_argument("name", nargs="?")
    s.add_argument("-n", "--limit", type=int, default=20)
    s.set_defaults(fn=cmd_runs)

    s = sub.add_parser("init", help="write a starter config for a target")
    s.add_argument("target", nargs="?", default=".")
    s.add_argument("--name")
    s.add_argument("--private", action="store_true", help=f"write to {TARGETS_DIR} instead of the project")
    s.set_defaults(fn=cmd_init)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (StageError, ConfigError) as exc:
        say(f"error: {exc}")
        return EXIT_USAGE
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except Exception as exc:   # noqa: BLE001  a bug in gauntlet must not look like "findings found" (exit 1)
        print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        traceback.print_exc()
        print("gauntlet hit an unexpected internal error; this is a bug, not a scan result (exit 4)", file=sys.stderr)
        return EXIT_INTERNAL
