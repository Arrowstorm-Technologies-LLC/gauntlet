"""Semgrep SAST with registry rule packs cached locally (scans run without fetching rules)."""

from __future__ import annotations

import json
import time
import urllib.request

from .. import dockerutil as d
from ..config import CACHE_HOME, DEFAULT_SEMGREP_PACKS, IMAGES
from ..context import Run, StageError
from ..findings import Finding, norm_severity

RULES_DIR = CACHE_HOME / "semgrep" / "rules"
RULES_MAX_AGE = 7 * 86400


def rule_file(pack: str):
    return RULES_DIR / (pack.replace("/", "_") + ".yml")


def fetch_rules(packs: list[str], force: bool = False) -> list:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    files = []
    for pack in packs:
        if pack.endswith((".yml", ".yaml")):     # a local rule file
            files.append(pack)
            continue
        dest = rule_file(pack)
        stale = not dest.exists() or time.time() - dest.stat().st_mtime > RULES_MAX_AGE
        if force or stale:
            try:
                with urllib.request.urlopen(f"https://semgrep.dev/c/{pack}", timeout=60) as resp:
                    body = resp.read()
                if not body.startswith(b"rules:"):
                    raise ValueError("unexpected response")
                tmp = dest.with_suffix(".tmp")
                tmp.write_bytes(body)
                tmp.replace(dest)
            except Exception as exc:
                if not dest.exists():
                    raise StageError(f"cannot fetch semgrep pack {pack}: {exc}")
        files.append(dest)
    return files


def coverage_gaps(data: dict) -> list[str]:
    """Reasons semgrep did not analyse everything: files over the size limit, timeouts, out-of-memory."""
    gaps = []
    big = [s for s in (data.get("paths") or {}).get("skipped") or []
           if any(w in str(s.get("reason", "")).lower() for w in ("size", "big", "large"))]
    if big:
        gaps.append(f"{len(big)} file(s) skipped for size (over the 2 MB limit), e.g. {big[0].get('path', '?')}")
    hard = [e for e in data.get("errors") or []
            if any(w in str(e.get("type", "")).lower() for w in ("timeout", "memory"))]
    if hard:
        gaps.append(f"{len(hard)} rule/file check(s) hit a timeout or memory limit")
    return gaps


def run(ctx: Run) -> list[Finding]:
    cfg = ctx.cfg.get("semgrep", {})
    rules = fetch_rules(cfg.get("packs", DEFAULT_SEMGREP_PACKS))
    findings = []
    for root in ctx.code_roots():
        out = ctx.raw / f"semgrep-{root.label}.json"
        args = ["semgrep", "scan", "--json", "--output", out, "--metrics=off", "--disable-version-check",
                "--timeout", "10", "--timeout-threshold", "2", "--max-target-bytes", "2000000", "-j", ctx.jobs(), "--quiet"]
        for r in rules:
            args += ["--config", r]
        for ex in ctx.excludes:
            args += ["--exclude", ex]
        args.append(root.path)
        proc = d.run(
            IMAGES["semgrep"], args,
            ro=[root.path, RULES_DIR] + [p for p in rules if not str(p).startswith(str(RULES_DIR))],
            rw=[ctx.raw, CACHE_HOME / "semgrep"],
            env={"HOME": str(CACHE_HOME / "semgrep"), "SEMGREP_SEND_METRICS": "off"},
            workdir=root.path, log_path=ctx.logs / "semgrep.log",
        )
        if not out.exists():
            raise StageError(f"semgrep produced no output (exit {proc.returncode}); see logs/semgrep.log")
        data = json.loads(out.read_text())
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            sev = norm_severity(extra.get("severity"), "medium")
            # registry rules carry impact/likelihood; low-confidence audit rules are demoted one step
            if str(meta.get("confidence", "")).upper() == "LOW" and sev in ("high", "medium"):
                sev = {"high": "medium", "medium": "low"}[sev]
            refs = meta.get("references") or []
            cwe = meta.get("cwe")
            findings.append(Finding(
                tool="semgrep", category="code", severity=sev,
                rule=r.get("check_id", "").rsplit(".", 1)[-1],
                title=(extra.get("message") or "").strip().split("\n")[0][:200],
                path=ctx.rel(r.get("path", ""), root.path), line=r.get("start", {}).get("line"),
                detail=(extra.get("message") or "").strip(),
                url=meta.get("source") or (refs[0] if refs else ""),
                extra={"root": root.label, "check_id": r.get("check_id"),
                       "cwe": cwe if isinstance(cwe, list) else ([cwe] if cwe else []),
                       "confidence": meta.get("confidence")},
            ))
        errs = [e for e in data.get("errors", []) if e.get("level") == "error"]
        if errs:
            ctx.note(f"semgrep ({root.label}): {len(errs)} file(s) could not be parsed (see raw/semgrep-{root.label}.json)")
        for gap in coverage_gaps(data):
            ctx.mark_incomplete(f"semgrep ({root.label}): {gap}")
        n = len(data.get("paths", {}).get("scanned", []))
        ctx.log(f"semgrep  {root.label}: {n} files, {len(data.get('results', []))} results")
    return findings
