"""Gitleaks: secrets in the working tree / unpacked artifact, plus full git history for repos."""

from __future__ import annotations

import json
import os
import re

from .. import dockerutil as d
from ..config import IMAGES
from ..context import Run, StageError
from ..findings import Finding, glob_to_regex

NOISY_RULES = {"generic-api-key"}
Q3 = "'" * 3   # TOML literal multi-line string delimiter


def _config(ctx: Run, root) -> str:
    regexes = []
    for pat in ctx.secret_excludes:
        rx = glob_to_regex(pat)[1:]          # drop ^, re-anchor below
        if "/" in pat and not pat.startswith("**/"):
            regexes.append("^(?:" + re.escape(str(root.path)) + "/)?" + rx)
        else:
            regexes.append("(?:^|/)" + rx.removeprefix("(?:.*/)?"))
    path = ctx.run_dir / f"gitleaks-{root.label}.toml"
    lines = ['[extend]', 'useDefault = true', '', '[[allowlists]]', 'description = "gauntlet excludes"', 'paths = [']
    lines += [f"  {Q3}{r}{Q3}," for r in regexes]
    lines.append("]")
    # project rules, e.g. a raw secret file that has no `key = ...` context for the default rules to see
    for rule in ctx.cfg.get("gitleaks", {}).get("rules", []):
        lines += ["", "[[rules]]"] + [f"{k} = {Q3}{v}{Q3}" for k, v in rule.items()]
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def _scan(ctx: Run, root, mode: str) -> list[dict]:
    out = ctx.raw / f"gitleaks-{root.label}-{mode}.json"
    args = [mode, root.path, "--config", _config(ctx, root), "--report-format", "json", "--report-path", out,
            "--redact=85", "--no-banner", "--exit-code", "0", "--log-level", "warn", "--max-target-megabytes", str(MAX_TARGET_MB)]
    proc = d.run(IMAGES["gitleaks"], args, ro=[root.path], rw=[ctx.raw, ctx.run_dir],
                 log_path=ctx.logs / "gitleaks.log", timeout=3600)
    if proc.returncode != 0 or not out.exists():
        raise StageError(f"gitleaks {mode} exit {proc.returncode}: {proc.stderr.strip()[-300:]}")
    return json.loads(out.read_text() or "[]")


MAX_TARGET_MB = 20


def oversized_files(root_path, limit_mb: int | None = None) -> list[str]:
    """Files gitleaks skips for size (--max-target-megabytes), so the report can say they were not checked."""
    limit_mb = MAX_TARGET_MB if limit_mb is None else limit_mb
    out = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [x for x in dirnames if x != ".git"]
        for name in filenames:
            p = os.path.join(dirpath, name)
            try:
                if os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) > limit_mb * 1024 * 1024:
                    out.append(p)
            except OSError:
                continue
    return out


def run(ctx: Run) -> list[Finding]:
    findings = []
    for root in ctx.roots():
        big = [p for p in oversized_files(root.path) if not ctx.excluded(ctx.rel(p, root.path))]
        if big:
            ctx.mark_incomplete(f"gitleaks ({root.label}): {len(big)} file(s) over {MAX_TARGET_MB} MB not scanned "
                                f"for secrets, e.g. {ctx.rel(big[0], root.path)}")
        results = []
        if root.kind == "source" and (root.path / ".git").exists():
            results += [(r, "history") for r in _scan(ctx, root, "git")]
        results += [(r, "tree") for r in _scan(ctx, root, "dir")]
        # one finding per (rule, file): history repeats a hit once per commit that touched it
        groups: dict[tuple, list] = {}
        for r, where in results:
            path = ctx.rel(r.get("File", ""), root.path)
            groups.setdefault((r.get("RuleID", ""), path), []).append((r, where))
        for (rule, path), hits in groups.items():
            first = hits[0][0]
            in_tree = any(w == "tree" for _, w in hits)
            commits = sorted({h.get("Commit", "")[:12] for h, _ in hits if h.get("Commit")})
            lines = sorted({h.get("StartLine") for h, _ in hits if h.get("StartLine")})
            matches = sorted({f"  {h.get('Match', '')[:160]}" for h, _ in hits})
            detail = f"{len(hits)} hit(s). Matches (redacted):\n" + "\n".join(matches[:15]) + (f"\n  … {len(matches) - 15} more" if len(matches) > 15 else "")
            if commits:
                more = " …" if len(commits) > 10 else ""
                detail += (f"\n\nIn git history ({len(commits)} commit(s): {', '.join(commits[:10])}{more}). "
                           "Rotating the secret is the fix; deleting the file does not remove it from history.")
            if not in_tree:
                detail += "\nNo longer in the working tree (history only)."
            findings.append(Finding(
                tool="gitleaks", category="secret",
                severity="medium" if rule in NOISY_RULES else "high",
                rule=rule, title=first.get("Description", "secret"),
                path=path, line=lines[0] if len(lines) == 1 else None, detail=detail,
                extra={"root": root.label, "where": "tree" if in_tree else "history", "commits": commits,
                       "lines": lines[:50], "hits": len(hits)},
            ))
        n = sum(1 for f in findings if f.extra["root"] == root.label)
        ctx.log(f"gitleaks {root.label}: {n} file(s) with secrets")
    return findings
