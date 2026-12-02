"""Policy: files that must (or must never) be inside a shipped artifact.

Built-in forbids catch the usual "oops, that shipped" files. Projects add their own in config:

  [[require]]                      # finding when NO file matches
  path = "**/_license_gate.pyc"
  severity = "high"
  title = "License gate not compiled in"

  [[forbid]]                       # finding for every file that matches
  path = "**/keygen*"
  severity = "high"
  title = "Key generator shipped to customers"
"""

from __future__ import annotations

from ..context import Run
from ..findings import Finding, glob_match, norm_severity

BUILTIN_FORBID = [
    {"path": "**/.env", "severity": "high", "title": "Environment file shipped (.env)"},
    {"path": "**/.env.*", "severity": "medium", "title": "Environment file shipped (.env.*)"},
    {"path": "**/*.pem", "severity": "medium", "title": "PEM file shipped (check for private keys)"},
    {"path": "**/*.key", "severity": "medium", "title": "Key file shipped"},
    {"path": "**/*.pfx", "severity": "high", "title": "PKCS#12 bundle shipped (private key + cert)"},
    {"path": "**/*.p12", "severity": "high", "title": "PKCS#12 bundle shipped (private key + cert)"},
    {"path": "**/id_rsa", "severity": "critical", "title": "SSH private key shipped"},
    {"path": "**/id_ed25519", "severity": "critical", "title": "SSH private key shipped"},
    {"path": "**/.git/config", "severity": "medium", "title": "Git metadata shipped"},
    {"path": "**/.npmrc", "severity": "medium", "title": ".npmrc shipped (may hold a registry token)"},
    {"path": "**/.pypirc", "severity": "medium", "title": ".pypirc shipped (may hold an upload token)"},
    {"path": "**/*.map", "severity": "low", "title": "Source map shipped (exposes original source)"},
]


def run(ctx: Run) -> list[Finding]:
    artifact_roots = [r for r in ctx.roots() if r.kind == "artifact"]
    if not artifact_roots:
        return []
    files = []
    for root in artifact_roots:
        files += [ctx.rel(p, root.path) for p in root.path.rglob("*") if p.is_file()]
    findings = []
    forbids = ([] if ctx.cfg.get("builtin_forbid", True) is False else BUILTIN_FORBID) + ctx.cfg.get("forbid", [])
    for rule in forbids:
        hits = sorted(f for f in files if glob_match(f, rule["path"]))
        if not hits:
            continue
        sev = norm_severity(rule.get("severity"), "medium")
        title = rule.get("title", f"Forbidden file: {rule['path']}")
        if len(hits) <= 3:
            for f in hits:
                findings.append(Finding(tool="policy", category="config", severity=sev, rule=f"forbid:{rule['path']}",
                                        title=title, path=f, detail=rule.get("reason", "")))
        else:   # one finding per rule, with the file list, instead of hundreds of rows
            listing = "\n".join(hits[:300]) + (f"\n… {len(hits) - 300} more" if len(hits) > 300 else "")
            findings.append(Finding(tool="policy", category="config", severity=sev, rule=f"forbid:{rule['path']}",
                                    title=f"{title}: {len(hits)} files", path="(multiple)",
                                    detail=(rule.get("reason", "") + "\n\n" + listing).strip()))
    for rule in ctx.cfg.get("require", []):
        if not any(glob_match(f, rule["path"]) for f in files):
            findings.append(Finding(tool="policy", category="config", severity=norm_severity(rule.get("severity"), "high"),
                                    rule=f"require:{rule['path']}", title=rule.get("title", f"Required file missing: {rule['path']}"),
                                    path="(artifact)", detail=rule.get("reason", f"No file in the artifact matches {rule['path']}.")))
    ctx.log(f"policy   {len(files)} files, {len(findings)} findings")
    return findings
