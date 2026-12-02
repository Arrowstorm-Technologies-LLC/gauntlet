"""Trivy: known-CVE dependencies (+ IaC/Dockerfile misconfig on source trees) and a CycloneDX SBOM."""

from __future__ import annotations

import json

from .. import dockerutil as d
from ..config import CACHE_HOME, IMAGES
from ..context import Run, StageError
from ..findings import Finding, norm_severity

CACHE = CACHE_HOME / "trivy"


def _trivy(ctx: Run, args: list, ro: list) -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    proc = d.run(IMAGES["trivy"], args + ["--cache-dir", CACHE, "--quiet"], ro=ro, rw=[ctx.run_dir, CACHE],
                 log_path=ctx.logs / "trivy.log", timeout=3600)
    if proc.returncode != 0:
        raise StageError(f"trivy exit {proc.returncode}: {proc.stderr.strip()[-300:]}")


def update_db(ctx_log=print) -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    proc = d.run(IMAGES["trivy"], ["image", "--download-db-only", "--cache-dir", CACHE], rw=[CACHE])
    if proc.returncode != 0:
        raise SystemExit(f"trivy db update failed: {proc.stderr[-400:]}")
    d.run(IMAGES["trivy"], ["image", "--download-java-db-only", "--cache-dir", CACHE], rw=[CACHE])


def _skip_args(ctx: Run) -> list:
    args = []
    for pat in ctx.cfg.get("exclude", []):
        if pat.endswith("/**"):
            args += ["--skip-dirs", pat[:-3]]
        else:
            args += ["--skip-files", pat]
    return args


def run(ctx: Run) -> list[Finding]:
    findings = []
    for root in ctx.roots():
        out = ctx.raw / f"trivy-{root.label}.json"
        if root.kind == "source":
            args = ["fs", "--scanners", "vuln,misconfig"]
        else:
            args = ["rootfs", "--scanners", "vuln"]
        args += ["--format", "json", "--list-all-pkgs", "--output", out] + _skip_args(ctx) + [root.path]
        _trivy(ctx, args, ro=[root.path])
        data = json.loads(out.read_text())
        npkg = nvuln = 0
        for res in data.get("Results") or []:
            target = res.get("Target", "")
            npkg += len(res.get("Packages") or [])
            for v in res.get("Vulnerabilities") or []:
                nvuln += 1
                fixed = v.get("FixedVersion") or ""
                findings.append(Finding(
                    tool="trivy", category="dependency", severity=norm_severity(v.get("Severity")),
                    rule=v.get("VulnerabilityID", ""),
                    title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v.get('VulnerabilityID')}"[:200],
                    path=ctx.rel(v.get("PkgPath") or target, root.path),
                    detail=(v.get("Description") or "")[:2000] + (f"\n\nFixed in: {fixed}" if fixed else "\n\nNo fixed version yet."),
                    url=v.get("PrimaryURL", ""),
                    extra={"root": root.label, "pkg": v.get("PkgName"), "installed": v.get("InstalledVersion"),
                           "fixed": fixed, "target": target},
                ))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") != "FAIL":
                    continue
                findings.append(Finding(
                    tool="trivy", category="config", severity=norm_severity(m.get("Severity")),
                    rule=m.get("ID") or m.get("AVDID", ""), title=(m.get("Title") or "")[:200],
                    path=ctx.rel(target, root.path), line=(m.get("CauseMetadata") or {}).get("StartLine"),
                    detail=f"{m.get('Message', '')}\n\n{m.get('Resolution', '')}".strip(),
                    url=m.get("PrimaryURL", ""), extra={"root": root.label},
                ))
        if root.kind == "artifact" and npkg == 0:
            ctx.note(f"trivy found no package metadata in {root.label} (common for PyInstaller/bundled apps); "
                     "dependency results come from the source tree's lockfiles" + ("" if ctx.source else
                     " — pass --source to include them"))
        sbom = ctx.run_dir / f"sbom-{root.label}.cdx.json"
        try:
            _trivy(ctx, ["convert", "--format", "cyclonedx", "--output", sbom, out], ro=[])
        except StageError as exc:
            ctx.note(f"SBOM for {root.label} not written: {exc}")
        ctx.log(f"trivy    {root.label}: {npkg} packages, {nvuln} known vulnerabilities")
    return findings
