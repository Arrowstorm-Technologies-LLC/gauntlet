"""Common finding shape, accept rules, and glob helpers shared by every stage."""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import re
from dataclasses import asdict, dataclass, field

from .config import SEV_RANK, SEVERITIES


@dataclass
class Finding:
    tool: str            # semgrep, sonarqube, trivy, gitleaks, clamav, yara, bincheck, unpack
    category: str        # code, dependency, secret, malware, hardening, config, info
    severity: str        # one of SEVERITIES
    rule: str            # tool's rule / CVE / check id
    title: str
    path: str = ""       # relative to the scanned root when possible
    line: int | None = None
    detail: str = ""
    url: str = ""
    accepted: str = ""   # reason, when an accept rule matched
    extra: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        key = "|".join([self.tool, self.rule, self.path, str(self.line or ""), self.title])
        return hashlib.sha1(key.encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


def norm_severity(value: str | None, default: str = "info") -> str:
    v = (value or "").strip().lower()
    aliases = {
        "blocker": "critical", "error": "high", "warning": "medium", "warn": "medium",
        "minor": "low", "major": "medium", "note": "info", "unknown": "info", "none": "info",
    }
    v = aliases.get(v, v)
    return v if v in SEV_RANK else default


def at_least(sev: str, threshold: str) -> bool:
    return SEV_RANK[sev] <= SEV_RANK[threshold]


def apply_accepts(findings: list[Finding], rules: list[dict]) -> list[str]:
    """Mark findings matched by [[accept]] rules. Returns warnings (expired / unused rules)."""
    warnings = []
    today = dt.date.today()
    used = [0] * len(rules)
    for i, rule in enumerate(rules):
        if not rule.get("reason"):
            warnings.append(f"accept rule #{i + 1} has no reason; ignored")
            continue
        expires = rule.get("expires")
        if expires and (expires if isinstance(expires, dt.date) else dt.date.fromisoformat(str(expires))) < today:
            warnings.append(f"accept rule #{i + 1} expired {expires}: {rule['reason']}")
            continue
        for f in findings:
            if f.accepted:
                continue
            if _rule_matches(rule, f):
                f.accepted = rule["reason"]
                used[i] += 1
    for i, rule in enumerate(rules):
        if rule.get("reason") and used[i] == 0:
            warnings.append(f"accept rule #{i + 1} matched nothing: {rule['reason']}")
    return warnings


def _rule_matches(rule: dict, f: Finding) -> bool:
    for key in ("tool", "category", "rule", "path", "title", "severity"):
        pat = rule.get(key)
        if pat is None:
            continue
        val = getattr(f, key) or ""
        pats = pat if isinstance(pat, list) else [pat]
        if key == "path":
            if not any(glob_match(val, p) for p in pats):
                return False
        elif not any(fnmatch.fnmatchcase(val.lower(), p.lower()) for p in pats):
            return False
    return True


def glob_to_regex(pattern: str) -> str:
    """gitignore-ish glob -> regex anchored on a relative path. `**` spans directories."""
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif c == "*":
            out += "[^/]*"
            i += 1
        elif c == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(c)
            i += 1
    return "^" + out + "$"


def glob_match(path: str, pattern: str) -> bool:
    if path.startswith("./"):
        path = path[2:]
    if re.match(glob_to_regex(pattern), path):
        return True
    # a pattern with no slash matches a basename anywhere (gitignore semantics)
    return "/" not in pattern and re.match(glob_to_regex(pattern), path.rsplit("/", 1)[-1]) is not None


def counts(findings: list[Finding]) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        if not f.accepted:
            c[f.severity] += 1
    return c


CATEGORY_ORDER = {c: i for i, c in enumerate(("malware", "secret", "config", "hardening", "dependency", "code", "info"))}


def sort_key(f: Finding):
    return (bool(f.accepted), SEV_RANK[f.severity], CATEGORY_ORDER.get(f.category, 9), f.tool, f.path, f.line or 0)
