"""Common finding shape, accept rules, and glob helpers shared by every stage."""

from __future__ import annotations

import datetime as dt
import difflib
import fnmatch
import hashlib
import re
from dataclasses import asdict, dataclass, field

from .config import SEV_RANK, SEVERITIES, ConfigError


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


ACCEPT_MATCH_KEYS = ("tool", "category", "rule", "path", "title", "severity")
ACCEPT_META_KEYS = ("reason", "expires")


def _rule_label(i: int, rule) -> str:
    reason = rule.get("reason") if isinstance(rule, dict) else None
    return f"accept rule #{i + 1}" + (f" ({str(reason)[:60]!r})" if reason else "")


def validate_accepts(rules) -> list[str]:
    """Check [[accept]] rules before they are used. Raises ConfigError (exit 2) on a malformed rule.

    A rule with no matching key would match every finding, and a misspelled key would be silently
    ignored (so the rule would match everything or nothing), so both are rejected up front.
    Returns warnings for rules that are valid but suspicious."""
    if not isinstance(rules, list):
        raise ConfigError("accept must be an array of tables: write [[accept]] blocks")
    known = ACCEPT_MATCH_KEYS + ACCEPT_META_KEYS
    warnings = []
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ConfigError(f"accept rule #{i + 1} is not a table; write it as an [[accept]] block")
        label = _rule_label(i, rule)
        for key in rule:
            if key not in known:
                near = difflib.get_close_matches(str(key).lower(), known, n=1, cutoff=0.6)
                hint = f" Did you mean '{near[0]}'?" if near else ""
                raise ConfigError(f"{label}: unknown key '{key}'.{hint} Allowed keys: {', '.join(known)}")
        if not rule.get("reason"):
            raise ConfigError(f"{label}: 'reason' is required")
        match = [k for k in ACCEPT_MATCH_KEYS if k in rule]
        if not match:
            raise ConfigError(f"{label}: needs at least one matching key ({', '.join(ACCEPT_MATCH_KEYS)}); "
                              "a rule with only a reason would accept every finding")
        for key in match:
            val = rule[key]
            vals = val if isinstance(val, list) else [val]
            if not vals or not all(isinstance(v, str) and v for v in vals):
                raise ConfigError(f"{label}: '{key}' must be a non-empty string or a list of non-empty strings")
        expires = rule.get("expires")
        if expires is not None and not isinstance(expires, dt.date):
            try:
                dt.date.fromisoformat(str(expires))
            except ValueError:
                raise ConfigError(f"{label}: 'expires' must be a date like 2027-01-01, got {expires!r}") from None
        if all(all(v in ("*", "**") for v in (rule[k] if isinstance(rule[k], list) else [rule[k]])) for k in match):
            warnings.append(f"{label} matches every finding (all its patterns are wildcards); "
                            "it accepts everything, including future findings")
    return warnings


def apply_accepts(findings: list[Finding], rules: list[dict]) -> list[str]:
    """Mark findings matched by [[accept]] rules. Returns warnings (expired / unused rules)."""
    warnings = []
    today = dt.date.today()
    used = [0] * len(rules)
    hits = [0] * len(rules)      # matches including findings an earlier rule already accepted
    for i, rule in enumerate(rules):
        if not rule.get("reason"):
            warnings.append(f"accept rule #{i + 1} has no reason; ignored")
            continue
        if not any(k in rule for k in ACCEPT_MATCH_KEYS):
            warnings.append(f"accept rule #{i + 1} has no matching key; ignored (it would match everything)")
            continue
        expires = rule.get("expires")
        if expires and (expires if isinstance(expires, dt.date) else dt.date.fromisoformat(str(expires))) < today:
            warnings.append(f"accept rule #{i + 1} expired {expires}: {rule['reason']}")
            continue
        for f in findings:
            if not _rule_matches(rule, f):
                continue
            hits[i] += 1
            if not f.accepted:
                f.accepted = rule["reason"]
                used[i] += 1
    for i, rule in enumerate(rules):
        if rule.get("reason") and hits[i] == 0:
            warnings.append(f"accept rule #{i + 1} matched nothing: {rule['reason']}")
        elif rule.get("reason") and len(findings) >= 2 and hits[i] == len(findings):
            warnings.append(f"accept rule #{i + 1} matches EVERY finding ({hits[i]} of {len(findings)}): "
                            f"{rule['reason']}; check it is not too broad")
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
