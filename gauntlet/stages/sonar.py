"""SonarQube Community: a local server container (127.0.0.1 only) plus the scanner CLI container."""

from __future__ import annotations

import base64
import json
import re
import secrets
import string
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import dockerutil as d
from ..config import CACHE_HOME, IMAGES, SONAR_CONTAINER, SONAR_CREDS, SONAR_HOST_URL, SONAR_NETWORK, SONAR_PORT
from ..context import Run, StageError
from ..findings import Finding

VOLUMES = ("data", "extensions", "logs")
SCANNER_CACHE = CACHE_HOME / "sonar-scanner"
IMPACT_SEV = {"BLOCKER": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}
HOTSPOT_SEV = {"HIGH": "medium", "MEDIUM": "low", "LOW": "info"}   # hotspots need review; not confirmed bugs


# ---------- HTTP ----------

def _api(method: str, path: str, params: dict | None = None, auth: tuple[str, str] | None = None, timeout=30):
    url = SONAR_HOST_URL + path
    data = None
    if params and method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    elif params:
        data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read()
    return json.loads(body) if body else {}


def _token_auth() -> tuple[str, str]:
    return (_creds()["token"], "")


def _creds() -> dict:
    if not SONAR_CREDS.exists():
        raise StageError("SonarQube not bootstrapped; run `gauntlet setup`")
    return json.loads(SONAR_CREDS.read_text())


# ---------- server lifecycle ----------

def status() -> str:
    state = d.container_state(SONAR_CONTAINER)
    if state != "running":
        return state or "absent"
    try:
        return "running/" + _api("GET", "/api/system/status", timeout=5).get("status", "?")
    except Exception:
        return "running/starting"


def up(log=print, wait: bool = True) -> None:
    state = d.container_state(SONAR_CONTAINER)
    if state is None:
        if d.docker("network", "inspect", SONAR_NETWORK, check=False).returncode != 0:
            d.docker("network", "create", SONAR_NETWORK)
        args = ["run", "-d", "--name", SONAR_CONTAINER, "--network", SONAR_NETWORK,
                "-p", f"127.0.0.1:{SONAR_PORT}:9000", "-e", "SONAR_TELEMETRY_ENABLE=false"]
        for v in VOLUMES:
            args += ["-v", f"gauntlet_sonarqube_{v}:/opt/sonarqube/{v}"]
        d.docker(*args, IMAGES["sonarqube"])
        log("sonarqube: container created")
    elif state != "running":
        d.docker("start", SONAR_CONTAINER)
        log("sonarqube: container started")
    if wait:
        _wait_up(log)
        _bootstrap(log)


def down(log=print) -> None:
    if d.container_state(SONAR_CONTAINER) == "running":
        d.docker("stop", SONAR_CONTAINER)
        log("sonarqube: stopped")


def reset(log=print) -> None:
    d.docker("rm", "-f", SONAR_CONTAINER, check=False)
    for v in VOLUMES:
        d.docker("volume", "rm", f"gauntlet_sonarqube_{v}", check=False)
    SONAR_CREDS.unlink(missing_ok=True)
    log("sonarqube: container, volumes and credentials removed")


def _wait_up(log, timeout=420) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            st = _api("GET", "/api/system/status", timeout=5).get("status")
        except Exception:
            st = "STARTING"
        if st == "UP":
            return
        if st != last:
            log(f"sonarqube: {st.lower()}…")
            last = st
        if st in ("DB_MIGRATION_NEEDED",):
            _api("POST", "/api/system/migrate_db")
        time.sleep(3)
    raise StageError(f"SonarQube not UP after {timeout}s ({d.engine()} logs {SONAR_CONTAINER})")


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(28))
    return core + "aZ9#"     # satisfies upper/lower/digit/special rules


def _bootstrap(log) -> None:
    if SONAR_CREDS.exists():
        if _api("GET", "/api/authentication/validate", auth=_token_auth()).get("valid"):
            return
        raise StageError("stored SonarQube token rejected; `gauntlet sonar reset` then `gauntlet setup`")
    pw = _password()
    try:
        _api("POST", "/api/users/change_password",
             {"login": "admin", "previousPassword": "admin", "password": pw}, auth=("admin", "admin"))
    except urllib.error.HTTPError as exc:
        raise StageError(f"cannot claim the default admin account ({exc.code}); if the server was set up "
                         f"outside gauntlet, run `gauntlet sonar reset`")
    tok = _api("POST", "/api/user_tokens/generate", {"name": f"gauntlet-{int(time.time())}"}, auth=("admin", pw))
    SONAR_CREDS.parent.mkdir(parents=True, exist_ok=True)
    SONAR_CREDS.touch(mode=0o600)
    SONAR_CREDS.write_text(json.dumps({"admin_password": pw, "token": tok["token"], "url": SONAR_HOST_URL}, indent=2))
    SONAR_CREDS.chmod(0o600)
    log(f"sonarqube: admin password + token saved to {SONAR_CREDS} (mode 600)")


# ---------- scan ----------

def project_key(name: str, label: str) -> str:
    key = re.sub(r"[^A-Za-z0-9_.:-]+", "-", name).strip("-").lower() or "project"
    if label != "source":
        key += f"-{label}"
    return key if not key.isdigit() else "p-" + key


def _paged(path: str, params: dict, item_key: str) -> list[dict]:
    items, page = [], 1
    while True:
        data = _api("GET", path, {**params, "ps": 500, "p": page}, auth=_token_auth())
        batch = data.get(item_key, [])
        items += batch
        total = data.get("paging", {}).get("total", data.get("total", len(items)))
        if not batch or len(items) >= total or page * 500 >= 10000:
            return items
        page += 1


def run(ctx: Run) -> list[Finding]:
    up(ctx.log)
    token = _creds()["token"]
    scfg = ctx.cfg.get("sonar", {})
    findings = []
    for root in ctx.code_roots():
        key = scfg.get("project_key") if root.kind == "source" and scfg.get("project_key") else project_key(ctx.name, root.label)
        work = ctx.run_dir / f"sonar-work-{root.label}"
        SCANNER_CACHE.mkdir(parents=True, exist_ok=True)
        props = {
            "sonar.projectKey": key,
            "sonar.projectName": key,
            "sonar.projectBaseDir": str(root.path),
            "sonar.working.directory": str(work),
            "sonar.sources": scfg.get("sources", "."),
            "sonar.scm.disabled": "true",
            "sonar.exclusions": ",".join(ctx.excludes),
            "sonar.sourceEncoding": "UTF-8",
        }
        props.update({k: str(v) for k, v in scfg.get("properties", {}).items()})
        proc = d.run(
            IMAGES["sonar-scanner"], [f"-D{k}={v}" for k, v in props.items()],
            ro=[root.path], rw=[ctx.run_dir, SCANNER_CACHE], network=SONAR_NETWORK,
            env={"SONAR_HOST_URL": f"http://{SONAR_CONTAINER}:9000", "SONAR_TOKEN": token,
                 "SONAR_USER_HOME": str(SCANNER_CACHE)},
            log_path=ctx.logs / "sonar-scanner.log", timeout=7200,
        )
        report_task = work / "report-task.txt"
        if proc.returncode != 0 or not report_task.exists():
            tail = "\n".join(l for l in proc.stdout.splitlines() if "ERROR" in l)[-500:]
            raise StageError(f"sonar-scanner exit {proc.returncode}: {tail or 'see logs/sonar-scanner.log'}")
        task = dict(l.split("=", 1) for l in report_task.read_text().splitlines() if "=" in l)
        _wait_task(task["ceTaskId"], ctx)
        findings += _collect(ctx, key, root)
    return findings


def _wait_task(task_id: str, ctx: Run, timeout=3600) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = _api("GET", "/api/ce/task", {"id": task_id}, auth=_token_auth())["task"]["status"]
        if st == "SUCCESS":
            return
        if st in ("FAILED", "CANCELED"):
            raise StageError(f"SonarQube background task {st}")
        time.sleep(3)
    raise StageError("SonarQube background task timed out")


def _collect(ctx: Run, key: str, root) -> list[Finding]:
    out = []
    issues = _paged("/api/issues/search", {"components": key, "impactSoftwareQualities": "SECURITY",
                                           "issueStatuses": "OPEN,CONFIRMED"}, "issues")
    hotspots = _paged("/api/hotspots/search", {"project": key, "status": "TO_REVIEW"}, "hotspots")
    measures = _api("GET", "/api/measures/component", {
        "component": key,
        "metricKeys": "ncloc,bugs,vulnerabilities,code_smells,security_hotspots,security_rating,"
                      "reliability_rating,sqale_rating,duplicated_lines_density"}, auth=_token_auth())
    gate = _api("GET", "/api/qualitygates/project_status", {"projectKey": key}, auth=_token_auth())
    (ctx.raw / f"sonar-{root.label}.json").write_text(json.dumps(
        {"issues": issues, "hotspots": hotspots, "measures": measures, "gate": gate}, indent=1))

    for i in issues:
        sev = max((IMPACT_SEV.get(m["severity"], "info") for m in i.get("impacts", [])
                   if m.get("softwareQuality") == "SECURITY"), key=lambda s: "chmli".index(s[0]), default="medium")
        out.append(Finding(
            tool="sonarqube", category="code", severity=sev, rule=i.get("rule", ""),
            title=i.get("message", "")[:200], path=i.get("component", "").split(":", 1)[-1], line=i.get("line"),
            url=f"{SONAR_HOST_URL}/project/issues?id={key}&open={i['key']}",
            extra={"root": root.label, "kind": "vulnerability"},
        ))
    for h in hotspots:
        out.append(Finding(
            tool="sonarqube", category="code", severity=HOTSPOT_SEV.get(h.get("vulnerabilityProbability"), "info"),
            rule=h.get("ruleKey", ""), title=f"Hotspot ({h.get('securityCategory', '?')}): {h.get('message', '')}"[:200],
            path=h.get("component", "").split(":", 1)[-1], line=h.get("line"),
            url=f"{SONAR_HOST_URL}/security_hotspots?id={key}&hotspots={h['key']}",
            detail="Security hotspot: code that needs a human to confirm it is safe in context.",
            extra={"root": root.label, "kind": "hotspot"},
        ))
    m = {x["metric"]: x.get("value") for x in measures.get("component", {}).get("measures", [])}
    rating = lambda v: "ABCDE"[int(float(v)) - 1] if v else "?"
    ctx.note(
        f"SonarQube `{key}` ({root.label}): {m.get('ncloc', '?')} lines, quality gate "
        f"{gate.get('projectStatus', {}).get('status', '?')}, security {rating(m.get('security_rating'))} / "
        f"reliability {rating(m.get('reliability_rating'))} / maintainability {rating(m.get('sqale_rating'))}, "
        f"{m.get('bugs', '?')} bugs, {m.get('code_smells', '?')} code smells (not listed here; see "
        f"{SONAR_HOST_URL}/dashboard?id={key})"
    )
    ctx.log(f"sonar    {root.label}: {len(issues)} vulnerabilities, {len(hotspots)} hotspots")
    return out
