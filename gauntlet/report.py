"""findings.json + report.md + a self-contained report.html."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .config import SEVERITIES
from .findings import Finding, counts, sort_key

SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def write_all(run_dir: Path, meta: dict, findings: list[Finding], stages: list[dict], notes: list[str],
              warnings: list[str], incomplete: list[str] | None = None) -> dict:
    findings = sorted(findings, key=sort_key)
    summary = counts(findings)
    incomplete = list(incomplete or [])
    failed = [s["name"] for s in stages if s["status"] == "failed"]
    doc = {"meta": meta, "summary": summary, "accepted": sum(1 for f in findings if f.accepted),
           "complete": not failed and not incomplete, "failed_stages": failed, "incomplete": incomplete,
           "stages": stages, "notes": notes, "warnings": warnings, "findings": [f.to_dict() for f in findings]}
    (run_dir / "findings.json").write_text(json.dumps(doc, indent=1, default=str))
    (run_dir / "report.md").write_text(_markdown(doc))
    (run_dir / "report.html").write_text(_html(doc))
    return doc


def _loc(f: dict) -> str:
    return f["path"] + (f":{f['line']}" if f.get("line") else "")


def _md_banner(doc: dict) -> list[str]:
    if doc.get("complete", True):
        return []
    out = ["> **INCOMPLETE SCAN: do not read the counts above as a clean result.**"]
    if doc.get("failed_stages"):
        out.append(f"> Failed stages (no results from them): {', '.join(doc['failed_stages'])}")
    out += [f"> Not covered: {m}" for m in doc.get("incomplete", [])]
    return out + [""]


def _html_banner(doc: dict) -> str:
    if doc.get("complete", True):
        return ""
    e = html.escape
    items = ""
    if doc.get("failed_stages"):
        items += f"<li>Failed stages (no results from them): {e(', '.join(doc['failed_stages']))}</li>"
    items += "".join(f"<li>Not covered: {e(m)}</li>" for m in doc.get("incomplete", []))
    return ('<div class="banner"><b>INCOMPLETE SCAN</b>: do not read the counts below as a clean result.'
            f"<ul>{items}</ul></div>")


def _markdown(doc: dict) -> str:
    m = doc["meta"]
    out = [f"# gauntlet: {m['name']}", "",
           f"- Target: `{m['target']}` ({m['mode']})"]
    if m.get("source") and m["mode"] == "binary":
        out.append(f"- Source: `{m['source']}`")
    out += [f"- Run: {m['started']} ({m['duration']}), gauntlet {m['version']}",
            f"- Config: {m.get('config') or 'none'}", "",
            "| " + " | ".join(SEV_LABEL[s] for s in SEVERITIES) + " | Accepted |",
            "|" + "---|" * (len(SEVERITIES) + 1),
            "| " + " | ".join(str(doc["summary"][s]) for s in SEVERITIES) + f" | {doc['accepted']} |", "",
            *_md_banner(doc),
            "## Stages", "", "| Stage | Status | Findings | Time |", "|---|---|---|---|"]
    for s in doc["stages"]:
        out.append(f"| {s['name']} | {s['status']}{': ' + s['error'] if s.get('error') else ''} | {s['findings']} | {s['seconds']:.0f}s |")
    if doc["notes"] or doc["warnings"]:
        out += ["", "## Notes", ""] + [f"- {n}" for n in doc["notes"]] + [f"- ⚠ {w}" for w in doc["warnings"]]
    open_f = [f for f in doc["findings"] if not f["accepted"]]
    out += ["", f"## Findings ({len(open_f)} open)", ""]
    for sev in SEVERITIES:
        group = [f for f in open_f if f["severity"] == sev]
        if not group:
            continue
        out += [f"### {SEV_LABEL[sev]} ({len(group)})", "", "| Tool | Category | Rule | Title | Location |", "|---|---|---|---|---|"]
        for f in group[:500]:
            title = f["title"].replace("|", "\\|")
            if f["url"]:
                title = f"[{title}]({f['url']})"
            out.append(f"| {f['tool']} | {f['category']} | `{f['rule']}` | {title} | `{_loc(f)}` |")
        if len(group) > 500:
            out.append(f"| … | | | {len(group) - 500} more in findings.json | |")
        out.append("")
    acc = [f for f in doc["findings"] if f["accepted"]]
    if acc:
        out += ["## Accepted", "", "| Tool | Rule | Location | Reason |", "|---|---|---|---|"]
        out += [f"| {f['tool']} | `{f['rule']}` | `{_loc(f)}` | {f['accepted']} |" for f in acc]
    return "\n".join(out) + "\n"


CSS = """
:root{--bg:#f7f7f5;--fg:#1c1c1a;--muted:#6b6b66;--card:#fff;--line:#e2e1dc;--code:#f0efea;
--critical:#b3261e;--high:#d9480f;--medium:#b7791f;--low:#2b6cb0;--info:#6b6b66;--ok:#2f855a}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#141413;--fg:#ecebe6;--muted:#9c9b95;
--card:#1e1e1c;--line:#33332f;--code:#2a2a27;--critical:#f2706a;--high:#f59e5b;--medium:#e6c15a;--low:#7fb2f0;--info:#9c9b95;--ok:#68d391}}
:root[data-theme="dark"]{--bg:#141413;--fg:#ecebe6;--muted:#9c9b95;--card:#1e1e1c;--line:#33332f;--code:#2a2a27;
--critical:#f2706a;--high:#f59e5b;--medium:#e6c15a;--low:#7fb2f0;--info:#9c9b95;--ok:#68d391}
*{box-sizing:border-box}body{overflow-wrap:anywhere;margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px 64px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.meta{color:var(--muted);font-size:13px}.meta code{background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:18px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.sev{display:inline-block;min-width:64px;text-align:center;font-size:11px;font-weight:600;text-transform:uppercase;border-radius:999px;padding:1px 8px;border:1px solid currentColor}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600}
td code{font-size:12px;word-break:break-all}tr.f{cursor:pointer}tr.f:hover{background:var(--code)}tr.d td{background:var(--code);white-space:pre-wrap;font-size:12.5px}
tr.d{display:none}tr.d.open{display:table-row}.wrap{overflow-x:auto}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}.bar label{font-size:13px;color:var(--muted)}
input[type=search]{flex:1;min-width:180px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg)}
.status-ok{color:var(--ok)}.status-failed{color:var(--critical)}.status-skipped{color:var(--muted)}ul{padding-left:20px}
a{color:var(--low)}
.banner{border:2px solid var(--critical);border-radius:10px;padding:10px 14px;margin:14px 0;background:var(--card)}.banner b{color:var(--critical)}
"""

JS = """
const rows=[...document.querySelectorAll('tr.f')];
function apply(){const q=document.getElementById('q').value.toLowerCase();
const sev=new Set([...document.querySelectorAll('.sevf:checked')].map(e=>e.value));const acc=document.getElementById('acc').checked;
rows.forEach(r=>{const show=sev.has(r.dataset.sev)&&(acc||r.dataset.acc!=='1')&&(!q||r.textContent.toLowerCase().includes(q));
r.style.display=show?'':'none';const d=r.nextElementSibling;if(!show)d.classList.remove('open');});}
document.querySelectorAll('.bar input').forEach(e=>e.addEventListener('input',apply));
rows.forEach(r=>r.addEventListener('click',e=>{if(e.target.tagName!=='A')r.nextElementSibling.classList.toggle('open')}));apply();
"""


def _html(doc: dict) -> str:
    e = html.escape
    m = doc["meta"]
    tiles = "".join(f'<div class="tile"><b class="{s}">{doc["summary"][s]}</b><span>{SEV_LABEL[s]}</span></div>' for s in SEVERITIES)
    tiles += f'<div class="tile"><b>{doc["accepted"]}</b><span>Accepted</span></div>'
    stages = "".join(
        f"<tr><td>{e(s['name'])}</td><td class='status-{s['status']}'>{e(s['status'])}"
        f"{': ' + e(s['error']) if s.get('error') else ''}</td><td>{s['findings']}</td><td>{s['seconds']:.0f}s</td></tr>"
        for s in doc["stages"])
    notes = "".join(f"<li>{e(n)}</li>" for n in doc["notes"]) + "".join(f"<li>⚠ {e(w)}</li>" for w in doc["warnings"])
    rows = []
    for f in doc["findings"]:
        title = e(f["title"])
        if f["url"]:
            title = f'<a href="{e(f["url"])}" target="_blank" rel="noopener">{title}</a>'
        acc = f'<br><small class="info">accepted: {e(f["accepted"])}</small>' if f["accepted"] else ""
        detail = f["detail"] or "(no further detail)"
        rows.append(
            f'<tr class="f" data-sev="{f["severity"]}" data-acc="{1 if f["accepted"] else 0}">'
            f'<td><span class="sev {f["severity"]}">{f["severity"]}</span></td><td>{e(f["tool"])}<br><small class="info">{e(f["category"])}</small></td>'
            f'<td><code>{e(f["rule"])}</code></td><td>{title}{acc}</td><td><code>{e(_loc(f))}</code></td></tr>'
            f'<tr class="d"><td colspan="5">{e(detail)}</td></tr>')
    sev_boxes = "".join(f'<label><input type="checkbox" class="sevf" value="{s}" {"checked" if s != "info" else ""}> {SEV_LABEL[s]}</label>'
                        for s in SEVERITIES)
    source = f" · source <code>{e(m['source'])}</code>" if m.get("source") and m["mode"] == "binary" else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>gauntlet: {e(m['name'])}</title><style>{CSS}</style></head><body><main>
<h1>gauntlet: {e(m['name'])}</h1>
<div class="meta"><code>{e(m['target'])}</code> ({e(m['mode'])}){source}<br>{e(m['started'])} · {e(m['duration'])} · gauntlet {e(m['version'])} · config {e(m.get('config') or 'none')}</div>
{_html_banner(doc)}
<div class="tiles">{tiles}</div>
<h2>Stages</h2><div class="wrap"><table><tr><th>Stage</th><th>Status</th><th>Findings</th><th>Time</th></tr>{stages}</table></div>
{'<h2>Notes</h2><ul>' + notes + '</ul>' if notes else ''}
<h2>Findings</h2>
<div class="bar">{sev_boxes}<label><input type="checkbox" id="acc"> Accepted</label><input type="search" id="q" placeholder="Filter…"></div>
<div class="wrap"><table><tr><th>Severity</th><th>Tool</th><th>Rule</th><th>Title</th><th>Location</th></tr>{''.join(rows)}</table></div>
</main><script>{JS}</script></body></html>
"""
