# gauntlet

Push a project tree or a built binary through a stack of open-source security scanners and get one
report: HTML, Markdown, machine-readable JSON, and CycloneDX SBOMs.

```
gauntlet scan ~/projects/thing                                   # a source tree
gauntlet scan dist/Thing-v12.exe --source ~/projects/thing       # a build, plus the source that made it
gauntlet scan path/to/BuildFolder                                # a desktop or game build folder
gauntlet scan app.asar | foo.AppImage | setup.msi | bar.apk | pkg.tar.gz
```

## Why

Scanning a project properly means running six or seven tools that each want a different install,
a different config and a different output format, and then reading six or seven reports. gauntlet
runs them all in pinned containers, normalises every result into one finding shape and one severity
scale, lets you record known and deliberate findings with a reason and an expiry, and exits non-zero
when something serious is left open, so it works as a release gate. It also scans what you actually
*ship*, not just what you wrote: installers and bundles are unpacked recursively and the contents are
scanned too.

## Supported inputs

| Input | How it is treated |
|---|---|
| A project directory (has `.git`, or a manifest such as `package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `setup.py`, `pom.xml`) | source mode |
| A single file (exe, dll, msi, apk, AppImage, asar, jar, zip, deb, rpm, tar.gz, ELF, ...) | binary mode |
| A directory of built files with executables or archives at the top level and no project manifest | binary mode (a build folder, scanned as shipped) |
| `--mode source\|binary` | overrides auto-detection |
| `--source DIR` next to a binary | the code scanners run on the real source; trivy and gitleaks look at both |

The unpacker (inside a container) handles PyInstaller bundles, zips including zips appended to
executables (self-extractors), Electron `.asar`, tar/gz/xz/bz2, 7-Zip formats (7z, MSI, CAB, NSIS
installers, RAR, ISO, deb, rpm), and Inno Setup installers, recursively to depth 4.

## The pipeline

Stages run in parallel after `unpack`. Each stage only runs when it applies to the input.

| Stage | Tool | What it catches | Runs on |
|---|---|---|---|
| `unpack` | gauntlet-tools image (pyinstxtractor-ng, 7-Zip, innoextract, asar/zip/tar code) | Unpacks installers, bundles and nested archives so the other stages can see inside | binaries |
| `semgrep` | Semgrep CE with registry rule packs cached locally (default `p/default`) | Injection, unsafe deserialisation, weak crypto, framework misuse (taint-aware) | code |
| `sonar` | SonarQube Community, a local server container | Security vulnerabilities and security hotspots; bug/smell counts and a quality gate summary in the report notes | code |
| `trivy` | Trivy | Known CVEs in lockfiles and bundled packages, Dockerfile/IaC misconfiguration (source trees), a CycloneDX SBOM | everything |
| `gitleaks` | Gitleaks | Secrets in the working tree, the unpacked artifact, and the full git history of a repo | everything |
| `bincheck` | LIEF, pefile, pyelftools, osslsigncode | Authenticode signature missing or invalid; ASLR, DEP, CFG, SafeSEH, high-entropy ASLR (PE); PIE, NX, RELRO, stack canary, FORTIFY, RPATH (ELF) | binaries |
| `yara` | YARA with the YARA Forge "core" ruleset | Malware, hack-tool and packer signatures (the things antivirus may flag) | binaries |
| `clamav` | ClamAV | Known malware signatures | binaries |
| `capa` | Mandiant capa, only with `--deep` | What an executable can do (network, crypto, process injection) mapped to ATT&CK techniques; informational | binaries |
| `policy` | gauntlet | Files that must never ship (`.env`, `.pem`, `.key`, `.pfx`, `.p12`, SSH private keys, `.git/config`, `.npmrc`, `.pypirc`, source maps) plus your own `require` and `forbid` rules | binaries |

Code scanners (`semgrep`, `sonar`) run on the real source when one is available, and on the unpacked
artifact only when there is no source. Trivy and gitleaks always look at both, because what shipped is
what matters. SonarQube Community has no taint analysis (that is a paid edition), so injection flows
come from Semgrep; Sonar adds its own rule set, hotspots and a long-term dashboard on `127.0.0.1:9000`.

Severities are normalised to `critical`, `high`, `medium`, `low`, `info`:

- Semgrep low-confidence rules are demoted one step.
- SonarQube hotspots are capped at medium, because they need a human to confirm them.
- Gitleaks `generic-api-key` hits are medium (the rule is noisy); provider-specific secrets are high.
- Hardening gaps in bundled third-party binaries are rolled up into one low finding per check.
- YARA uses the rule's own score: 75 and up is high, 50 and up is medium, otherwise low.
- Any ClamAV detection is critical. An invalid Authenticode signature is high; an unsigned executable is medium.

## Requirements

- Python 3.11 or newer on the host. The host side is standard library only; there is nothing to `pip install`.
- Docker, or rootless Podman. `GAUNTLET_ENGINE=docker|podman` forces one; otherwise Docker is used when
  installed, else Podman. Under rootless Podman, containers run with `--userns=keep-id` so their output
  stays owned by you. Image names are fully qualified (`docker.io/...`) because Podman refuses short names.
- Network access for `gauntlet setup` and `gauntlet update` (images, rules, databases).
- Linux (tested). SonarQube needs `vm.max_map_count >= 262144` on Linux; `gauntlet doctor` prints the fix if
  your machine does not have it.
- Disk and memory: the images, vulnerability database and signatures take several GB. The SonarQube server
  wants about 2 GB of RAM while it runs. A first `setup` takes a few minutes, mostly pulling images; a scan
  typically takes minutes, longer for large installers or `--deep`. Use `--no-sonar` for setup and
  `--skip sonar` for scans on a small machine.

## Install

```
git clone https://github.com/Arrowstorm-Technologies-LLC/gauntlet.git
cd gauntlet
./install.sh          # symlinks ~/.local/bin/gauntlet to bin/gauntlet (set GAUNTLET_BIN_DIR to change)
gauntlet setup        # pull images, build gauntlet-tools, fetch rules and databases, start SonarQube
gauntlet doctor       # check prerequisites
gauntlet selftest     # scan the planted-vulnerability fixture; every scanner must catch its planted issue
```

`setup` binds SonarQube to `127.0.0.1` only, replaces the default `admin/admin` password with a random one,
and stores it plus an API token in `~/.config/gauntlet/sonar.json` (mode 600). `setup --no-sonar` skips
SonarQube entirely; `setup --rebuild` rebuilds the tools image.

You can also run it without installing: `python3 bin/gauntlet scan ...`.

## Usage

```
gauntlet scan TARGET [--source DIR] [--name N] [--config FILE] [--mode source|binary]
                     [--only a,b] [--skip a,b] [--deep] [--fail-on SEV] [--lenient]
                     [--out DIR] [--open]
gauntlet setup [--no-sonar] [--rebuild]
gauntlet update                  # refresh Semgrep rules, Trivy DB, YARA rules, ClamAV signatures
gauntlet doctor                  # check engine, images, SonarQube prerequisites, caches
gauntlet selftest [--no-sonar]   # prove each scanner still fires on tests/fixtures/vulnapp
gauntlet sonar up|down|status|open|reset
gauntlet runs [NAME] [-n N]      # recent runs with severity counts
gauntlet init [DIR] [--name N] [--private]   # write a commented starter config
```

Scan flags:

| Flag | Meaning |
|---|---|
| `--source DIR` | The project tree that produced the binary. Code scanners run on it; essential for PyInstaller builds, which ship bytecode. |
| `--name N` | Report and SonarQube project name. Default is derived from the target (version and build tails are trimmed). |
| `--config FILE` | Config TOML. Default lookup is described below. |
| `--mode` | Override source/binary detection. |
| `--only a,b` | Run only these stages. |
| `--skip a,b` | Skip these stages (merged with `skip` in the config). |
| `--deep` | Also run capa capability analysis on the primary executables (slow). |
| `--fail-on SEV` | Exit 1 if an open (non-accepted) finding is at or above `critical`, `high`, `medium` or `low`. Overrides `fail_on` in the config. |
| `--lenient` | Opt out of the default gate: exit 0 even if a stage failed or the scan was incomplete (both are still reported, and a note is printed). |
| `--strict` | Accepted for compatibility; a no-op since 0.2.0, because failed or incomplete stages now exit 3 by default. Cannot be combined with `--lenient`. |
| `--out DIR` | Write the run to this directory instead of the default run location. |
| `--open` | Open `report.html` in a browser when done. |

Stage names for `--only` and `--skip`: `unpack`, `semgrep`, `sonar`, `trivy`, `gitleaks`, `bincheck`,
`yara`, `clamav`, `capa`, `policy`. An unknown name exits 2. `--no-sonar` exists on `setup` and `selftest`;
for a normal scan use `--skip sonar`.

Examples (output is illustrative; counts and titles depend on the target):

```
$ gauntlet scan ~/projects/thing --fail-on high
gauntlet 0.2.0 · thing · source · /home/me/projects/thing
  config none
  run    /home/me/.local/share/gauntlet/runs/thing/20260101-120000
  ...
  critical: 0  high: 2  medium: 7  low: 11  info: 0  accepted: 1
  [HIGH] semgrep   Detected user input used to manually construct a SQL string  app.py:12
  [HIGH] trivy     lodash 4.17.15: Prototype Pollution  package-lock.json
  report  /home/me/.local/share/gauntlet/runs/thing/20260101-120000/report.html
          /home/me/.local/share/gauntlet/runs/thing/20260101-120000/report.md
$ echo $?
1

$ gauntlet scan dist/app-v1.2.exe --source . --deep --fail-on high   # a release gate
$ gauntlet scan ./build --only policy,yara,clamav                             # just the artifact checks
$ gauntlet scan . --skip sonar --out /tmp/run1                                # fixed output dir, no SonarQube
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan complete: every stage that applied succeeded, nothing was skipped for size or timeout, and nothing is at or above `--fail-on` (or no `--fail-on` given) |
| `1` | An open finding at or above `--fail-on` (or `fail_on` in the config). Takes precedence over 3 |
| `2` | Usage or configuration error, nothing was scanned: missing target or config file, unreadable TOML, a malformed `[[accept]]` rule, unknown stage, no container engine, SonarQube not bootstrapped |
| `3` | The scan failed or is incomplete: at least one stage failed (crashed, timed out, scanner unreachable, unexpected exception) or reported a coverage gap (files skipped for size, scanner timeouts, unscannable files). This is the default since 0.2.0; `--lenient` turns it into 0 |
| `4` | Internal error in gauntlet itself (a bug, not a scan result). The traceback goes to stderr. Please report it |
| `130` | Interrupted |

A failing stage never aborts the rest of the pipeline: it is marked `failed` in the report with its error
(unexpected exceptions also leave `logs/<stage>.traceback`), the logs are kept, and the other stages still run.
An **incomplete** scan is one where a stage ran but did not cover everything: Semgrep skipped files over its
2 MB limit or hit a timeout, Gitleaks skipped files over 20 MB, YARA could not read files, capa failed, or the
unpacker reported a warning (such as the depth limit). These show as an `INCOMPLETE SCAN` banner in
`report.md` and `report.html`, in the console summary, and in `findings.json` (`complete`, `failed_stages`,
`incomplete`). A clean count from an incomplete scan is not a clean result, so the default gate refuses to
call it one.

## Output layout

Default location: `~/.local/share/gauntlet/runs/<name>/<YYYYmmdd-HHMMSS>/`, plus a `latest` symlink next to
the timestamped directory. With `--out DIR` the run goes to `DIR` and no `latest` link is written.

```
report.html            filterable, self-contained HTML report (severity toggles, search, expandable detail)
report.md              the same content as Markdown
findings.json          machine-readable results (schema below)
sbom-source.cdx.json   CycloneDX SBOM per scanned root (sbom-artifact / sbom-unpacked for binaries)
raw/                   native output of each tool (semgrep, gitleaks, yara, sonar, trivy, capa)
logs/                  container command lines, stdout and stderr per stage
unpacked/              contents of an unpacked binary (binary mode)
unpack.json            what the unpacker extracted and how
binaries.json          per-executable hardening and signature details (binary mode)
```

Some helper files (file lists, generated gitleaks configs, SonarQube work directories) also land in the run
directory.

## findings.json

```json
{
  "meta":     { "name": "...", "target": "...", "mode": "source|binary", "source": "...",
                "started": "2026-01-01 12:00:00", "duration": "3.4 min", "version": "0.2.0",
                "config": "path or empty", "deep": false, "images": {"semgrep": "..."}, "tools_image": "..." },
  "summary":  { "critical": 0, "high": 2, "medium": 7, "low": 11, "info": 0 },
  "accepted": 1,
  "complete": true,
  "failed_stages": [],
  "incomplete": [ "coverage gaps, e.g. files skipped for size" ],
  "stages":   [ { "name": "semgrep", "status": "ok|failed|skipped", "findings": 4, "seconds": 41.2, "error": "only when failed or skipped" } ],
  "notes":    [ "free-form lines, e.g. SonarQube quality gate summary" ],
  "warnings": [ "expired or unused accept rules" ],
  "findings": [ {
      "tool": "semgrep",          "category": "code",
      "severity": "high",         "rule": "tool's rule, CVE or check id",
      "title": "...",            "path": "relative path, or (multiple) / (artifact) / (bundled)",
      "line": 12,                 "detail": "longer text",
      "url": "reference link",    "accepted": "",
      "extra": { },               "fingerprint": "12-hex-char stable id"
  } ]
}
```

- `complete` is false when any stage failed or `incomplete` is non-empty; `incomplete` lists what was not
  covered. Treat a `complete: false` document as a scan that did not finish the job.
- `summary` counts only open (non-accepted) findings. The top-level `accepted` is the number of findings
  matched by an `[[accept]]` rule; on each finding, `accepted` holds that rule's reason, or an empty string
  when the finding is open.
- `tool` is one of `semgrep`, `sonarqube`, `trivy`, `gitleaks`, `clamav`, `yara`, `capa`, `bincheck`, `policy`
  (and `unpack` is a stage that produces no findings).
- `category` is one of `malware`, `secret`, `config`, `hardening`, `dependency`, `code`, `info`.
- `severity` is one of `critical`, `high`, `medium`, `low`, `info`.
- `extra` carries tool-specific data (for example `pkg`, `installed`, `fixed` for Trivy dependencies, `cwe`
  and `confidence` for Semgrep, `commits` and `where` for Gitleaks, `score` and `tags` for YARA).
- Findings are sorted open first, then by severity, category, tool, path and line. `fingerprint` is a hash of
  tool, rule, path, line and title, stable across runs, which makes diffing two runs straightforward.

## Config file

Looked up in order, first match wins: `--config FILE`, `<source>/.gauntlet.toml`,
`~/.config/gauntlet/targets/<name>.toml` (this last one keeps config out of repos you do not own).
`gauntlet init` writes a commented starter; [`examples/example.toml`](examples/example.toml) shows the policy
features.

```toml
name = "thing"
exclude = ["tmp/**", "web/vendor/**"]   # code scanners skip these; git-ignored paths are skipped automatically
fail_on = "high"                        # same as --fail-on
skip = ["capa"]                         # stages to always skip
builtin_forbid = true                   # false turns off the built-in forbidden-file list

[semgrep]
packs = ["p/default"]                   # registry packs, or paths to local rule .yml files

[sonar]
project_key = "thing"
[sonar.properties]                      # passed through as -Dkey=value to sonar-scanner
"sonar.python.version" = "3.12"

[[accept]]                              # known, deliberate findings; reason + at least one matching key are required
tool = "gitleaks"                       # matching keys (globs): tool, category, rule, path, title, severity
path = "web/sw.js"                      # path may be a list
reason = "cache-bust token, not a credential"
expires = 2027-01-01                    # optional; expired accepts stop applying and warn

[[require]]                             # the shipped artifact MUST contain a file matching this glob
path = "**/_license_gate.pyc"
severity = "high"
title = "License gate not compiled in"

[[forbid]]                              # the shipped artifact must NOT contain a file matching this glob
path = "**/keygen*"
severity = "high"

[[gitleaks.rules]]                      # extra secret patterns, passed to gitleaks as [[rules]]
id = "my-raw-secret-file"
path = '''(^|/)\.signing-secret$'''
regex = '''[A-Za-z0-9_\-]{32,}'''
```

Accept rules are validated before anything runs, and a bad one stops the scan with exit 2 and a message that
names the rule and the key:

- A rule needs `reason` and at least one matching key (`tool`, `category`, `rule`, `path`, `title`,
  `severity`). A rule with only a reason would accept every finding, so it is rejected.
- Unknown keys are an error, with a "did you mean" hint for near misses (`tol` gives `tool`). Before 0.2.0 a
  misspelled key was ignored, which silently turned the rule into one that matched more than intended.
- Values must be strings or lists of strings; `expires` must be a date.
- A rule whose patterns are all wildcards, or that matches every finding in a scan, produces a loud warning.

Accepted findings stay in the report (hidden by default in the HTML, with their reason shown). An accept
rule that matches nothing, or has expired, is reported as a warning so stale rules get cleaned up. Globs
are gitignore-style: `**` spans directories, and a pattern without a slash matches a basename anywhere.
`require` and `forbid` apply to binary-mode scans (the shipped artifact), not source trees.

## Security notes

- **Scanning untrusted binaries is risky by nature.** gauntlet unpacks and parses files you may not trust.
  The unpack, bincheck, YARA and capa stages run in the `gauntlet-tools` container with `--network none`,
  read-only mounts of the target (plus a writable output directory), `no-new-privileges`, and your own uid
  (not root). ClamAV, Semgrep, Trivy and Gitleaks run in their own containers with read-only mounts of the
  target and the same flags, but they are not network-isolated. The unpacker has depth, file-count and size
  limits and guards against path traversal, but a container is not a perfect boundary: for hostile samples,
  run gauntlet inside a throwaway VM.
- **Nothing is uploaded.** Hosted multi-engine antivirus (VirusTotal and similar) is deliberately not wired
  in, because uploading a binary hands it to a third party.
- **SonarQube** listens on `127.0.0.1` only, with telemetry disabled and a generated admin password.
  Credentials live in `~/.config/gauntlet/sonar.json` (mode 600). `gauntlet sonar reset` removes the
  container, its volumes and the credentials.
- **Secrets are redacted** in Gitleaks output (`--redact=85`), but `raw/` and `logs/` still describe where
  they are. Treat run directories as sensitive. Rotating a leaked secret is the fix; deleting the file does
  not remove it from git history.
- Rules and databases are downloaded at `setup` / `update` time (Semgrep registry packs, Trivy DB, ClamAV
  signatures, YARA Forge). The YARA Forge archive and the capa download are pinned by sha256; container
  images are pinned by tag in `gauntlet/config.py`.

## Third-party tools and licences

gauntlet itself is MIT licensed. It does not bundle, vendor or redistribute any scanner: every tool below
is pulled as a container image or downloaded at `setup` time, and runs as a separate program. Their
licences apply to them, not to gauntlet. Check the current terms before using any of them in a commercial
product or service.

| Tool | Used for | Licence |
|---|---|---|
| [Semgrep CE](https://github.com/semgrep/semgrep) (engine) | `semgrep` stage | LGPL-2.1 |
| [Semgrep registry rules](https://github.com/semgrep/semgrep-rules) (`p/default`, downloaded) | `semgrep` stage | Semgrep Rules License v1.0 (restricts redistribution; fetched per user, not shipped here) |
| [SonarQube Community](https://github.com/SonarSource/sonarqube) and [sonar-scanner-cli](https://github.com/SonarSource/sonar-scanner-cli) | `sonar` stage | LGPL-3.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | `trivy` stage | Apache-2.0 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | `gitleaks` stage | MIT |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | `clamav` stage | GPL-2.0 (signature databases are distributed under ClamAV's own terms) |
| [osslsigncode](https://github.com/mtrojnar/osslsigncode) | Authenticode checks in `bincheck` | GPL-3.0 |
| [pyinstxtractor-ng](https://github.com/pyinstxtractor/pyinstxtractor-ng) | PyInstaller unpacking | GPL-3.0 |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) core ruleset (downloaded) | `yara` stage | The tool is GPL-3.0; the packaged rules carry mixed per-rule licences chosen by their authors |
| [yara-python](https://github.com/VirusTotal/yara-python) | `yara` stage | Apache-2.0 |
| [capa](https://github.com/mandiant/capa) | `capa` stage | Apache-2.0 |
| [LIEF](https://github.com/lief-project/LIEF) | `bincheck` | Apache-2.0 |
| [pefile](https://github.com/erocarrera/pefile) | `bincheck` | MIT |
| [pyelftools](https://github.com/eliben/pyelftools) | `bincheck` | Public domain |
| [7-Zip](https://github.com/ip7z/7zip) | unpacking | LGPL with the unRAR restriction (see its licence file) |
| [innoextract](https://github.com/dscharrer/innoextract) | Inno Setup unpacking | zlib-style licence |

The GPL tools run in containers as separate processes that gauntlet starts and reads the output of;
gauntlet does not link against or include their code. Licence data above was checked against each
project's repository when this README was written and may change.

## Updating pins

Image tags live in `gauntlet/config.py` (`IMAGES`). The tools image (`tools/Dockerfile`) pins pip versions and
the capa release by sha256. After changing the Dockerfile, bump `VERSION` in `gauntlet/config.py` (the tools
image tag follows it) and run `gauntlet setup --rebuild`. The YARA Forge release and sha256 are in `config.py`
too. Scripts in `tools/` are mounted into the container, so editing them needs no rebuild. Run
`gauntlet selftest` after any bump.

## Using gauntlet from other tools

gauntlet is a plain command-line program, so another program can drive it as a subprocess and read the
result, with no library API to link against:

```python
import json, subprocess
p = subprocess.run(["gauntlet", "scan", target, "--out", outdir, "--fail-on", "high", "--skip", "sonar"])
# p.returncode: 0 clean, 1 findings at/above threshold, 2 usage/config error, 3 failed or incomplete scan, 4 internal error
doc = json.load(open(f"{outdir}/findings.json"))
open_findings = [f for f in doc["findings"] if not f["accepted"]]
```

Use `--out` for a predictable result path, and `findings.json` as the stable interface.

## Tests

```
python3 -m unittest discover -s tests     # unit + pipeline tests (stub stages, fake container engine), stdlib only
gauntlet selftest                          # needs the images: scans tests/fixtures/vulnapp
```

`tests/fixtures/vulnapp` is vulnerable on purpose (SQL injection, command injection, a vulnerable
dependency, a sample secret, an insecure Dockerfile). Do not deploy it.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). Version 0.2.0 changes the default exit behaviour: a failed or incomplete
scan now exits 3 unless you pass `--lenient`; malformed accept rules are rejected with exit 2; internal
errors exit 4 instead of looking like findings; and the pipeline now has real tests. Pipelines that relied on
exit 0 despite a crashed stage should add `--lenient` or fix the stage.

## Roadmap: known remaining work

These are not done yet, and nothing above should be read as claiming them:

- Container hardening for the scanner containers: no network (`--network none`) for ClamAV, Semgrep,
  Gitleaks and Trivy where possible, dropped capabilities, read-only root filesystems, resource limits, and
  image digests instead of tags.
- Deduplication of findings reported by more than one tool.
- Severity calibration across tools.
- More Semgrep rule packs beyond `p/default`.

## Limitations

- PyInstaller ships bytecode (`.pyc`), which the code scanners cannot read. Pass `--source` so the Python
  itself is analysed.
- .NET and Unity IL are not decompiled. Unity and other managed builds get bincheck, YARA, ClamAV, Trivy
  and policy checks, but no code analysis.
- Signature and rule based scanners find known problems. A clean report is not proof that a binary is safe.
- YARA rules flag patterns; packers, installers and security tools can match legitimate software.
- SonarQube Community has no taint analysis, and only security issues and hotspots are listed (bug and
  code-smell counts appear in the report notes).
- Authenticode checks cover PE files; macOS code signing is not verified.
- Tested on Linux with Docker and rootless Podman; macOS and Windows are untested.

## Licence

MIT, see [LICENSE](LICENSE).
