# Changelog

## 0.2.0

Behaviour change: a scan that failed or did not cover everything no longer exits 0.

- Failed or incomplete stages now exit 3 by default. `--lenient` opts out; `--strict` is still accepted and is
  now a no-op. The two cannot be combined.
- Unexpected exceptions inside a stage are caught per stage and recorded as a stage failure (with
  `logs/<stage>.traceback`). They used to escape as a traceback with Python's exit 1, which looks like
  "findings found".
- New exit code 4 for internal errors in gauntlet itself. All codes are documented in the README.
- Incomplete scans are detected and reported: Semgrep files skipped for size, timeouts or out-of-memory,
  Gitleaks files over 20 MB, YARA files that could not be read, capa failures, unpacker warnings. They show as an
  `INCOMPLETE SCAN` banner in both reports and the console, and in `findings.json` (`complete`,
  `failed_stages`, `incomplete`).
- A missing or unreadable config file now exits 2 (it used to exit 1 or raise).
- Accept rules are validated up front (exit 2): `reason` plus at least one matching key is required, unknown
  keys are an error with a did-you-mean hint, and value types are checked. A rule that matches every finding
  warns loudly. A rule with no matching key is no longer applied to everything.
- Tests: new `tests/test_pipeline.py` drives the CLI with stub stages and a fake container engine (stage
  success, failure, unexpected exception, incomplete scan, exit codes in default and lenient modes, report and
  findings.json generation, accept-rule validation, the policy stage), plus a regression test for each fix.
  67 tests, standard library only.
- Known remaining work (not done): container hardening, finding deduplication, severity calibration, extra
  Semgrep packs. See the README roadmap.

## 0.1.2

Initial public release.
