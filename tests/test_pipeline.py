"""Pipeline tests (stdlib only, no containers): exit codes, reports, accept rules, stage failure handling.

Stages are replaced with stubs, or run for real against a fake container engine (a stand-in for
gauntlet.dockerutil.run), so nothing here needs docker, podman, the network or the scanner images.
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gauntlet import cli, config  # noqa: E402
from gauntlet.config import ConfigError  # noqa: E402
from gauntlet.context import StageError  # noqa: E402
from gauntlet.findings import Finding, apply_accepts, validate_accepts  # noqa: E402
from gauntlet.stages import binary, gitleaks, policy, semgrep  # noqa: E402

ALWAYS = lambda c: True  # noqa: E731


def F(**kw):
    base = dict(tool="gitleaks", category="secret", severity="high", rule="generic-api-key", title="t", path="web/sw.js")
    base.update(kw)
    return Finding(**base)


def ok_stage(*findings):
    return lambda ctx: list(findings)


def stage_fails(ctx):
    raise StageError("scanner unreachable")


def stage_explodes(ctx):
    raise RuntimeError("boom")


def stage_returns_none(ctx):
    return None


def stage_incomplete(ctx):
    ctx.mark_incomplete("semgrep (source): 3 file(s) skipped for size (over the 2 MB limit)")
    return []


class PipelineCase(unittest.TestCase):
    """Runs `gauntlet scan` in-process with a stub stage table in a scratch directory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gauntlet-test-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)]))
        self.target = self.tmp / "proj"
        self.target.mkdir()
        (self.target / "a.py").write_text("print(1)\n")
        self.out = self.tmp / "run"
        patcher = mock.patch.object(config, "TARGETS_DIR", self.tmp / "targets")   # no stray user config
        patcher.start()
        self.addCleanup(patcher.stop)

    def scan(self, stages, *extra, config_text=None, target=None):
        argv = ["scan", str(target or self.target), "--mode", "source", "--out", str(self.out), *extra]
        if config_text is not None:
            cfg = self.tmp / "cfg.toml"
            cfg.write_text(config_text)
            argv += ["--config", str(cfg)]
        table = {name: (fn, ALWAYS) for name, fn in stages.items()}
        buf = io.StringIO()
        with mock.patch.object(cli, "STAGES", table), contextlib.redirect_stdout(buf), \
                contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(argv)
        return code, buf.getvalue()

    def doc(self):
        return json.loads((self.out / "findings.json").read_text())

    def stages(self, **named):
        # the real table starts with "unpack", which run_stage always runs first
        return {"unpack": ok_stage(), **named}


class ExitCodeTests(PipelineCase):
    def test_success_exit_0_and_reports_written(self):
        code, out = self.scan(self.stages(one=ok_stage(F(severity="low"))))
        self.assertEqual(code, 0)
        for name in ("findings.json", "report.md", "report.html"):
            self.assertTrue((self.out / name).is_file(), name)
        doc = self.doc()
        self.assertTrue(doc["complete"])
        self.assertEqual(doc["summary"]["low"], 1)
        self.assertEqual([s["status"] for s in doc["stages"]], ["ok", "ok"])
        self.assertNotIn("INCOMPLETE", (self.out / "report.md").read_text())

    def test_failed_stage_exits_3_by_default(self):      # regression: used to exit 0 without --strict
        code, out = self.scan(self.stages(bad=stage_fails, good=ok_stage()))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        doc = self.doc()
        bad = next(s for s in doc["stages"] if s["name"] == "bad")
        self.assertEqual(bad["status"], "failed")
        self.assertIn("scanner unreachable", bad["error"])
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["failed_stages"], ["bad"])
        self.assertIn("FAILED stages: bad", out)
        self.assertIn("INCOMPLETE SCAN", (self.out / "report.md").read_text())
        self.assertIn("INCOMPLETE SCAN", (self.out / "report.html").read_text())

    def test_other_stages_still_run_after_a_failure(self):
        code, _ = self.scan(self.stages(bad=stage_fails, good=ok_stage(F())))
        self.assertEqual(self.doc()["summary"]["high"], 1)

    def test_lenient_opts_out(self):
        code, out = self.scan(self.stages(bad=stage_fails), "--lenient")
        self.assertEqual(code, 0)
        self.assertIn("--lenient", out)
        self.assertFalse(self.doc()["complete"])          # still reported as incomplete
        self.assertTrue(self.doc()["meta"]["lenient"])

    def test_strict_is_an_accepted_alias(self):
        code, _ = self.scan(self.stages(bad=stage_fails), "--strict")
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        code, _ = self.scan(self.stages(good=ok_stage()), "--strict")
        self.assertEqual(code, 0)

    def test_strict_and_lenient_conflict_is_usage_error(self):
        with self.assertRaises(SystemExit) as cm:
            self.scan(self.stages(), "--strict", "--lenient")
        self.assertEqual(cm.exception.code, 2)

    def test_unexpected_exception_is_a_stage_failure_not_a_traceback(self):
        code, out = self.scan(self.stages(boom=stage_explodes, good=ok_stage()))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)        # regression: used to escape and exit 1
        boom = next(s for s in self.doc()["stages"] if s["name"] == "boom")
        self.assertEqual(boom["status"], "failed")
        self.assertIn("unexpected RuntimeError: boom", boom["error"])
        self.assertTrue((self.out / "logs" / "boom.traceback").is_file())
        self.assertNotIn("Traceback", out)

    def test_unexpected_exception_lenient(self):
        code, _ = self.scan(self.stages(boom=stage_explodes), "--lenient")
        self.assertEqual(code, 0)

    def test_stage_returning_none_is_a_failure(self):
        code, _ = self.scan(self.stages(bad=stage_returns_none))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)

    def test_incomplete_scan_counts_under_default_gate(self):
        code, out = self.scan(self.stages(sg=stage_incomplete))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        doc = self.doc()
        self.assertFalse(doc["complete"])
        self.assertEqual(len(doc["incomplete"]), 1)
        self.assertEqual(doc["failed_stages"], [])
        self.assertIn("INCOMPLETE scan", out)
        self.assertIn("skipped for size", (self.out / "report.md").read_text())
        self.assertIn("INCOMPLETE SCAN", (self.out / "report.html").read_text())

    def test_incomplete_scan_lenient(self):
        code, _ = self.scan(self.stages(sg=stage_incomplete), "--lenient")
        self.assertEqual(code, 0)
        self.assertEqual(len(self.doc()["incomplete"]), 1)

    def test_findings_gate_takes_precedence(self):
        code, _ = self.scan(self.stages(bad=stage_fails, one=ok_stage(F(severity="critical"))), "--fail-on", "high")
        self.assertEqual(code, cli.EXIT_FINDINGS)

    def test_fail_on_below_threshold_is_clean(self):
        code, _ = self.scan(self.stages(one=ok_stage(F(severity="medium"))), "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_fail_on_from_config(self):
        code, _ = self.scan(self.stages(one=ok_stage(F())), config_text='fail_on = "high"\n')
        self.assertEqual(code, cli.EXIT_FINDINGS)

    def test_accepted_finding_does_not_trip_fail_on(self):
        cfg = '[[accept]]\ntool = "gitleaks"\nreason = "known"\n'
        code, _ = self.scan(self.stages(one=ok_stage(F())), "--fail-on", "high", config_text=cfg)
        self.assertEqual(code, 0)
        self.assertEqual(self.doc()["accepted"], 1)

    def test_internal_error_exits_4_not_1(self):
        with mock.patch.object(cli, "write_all", side_effect=RuntimeError("report bug")):
            code, _ = self.scan(self.stages(one=ok_stage()))
        self.assertEqual(code, cli.EXIT_INTERNAL)

    def test_exit_code_function(self):
        failed = [{"name": "x", "status": "failed"}]
        okr = [{"name": "x", "status": "ok"}]
        self.assertEqual(cli.exit_code([], okr, [], None, False), 0)
        self.assertEqual(cli.exit_code([], failed, [], None, False), 3)
        self.assertEqual(cli.exit_code([], okr, ["gap"], None, False), 3)
        self.assertEqual(cli.exit_code([], failed, ["gap"], None, True), 0)
        self.assertEqual(cli.exit_code([F()], failed, [], "high", True), 1)

    def test_unknown_stage_is_usage_error(self):
        code, out = self.scan(self.stages(), "--only", "nope")
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("unknown stage", out)

    def test_missing_target_is_usage_error(self):
        code, _ = self.scan(self.stages(), target=self.tmp / "absent")
        self.assertEqual(code, cli.EXIT_USAGE)


class ConfigErrorTests(PipelineCase):
    def test_missing_config_file_exits_2(self):         # regression: SystemExit(str) exited 1
        buf = io.StringIO()
        with mock.patch.object(cli, "STAGES", {}), contextlib.redirect_stdout(buf):
            code = cli.main(["scan", str(self.target), "--mode", "source", "--out", str(self.out),
                             "--config", str(self.tmp / "missing.toml")])
        self.assertEqual(code, 2)
        self.assertIn("config not found", buf.getvalue())

    def test_malformed_toml_exits_2(self):
        code, out = self.scan(self.stages(), config_text="this is = = not toml\n")
        self.assertEqual(code, 2)
        self.assertIn("cannot read config", out)

    def test_accept_rule_unknown_key_exits_2_with_hint(self):
        code, out = self.scan(self.stages(one=ok_stage(F())), config_text='[[accept]]\ntol = "gitleaks"\nreason = "r"\n')
        self.assertEqual(code, 2)
        self.assertIn("accept rule #1", out)
        self.assertIn("unknown key 'tol'", out)
        self.assertIn("Did you mean 'tool'?", out)
        self.assertFalse((self.out / "findings.json").exists())     # nothing ran

    def test_accept_rule_only_reason_exits_2(self):
        code, out = self.scan(self.stages(one=ok_stage(F())), config_text='[[accept]]\nreason = "everything"\n')
        self.assertEqual(code, 2)
        self.assertIn("at least one matching key", out)

    def test_accept_wildcard_rule_warns_loudly(self):
        code, out = self.scan(self.stages(one=ok_stage(F(), F(path="b.js"))),
                              config_text='[[accept]]\ntool = "*"\nreason = "all"\n')
        self.assertEqual(code, 0)
        warns = " ".join(self.doc()["warnings"])
        self.assertIn("matches every finding", warns)
        self.assertIn("matches EVERY finding", warns)
        self.assertIn("matches every finding", out)


class AcceptValidationTests(unittest.TestCase):
    def test_valid_rules(self):
        self.assertEqual(validate_accepts([{"tool": "gitleaks", "path": ["a", "b"], "reason": "r", "expires": "2099-01-01"}]), [])
        self.assertEqual(validate_accepts([]), [])

    def test_missing_matching_key(self):
        with self.assertRaisesRegex(ConfigError, r"accept rule #1.*at least one matching key"):
            validate_accepts([{"reason": "r"}])

    def test_unknown_key_names_rule_and_key(self):
        with self.assertRaisesRegex(ConfigError, r"accept rule #2 \('second'\): unknown key 'sevrity'.*'severity'"):
            validate_accepts([{"tool": "x", "reason": "first"}, {"sevrity": "high", "reason": "second"}])

    def test_unknown_key_without_near_miss(self):
        with self.assertRaises(ConfigError) as cm:
            validate_accepts([{"zzzzzz": "x", "reason": "r"}])
        self.assertNotIn("Did you mean", str(cm.exception))

    def test_reason_required(self):
        with self.assertRaisesRegex(ConfigError, "'reason' is required"):
            validate_accepts([{"tool": "x"}])

    def test_bad_value_types(self):
        with self.assertRaisesRegex(ConfigError, "'path' must be"):
            validate_accepts([{"path": 5, "reason": "r"}])
        with self.assertRaisesRegex(ConfigError, "'expires' must be a date"):
            validate_accepts([{"tool": "x", "reason": "r", "expires": "someday"}])

    def test_not_a_list(self):
        with self.assertRaises(ConfigError):
            validate_accepts({"tool": "x", "reason": "r"})

    def test_wildcard_only_rule_warns(self):
        warns = validate_accepts([{"tool": "*", "path": ["**"], "reason": "r"}])
        self.assertIn("matches every finding", warns[0])

    def test_apply_matches_every_finding_warning(self):
        warns = apply_accepts([F(), F(path="b")], [{"path": "**", "reason": "r"}])
        self.assertTrue(any("matches EVERY finding" in w for w in warns))

    def test_apply_does_not_warn_for_partial_match(self):
        warns = apply_accepts([F(), F(path="b")], [{"path": "b", "reason": "r"}])
        self.assertEqual(warns, [])

    def test_apply_ignores_rule_without_matching_key(self):    # regression: used to accept everything
        fs = [F(), F(path="b")]
        warns = apply_accepts(fs, [{"reason": "r"}])
        self.assertEqual([f.accepted for f in fs], ["", ""])
        self.assertIn("no matching key", warns[0])


class FakeEngine:
    """Stands in for gauntlet.dockerutil.run: records calls and lets a handler write the tool's output files."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, image, args, **kw):
        self.calls.append((image, [str(a) for a in args], kw))
        code, stdout, stderr = self.handler(image, [str(a) for a in args], kw)
        return subprocess.CompletedProcess(args, code, stdout, stderr)


def arg_after(args, flag):
    return args[args.index(flag) + 1]


class StageWithFakeEngineTests(PipelineCase):
    def real_stages(self, **named):
        return {"unpack": ok_stage(), **{k: v for k, v in named.items()}}

    def test_semgrep_success_and_findings(self):
        data = {"results": [{"check_id": "r.sqli", "path": str(self.target / "a.py"), "start": {"line": 1},
                             "extra": {"message": "SQL injection", "severity": "ERROR", "metadata": {}}}],
                "errors": [], "paths": {"scanned": ["a.py"], "skipped": []}}

        def handler(image, args, kw):
            Path(arg_after(args, "--output")).write_text(json.dumps(data))
            return 0, "", ""
        engine = FakeEngine(handler)
        with mock.patch.object(semgrep.d, "run", engine), mock.patch.object(semgrep, "fetch_rules", return_value=[]):
            code, _ = self.scan(self.real_stages(semgrep=semgrep.run), "--lenient")
        self.assertEqual(code, 0)
        self.assertEqual(self.doc()["summary"]["high"], 1)
        self.assertTrue(self.doc()["complete"])
        self.assertTrue(engine.calls)

    def test_semgrep_no_output_fails_stage(self):
        engine = FakeEngine(lambda i, a, k: (2, "", "crash"))
        with mock.patch.object(semgrep.d, "run", engine), mock.patch.object(semgrep, "fetch_rules", return_value=[]):
            code, _ = self.scan(self.real_stages(semgrep=semgrep.run))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        self.assertEqual(self.doc()["failed_stages"], ["semgrep"])

    def test_semgrep_skipped_for_size_is_incomplete(self):     # regression: truncation was only a log line
        data = {"results": [], "errors": [{"type": "Timeout", "level": "warn"}],
                "paths": {"scanned": [], "skipped": [{"path": "big.js", "reason": "exceeded_size_limit"}]}}

        def handler(image, args, kw):
            Path(arg_after(args, "--output")).write_text(json.dumps(data))
            return 0, "", ""
        with mock.patch.object(semgrep.d, "run", FakeEngine(handler)), mock.patch.object(semgrep, "fetch_rules", return_value=[]):
            code, _ = self.scan(self.real_stages(semgrep=semgrep.run))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        gaps = " ".join(self.doc()["incomplete"])
        self.assertIn("skipped for size", gaps)
        self.assertIn("timeout", gaps)
        with mock.patch.object(semgrep.d, "run", FakeEngine(handler)), mock.patch.object(semgrep, "fetch_rules", return_value=[]):
            code, _ = self.scan(self.real_stages(semgrep=semgrep.run), "--lenient")
        self.assertEqual(code, 0)

    def test_semgrep_coverage_gaps_pure(self):
        self.assertEqual(semgrep.coverage_gaps({}), [])
        self.assertEqual(semgrep.coverage_gaps({"paths": {"skipped": [{"path": "x", "reason": "excluded_by_config"}]}}), [])
        self.assertEqual(len(semgrep.coverage_gaps({"errors": [{"type": "OutOfMemory"}]})), 1)

    def test_gitleaks_stage_with_fake_engine(self):
        report = [{"RuleID": "aws-key", "File": str(self.target / "a.py"), "StartLine": 3, "Match": "AKIA***",
                   "Description": "AWS key"}]

        def handler(image, args, kw):
            Path(arg_after(args, "--report-path")).write_text(json.dumps(report))
            return 0, "", ""
        with mock.patch.object(gitleaks.d, "run", FakeEngine(handler)):
            code, _ = self.scan(self.real_stages(gitleaks=gitleaks.run), "--fail-on", "high")
        self.assertEqual(code, cli.EXIT_FINDINGS)
        f = self.doc()["findings"][0]
        self.assertEqual((f["tool"], f["rule"], f["path"]), ("gitleaks", "aws-key", "a.py"))

    def test_gitleaks_engine_failure_fails_stage(self):
        with mock.patch.object(gitleaks.d, "run", FakeEngine(lambda i, a, k: (125, "", "engine down"))):
            code, _ = self.scan(self.real_stages(gitleaks=gitleaks.run))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)

    def test_gitleaks_container_timeout_fails_stage(self):
        def handler(image, args, kw):
            raise subprocess.TimeoutExpired("engine", 1)
        with mock.patch.object(gitleaks.d, "run", FakeEngine(handler)):
            code, _ = self.scan(self.real_stages(gitleaks=gitleaks.run))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)

    def test_gitleaks_oversized_file_marks_incomplete(self):
        (self.target / "huge.bin").write_bytes(b"x" * 2048)
        with mock.patch.object(gitleaks, "MAX_TARGET_MB", 0):
            self.assertEqual([Path(p).name for p in gitleaks.oversized_files(self.target, 0)].count("huge.bin"), 1)

            def handler(image, args, kw):
                Path(arg_after(args, "--report-path")).write_text("[]")
                return 0, "", ""
            with mock.patch.object(gitleaks.d, "run", FakeEngine(handler)):
                code, _ = self.scan(self.real_stages(gitleaks=gitleaks.run))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        self.assertIn("not scanned for secrets", " ".join(self.doc()["incomplete"]))

    def test_unpack_warning_is_incomplete_but_unsafe_path_is_not(self):
        manifest = {"binaries": [], "extracted": [], "stats": {"files": 0},
                    "warnings": ["a.zip: skipped unsafe path '../x'"]}

        def run_unpack(manifest):
            def handler(image, args, kw):
                (Path(args[-1]) / "_gauntlet_manifest.json").write_text(json.dumps(manifest))
                return 0, "", ""
            artifact = self.tmp / "art.zip"
            artifact.write_bytes(b"PK")
            argv = ["scan", str(artifact), "--mode", "binary", "--only", "unpack", "--out", str(self.out)]
            with mock.patch.object(binary.d, "run", FakeEngine(handler)), contextlib.redirect_stdout(io.StringIO()):
                return cli.main(argv)
        self.assertEqual(run_unpack(manifest), 0)
        manifest["warnings"] = ["max depth reached at /x"]
        subprocess.run(["rm", "-rf", str(self.out)])
        self.assertEqual(run_unpack(manifest), cli.EXIT_INCOMPLETE)


class PolicyStageTests(PipelineCase):
    def artifact(self, *files):
        art = self.tmp / "build"
        for rel in files:
            p = art / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x")
        return art

    def scan_policy(self, art, *extra, config_text=None):
        argv = ["scan", str(art), "--mode", "binary", "--only", "policy", "--out", str(self.out), *extra]
        if config_text is not None:
            cfg = self.tmp / "cfg.toml"
            cfg.write_text(config_text)
            argv += ["--config", str(cfg)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            return cli.main(argv), buf.getvalue()

    def test_forbidden_file_is_found(self):
        art = self.artifact("app.exe", "secrets/.env")
        code, _ = self.scan_policy(art, "--fail-on", "high")
        self.assertEqual(code, cli.EXIT_FINDINGS)
        rules = [f["rule"] for f in self.doc()["findings"]]
        self.assertIn("forbid:**/.env", rules)

    def test_clean_artifact(self):
        art = self.artifact("app.exe")
        code, _ = self.scan_policy(art, "--fail-on", "low")
        self.assertEqual(code, 0)
        self.assertEqual(self.doc()["findings"], [])
        self.assertTrue(self.doc()["complete"])

    def test_required_file_missing(self):
        art = self.artifact("app.exe")
        code, _ = self.scan_policy(art, "--fail-on", "high",
                                   config_text='[[require]]\npath = "**/gate.pyc"\nseverity = "high"\n')
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertEqual(self.doc()["findings"][0]["rule"], "require:**/gate.pyc")

    def test_custom_forbid_and_accept(self):
        art = self.artifact("tools/keygen.py")
        cfg = ('[[forbid]]\npath = "**/keygen*"\nseverity = "high"\n'
               '[[accept]]\ntool = "policy"\npath = "tools/keygen.py"\nreason = "test fixture"\n')
        code, _ = self.scan_policy(art, "--fail-on", "high", config_text=cfg)
        self.assertEqual(code, 0)
        self.assertEqual(self.doc()["accepted"], 1)

    def test_policy_stage_direct_many_hits_collapse(self):
        art = self.artifact(*[f"k/{i}.pem" for i in range(5)])
        ctx = cli.Run(name="t", target=art, mode="binary", run_dir=self.tmp, cfg={}, excludes=[], artifact_dir=art)
        with contextlib.redirect_stdout(io.StringIO()):
            found = policy.run(ctx)
        self.assertEqual(len(found), 1)
        self.assertIn("5 files", found[0].title)


class CliSurfaceTests(unittest.TestCase):
    def test_version_bumped(self):
        self.assertEqual(config.VERSION, "0.2.0")

    def test_flags_parse(self):
        with mock.patch.object(cli, "cmd_scan", return_value=0) as m, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["scan", ".", "--lenient"]), 0)
            self.assertTrue(m.call_args[0][0].lenient)
            self.assertEqual(cli.main(["scan", ".", "--strict"]), 0)
            self.assertTrue(m.call_args[0][0].strict)

    def test_unhandled_exception_in_a_command_exits_4(self):
        with mock.patch.object(cli, "cmd_scan", side_effect=ValueError("bug")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["scan", "."]), cli.EXIT_INTERNAL)

    def test_keyboard_interrupt_is_130(self):
        with mock.patch.object(cli, "cmd_scan", side_effect=KeyboardInterrupt):
            self.assertEqual(cli.main(["scan", "."]), 130)


if __name__ == "__main__":
    unittest.main()
