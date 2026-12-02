"""Host-side unit tests (stdlib only): python3 -m unittest discover -s tests"""

import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gauntlet.cli import default_name  # noqa: E402
from gauntlet.findings import Finding, apply_accepts, at_least, counts, glob_match, norm_severity  # noqa: E402


def F(**kw):
    base = dict(tool="gitleaks", category="secret", severity="high", rule="generic-api-key", title="t", path="web/sw.js")
    base.update(kw)
    return Finding(**base)


class GlobTests(unittest.TestCase):
    def test_double_star_prefix(self):
        self.assertTrue(glob_match("a/b/node_modules/x/y.js", "**/node_modules/**"))
        self.assertTrue(glob_match("node_modules/x.js", "**/node_modules/**"))

    def test_anchored_dir(self):
        self.assertTrue(glob_match("tmp/a/b.png", "tmp/**"))
        self.assertFalse(glob_match("src/tmp/a.png", "tmp/**"))

    def test_basename_anywhere(self):
        self.assertTrue(glob_match("deep/dir/.env", ".env"))
        self.assertTrue(glob_match("x/y.min.js", "*.min.js"))

    def test_dot_prefix_not_stripped_wrongly(self):
        self.assertTrue(glob_match(".github/workflows/a.yml", ".github/**"))
        self.assertTrue(glob_match("./src/a.py", "src/*.py"))

    def test_single_star_stays_in_segment(self):
        self.assertFalse(glob_match("a/b/c.js", "a/*.js"))


class SeverityTests(unittest.TestCase):
    def test_aliases(self):
        self.assertEqual(norm_severity("ERROR"), "high")
        self.assertEqual(norm_severity("BLOCKER"), "critical")
        self.assertEqual(norm_severity("UNKNOWN"), "info")
        self.assertEqual(norm_severity("bogus", "medium"), "medium")

    def test_threshold(self):
        self.assertTrue(at_least("critical", "high"))
        self.assertTrue(at_least("high", "high"))
        self.assertFalse(at_least("medium", "high"))


class AcceptTests(unittest.TestCase):
    def test_match_and_count(self):
        fs = [F(), F(path="other.js")]
        warns = apply_accepts(fs, [{"tool": "gitleaks", "path": "web/sw.js", "reason": "cache token"}])
        self.assertEqual(fs[0].accepted, "cache token")
        self.assertEqual(fs[1].accepted, "")
        self.assertEqual(warns, [])
        self.assertEqual(counts(fs)["high"], 1)

    def test_list_patterns(self):
        fs = [F(path="a/data/widget_pack.json"), F(path="scripts/test/widget-x.test.mjs")]
        apply_accepts(fs, [{"path": ["**/widget_pack.json", "scripts/test/widget-*.test.mjs"], "reason": "ids"}])
        self.assertTrue(all(f.accepted for f in fs))

    def test_reason_required(self):
        fs = [F()]
        warns = apply_accepts(fs, [{"tool": "gitleaks"}])
        self.assertEqual(fs[0].accepted, "")
        self.assertIn("no reason", warns[0])

    def test_expired(self):
        fs = [F()]
        warns = apply_accepts(fs, [{"tool": "gitleaks", "reason": "r", "expires": dt.date(2000, 1, 1)}])
        self.assertEqual(fs[0].accepted, "")
        self.assertIn("expired", warns[0])

    def test_unused_rule_warns(self):
        warns = apply_accepts([F()], [{"tool": "semgrep", "reason": "r"}])
        self.assertIn("matched nothing", warns[0])

    def test_fingerprint_stable(self):
        self.assertEqual(F().fingerprint, F().fingerprint)
        self.assertNotEqual(F().fingerprint, F(line=3).fingerprint)


class NameTests(unittest.TestCase):
    def test_version_tail_trimmed(self):
        self.assertEqual(default_name(Path("/x/MyApp-widget-v1.2.3-widget-2026-01-01.exe")),
                         "myapp-widget")
        self.assertEqual(default_name(Path("/x/tool_1.2.3.tar.gz")), "tool")
        self.assertEqual(default_name(Path("/x/app.asar")), "app")


if __name__ == "__main__":
    unittest.main()
