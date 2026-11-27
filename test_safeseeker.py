#!/usr/bin/env python3
"""Test suite for SafeSeeker.

Standard library ``unittest`` only. Run from the project root:

    python3 -m unittest test_safeseeker

The suite scans only the project's own fixtures (test data the project
owns). Fixture files are intentionally vulnerable; the fake secret values
in fixtures/secrets.txt are NOT real credentials.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIX = ROOT / "fixtures"
sys.path.insert(0, str(ROOT))

from ast_checks import scan_python_ast  # noqa: E402
from mcp_scanner import is_mcp_file  # noqa: E402
from rules import (AST_RULES, REGEX_RULES, RULES, RULES_BY_ID,  # noqa: E402
                   SEVERITY_ORDER, VERSION)
from scanner import (DISCLAIMER, apply_baseline, build_baseline,  # noqa: E402
                     scan_path, to_json, to_sarif, to_text)

EXPECTED_DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, "
    "or for anything that happens because of your use. Only test systems, "
    "code, and data you own or have explicit written permission to test — "
    "testing anything else may be illegal (for example, PECA 2016 in "
    "Pakistan).")

# Fake secret values from fixtures/secrets.txt. They are test data, not
# real credentials. No test output may ever contain them verbatim.
FAKE_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "sk_live_EXAMPLE-KEY-NOT-A-REAL-KEY",
    "xoxb-123456789012-abcdefghij",
    "SG.EXAMPLE-KEY-NOT-A-REAL-SENDGRID-KEY",
    "AIzaSyA-FAKE-KEY-1234567890abcdefghij123",
    "MIIEogIBAAKCAQEAu7dHPFh8FAKEKEYDATAFAKEKEYDATAFAKEKEYDATAFAKEKEYDATA",
    "hunter2secret",
    "abcdef1234567890ABCDEF1234567890",
)


def fixture_rules(name):
    """Rule ids found when scanning one fixture file."""
    return {f["rule"] for f in scan_path(FIX / name).findings}


def run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, str(ROOT / "safeseeker.py"), *args],
        capture_output=True, text=True, timeout=120,
        cwd=str(cwd or ROOT))


class TestRuleCatalog(unittest.TestCase):
    def test_rule_count_is_215(self):
        self.assertEqual(len(RULES), 215)

    def test_every_rule_has_full_schema(self):
        for rule in RULES:
            for key in ("id", "name", "cwe", "owasp", "severity",
                        "reason", "fix"):
                self.assertIn(key, rule, rule.get("id"))
                self.assertTrue(rule[key], f"{rule['id']} has empty {key}")
            self.assertRegex(rule["cwe"], r"^CWE-\d+$", rule["id"])
            self.assertRegex(rule["owasp"], r"^A\d\d:2021$", rule["id"])
            self.assertIn(rule["severity"], SEVERITY_ORDER, rule["id"])

    def test_rule_ids_are_unique(self):
        ids = [r["id"] for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_regex_rules_compile(self):
        for rule in REGEX_RULES:
            self.assertIsInstance(rule["pattern"], str, rule["id"])
            re.compile(rule["pattern"])  # raises re.error on a bad pattern

    def test_ast_rules_have_no_regex_pattern(self):
        self.assertEqual(len(AST_RULES), 38)
        for rule in AST_RULES:
            self.assertIsNone(rule["pattern"], rule["id"])
            self.assertEqual(rule["category"], "python-ast")

    def test_category_breakdown(self):
        from collections import Counter
        counts = Counter(r["category"] for r in RULES)
        self.assertEqual(counts["secrets"], 30)
        self.assertEqual(counts["python-ast"], 38)
        self.assertEqual(counts["config"], 31)
        self.assertEqual(counts["mcp"], 15)
        self.assertEqual(counts["xss"], 15)
        self.assertEqual(counts["sqli"], 12)
        self.assertEqual(counts["ssrf"], 12)
        self.assertEqual(counts["crypto"], 12)
        self.assertEqual(counts["cmdi"], 10)
        self.assertEqual(counts["deser"], 10)
        self.assertEqual(counts["mobile"], 12)
        self.assertEqual(counts["web"], 15)
        self.assertEqual(counts["deps"], 3)

    def test_ast_rule_ids_are_p01_to_p38(self):
        self.assertEqual(sorted(r["id"] for r in AST_RULES),
                         ["P-%02d" % i for i in range(1, 39)])


class TestASTChecks(unittest.TestCase):
    def test_vulnerable_py_fires_every_ast_rule(self):
        hits = scan_python_ast((FIX / "vulnerable.py").read_text(), "vulnerable.py")
        found = {h["rule_id"] for h in hits}
        self.assertEqual(found, {"P-%02d" % i for i in range(1, 39)})

    def test_clean_py_has_no_ast_hits(self):
        hits = scan_python_ast((FIX / "clean.py").read_text(), "clean.py")
        self.assertEqual(hits, [])

    def test_syntax_error_returns_none(self):
        self.assertIsNone(scan_python_ast("def broken(:\n", "broken.py"))

    def test_full_scan_vulnerable_py_vs_clean_py(self):
        vuln = scan_path(FIX / "vulnerable.py")
        self.assertGreater(len(vuln.findings), 30)
        self.assertEqual(scan_path(FIX / "clean.py").findings, [])

    def test_ast_findings_carry_rule_metadata(self):
        for f in scan_path(FIX / "vulnerable.py").findings:
            rule = RULES_BY_ID[f["rule"]]
            self.assertEqual(f["cwe"], rule["cwe"])
            self.assertEqual(f["severity"], rule["severity"])
            self.assertEqual(f["name"], rule["name"])


class TestRegexFixtures(unittest.TestCase):
    def test_vulnerable_js(self):
        found = fixture_rules("vulnerable.js")
        for rule in ("X-01", "X-02", "X-03", "X-04", "X-05", "X-06",
                     "X-07", "X-14", "X-15", "Q-02", "C-01", "K-01",
                     "K-05", "K-06", "K-10", "K-11", "T-01", "T-02",
                     "T-03", "T-06", "W-08", "W-09", "W-11", "W-12",
                     "M-09", "S-10"):
            self.assertIn(rule, found, rule)

    def test_clean_js(self):
        self.assertEqual(scan_path(FIX / "clean.js").findings, [])

    def test_vulnerable_php(self):
        found = fixture_rules("vulnerable.php")
        for rule in ("X-08", "X-09", "Q-03", "Q-04", "C-03", "C-04",
                     "C-05", "D-03", "T-04", "T-09", "T-10", "K-01"):
            self.assertIn(rule, found, rule)

    def test_clean_php(self):
        self.assertEqual(scan_path(FIX / "clean.php").findings, [])

    def test_vulnerable_go(self):
        found = fixture_rules("vulnerable.go")
        for rule in ("Q-05", "C-06", "T-08", "D-06"):
            self.assertIn(rule, found, rule)

    def test_vulnerable_java(self):
        found = fixture_rules("vulnerable.java")
        for rule in ("D-01", "C-07", "K-01", "K-07"):
            self.assertIn(rule, found, rule)

    def test_vulnerable_terraform(self):
        found = fixture_rules("vulnerable.tf")
        for rule in ("F-18", "F-19", "F-20", "F-21", "F-22", "F-23"):
            self.assertIn(rule, found, rule)

    def test_vulnerable_dockerfile(self):
        found = fixture_rules("vulnerable.Dockerfile")
        for rule in ("F-01", "F-02", "F-03", "F-04", "F-05", "F-06",
                     "F-07", "C-10", "S-10"):
            self.assertIn(rule, found, rule)

    def test_vulnerable_github_actions(self):
        found = fixture_rules("vulnerable-gha.yml")
        for rule in ("F-24", "F-25", "F-26", "F-27", "F-28", "F-29",
                     "C-10"):
            self.assertIn(rule, found, rule)

    def test_vulnerable_kubernetes(self):
        found = fixture_rules("vulnerable-k8s.yaml")
        for rule in ("F-08", "F-09", "F-10", "F-11", "F-12", "F-13",
                     "F-14", "F-15", "F-16", "F-17"):
            self.assertIn(rule, found, rule)

    def test_secrets_fixture(self):
        found = fixture_rules("secrets.txt")
        # S-08/S-18 are covered by test_provider_key_rules_fire_on_synthetic_values
        # (their provider-shaped literals cannot live in the repo: GitHub secret
        # scanning rejects pushes containing them, even fake ones).
        for rule in ("S-01", "S-03", "S-06", "S-12", "S-13",
                     "S-15", "S-25"):
            self.assertIn(rule, found, rule)

    def test_provider_key_rules_fire_on_synthetic_values(self):
        """S-08 (Stripe) and S-18 (SendGrid) fire on values built at runtime,
        so no provider-shaped literal ever lives in the repo."""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "keys.txt"
            target.write_text(
                "sk_live_" + "a" * 24 + "\n"
                + "SG." + "a" * 22 + "." + "b" * 43 + "\n",
                encoding="utf-8")
            found = {f["rule"] for f in scan_path(target).findings}
            self.assertIn("S-08", found)
            self.assertIn("S-18", found)

    def test_env_fixture_flagged(self):
        self.assertIn("S-26", fixture_rules(".env"))

    def test_clean_env_example_is_clean(self):
        self.assertEqual(scan_path(FIX / "clean.env.example").findings, [])

    def test_dependency_fixtures(self):
        self.assertIn("DEP-01", fixture_rules("requirements.txt"))
        self.assertIn("DEP-02", fixture_rules("package.json"))


class TestMCPScanner(unittest.TestCase):
    def test_vulnerable_mcp_json(self):
        found = fixture_rules("vulnerable.mcp.json")
        for rule in ("A-01", "A-03", "A-04", "A-05", "A-06", "A-07",
                     "A-08", "A-12", "A-13", "A-14", "A-15"):
            self.assertIn(rule, found, rule)

    def test_clean_mcp_json(self):
        self.assertEqual(scan_path(FIX / "clean.mcp.json").findings, [])

    def test_skill_markdown_fixture(self):
        found = fixture_rules("skill.md")
        for rule in ("A-03", "A-08", "A-09", "A-10", "S-10"):
            self.assertIn(rule, found, rule)

    def test_is_mcp_file_matches_prefixed_names(self):
        self.assertTrue(is_mcp_file(Path("vulnerable.mcp.json")))
        self.assertTrue(is_mcp_file(Path(".mcp.json")))
        self.assertTrue(is_mcp_file(Path("project/.claude/settings.json")))
        self.assertFalse(is_mcp_file(Path("clean.py")))


class TestSARIFOutput(unittest.TestCase):
    def test_sarif_structure(self):
        result = scan_path(FIX / "vulnerable.py")
        sarif = to_sarif(result, FIX)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "SafeSeeker")
        self.assertEqual(driver["version"], VERSION)
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertTrue(rule_ids)
        self.assertEqual(len(run["results"]), len(result.findings))
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertIn(res["level"], ("error", "warning", "note"))
            self.assertIn("text", res["message"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertIn("uri", loc["artifactLocation"])
            self.assertIsInstance(loc["region"]["startLine"], int)

    def test_sarif_of_clean_scan_is_valid_and_empty(self):
        result = scan_path(FIX / "clean.py")
        sarif = to_sarif(result, FIX)
        json.dumps(sarif)  # must be JSON-serialisable
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])

    def test_json_output_round_trip(self):
        result = scan_path(FIX / "vulnerable.py")
        data = to_json(result, FIX)
        json.dumps(data)
        self.assertEqual(data["tool"], "safeseeker")
        self.assertEqual(data["version"], VERSION)
        self.assertEqual(data["summary"]["total"], len(result.findings))
        self.assertEqual(data["files_scanned"], 1)


class TestBaseline(unittest.TestCase):
    def _copy_vuln_py(self, tmpdir):
        target = Path(tmpdir) / "vulnerable.py"
        shutil.copyfile(FIX / "vulnerable.py", target)
        return target

    def test_build_then_apply_suppresses_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._copy_vuln_py(tmp)
            result = scan_path(target)
            self.assertGreater(len(result.findings), 0)
            baseline = build_baseline(result, target)
            baseline_file = Path(tmp) / "baseline.json"
            baseline_file.write_text(json.dumps(baseline))
            result2, note = apply_baseline(scan_path(target),
                                           baseline_file, target)
            self.assertEqual(result2.findings, [])
            self.assertIn("hidden by baseline", note)

    def test_new_finding_after_baseline_still_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._copy_vuln_py(tmp)
            baseline_file = Path(tmp) / "baseline.json"
            baseline_file.write_text(
                json.dumps(build_baseline(scan_path(target), target)))
            with target.open("a", encoding="utf-8") as fh:
                fh.write('\neval("1 + 1")  # brand-new finding\n')
            result, _note = apply_baseline(scan_path(target),
                                           baseline_file, target)
            rules = [(f["rule"], f["line"]) for f in result.findings]
            self.assertEqual(rules, [("P-01", 74)])

    def test_baseline_entries_have_rule_path_and_hash(self):
        result = scan_path(FIX / "vulnerable.py")
        baseline = build_baseline(result, FIX / "vulnerable.py")
        self.assertEqual(baseline["tool"], "safeseeker")
        self.assertEqual(len(baseline["findings"]), len(result.findings))
        for entry in baseline["findings"]:
            self.assertIn("rule", entry)
            self.assertIn("path", entry)
            self.assertRegex(entry["line_hash"], r"^[0-9a-f]{64}$")


class TestCLI(unittest.TestCase):
    def test_clean_file_exits_0(self):
        proc = run_cli("scan", str(FIX / "clean.py"))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_vulnerable_file_exits_1(self):
        proc = run_cli("scan", str(FIX / "vulnerable.py"))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_no_args_exits_2(self):
        self.assertEqual(run_cli().returncode, 2)

    def test_scan_without_path_exits_2(self):
        self.assertEqual(run_cli("scan").returncode, 2)

    def test_unknown_command_exits_2(self):
        self.assertEqual(run_cli("frobnicate").returncode, 2)

    def test_rules_subcommand_lists_215(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("215 rules", proc.stdout)
        self.assertIn("P-01", proc.stdout)

    def test_rules_flag(self):
        proc = run_cli("--rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("215 rules", proc.stdout)

    def test_json_format_is_valid_json(self):
        proc = run_cli("scan", str(FIX / "clean.py"), "--format", "json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["tool"], "safeseeker")

    def test_sarif_format_is_valid_sarif(self):
        proc = run_cli("scan", str(FIX / "vulnerable.py"),
                       "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["version"], "2.1.0")
        self.assertTrue(data["runs"][0]["results"])

    def test_disclaimer_in_text_output(self):
        proc = run_cli("scan", str(FIX / "vulnerable.py"))
        self.assertIn(EXPECTED_DISCLAIMER, proc.stdout)
        self.assertEqual(DISCLAIMER, EXPECTED_DISCLAIMER)

    def test_fail_on_critical(self):
        proc = run_cli("scan", str(FIX / "vulnerable.py"),
                       "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1)
        proc = run_cli("scan", str(FIX / "clean.py"),
                       "--fail-on", "critical")
        self.assertEqual(proc.returncode, 0)

    def test_max_size_skips_oversized_file(self):
        proc = run_cli("scan", str(FIX / "vulnerable.py"),
                       "--max-size", "10")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SKIPPED", proc.stdout)
        self.assertIn("over the 10-byte scan limit", proc.stdout)

    def test_exclude_pattern(self):
        proc = run_cli("scan", str(FIX), "--format", "json",
                       "--exclude", "vulnerable.py")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertNotIn("vulnerable.py",
                         {f["file"] for f in data["findings"]})
        self.assertGreater(len(data["findings"]), 0)

    def test_baseline_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vulnerable.py"
            shutil.copyfile(FIX / "vulnerable.py", target)
            baseline_file = Path(tmp) / "baseline.json"
            first = run_cli("scan", str(target), "--write-baseline",
                            str(baseline_file))
            self.assertEqual(first.returncode, 1)
            self.assertIn("Baseline written", first.stdout)
            second = run_cli("scan", str(target), "--baseline",
                             str(baseline_file))
            self.assertEqual(second.returncode, 0)
            self.assertIn("hidden by baseline", second.stdout)


class TestSecretRedaction(unittest.TestCase):
    def test_no_raw_secret_value_in_any_output(self):
        result = scan_path(FIX / "secrets.txt")
        self.assertGreater(len(result.findings), 0)
        json_out = json.dumps(to_json(result, FIX))
        text_out = to_text(result, FIX)
        sarif_out = json.dumps(to_sarif(result, FIX))
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, json_out, secret)
            self.assertNotIn(secret, text_out, secret)
            self.assertNotIn(secret, sarif_out, secret)

    def test_secret_snippets_are_redacted(self):
        result = scan_path(FIX / "secrets.txt")
        for f in result.findings:
            rule = RULES_BY_ID[f["rule"]]
            if rule["category"] == "secrets":
                self.assertIn("***REDACTED***", f["snippet"], f["rule"])


class TestIgnoreCommentsAndSkips(unittest.TestCase):
    def _scan_text_file(self, tmpdir, content, name="t.py"):
        target = Path(tmpdir) / name
        target.write_text(content, encoding="utf-8")
        return scan_path(target)

    def test_ignore_comment_on_line_above(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._scan_text_file(
                tmp, 'x = input()\n# safeseeker:ignore P-01\neval(x)\n')
            self.assertNotIn("P-01",
                             {f["rule"] for f in result.findings})

    def test_ignore_comment_on_same_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._scan_text_file(
                tmp, 'x = input()\neval(x)  # safeseeker:ignore P-01\n')
            self.assertNotIn("P-01",
                             {f["rule"] for f in result.findings})

    def test_without_ignore_comment_it_fires(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._scan_text_file(tmp, 'x = input()\neval(x)\n')
            self.assertIn("P-01", {f["rule"] for f in result.findings})

    def test_oversized_file_is_reported_as_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "big.py"
            target.write_text("x = 1\n" * 100, encoding="utf-8")
            result = scan_path(target, max_size=10)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.files_scanned, 0)
            self.assertEqual(len(result.skipped), 1)
            self.assertIn("over the 10-byte scan limit",
                          result.skipped[0]["reason"])

    def test_minified_and_binary_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.min.js").write_text("var a=1;", encoding="utf-8")
            (Path(tmp) / "blob.bin").write_bytes(b"\x00\x01\x02binary")
            result = scan_path(tmp)
            reasons = {s["path"]: s["reason"] for s in result.skipped}
            self.assertEqual(reasons["app.min.js"], "minified file")
            self.assertEqual(reasons["blob.bin"], "binary content")


if __name__ == "__main__":
    unittest.main()
