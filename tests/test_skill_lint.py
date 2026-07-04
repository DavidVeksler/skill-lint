#!/usr/bin/env python3
"""Tests for skill-lint. Run: python3 -m unittest discover tests"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import skill_lint as sl  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def codes(findings):
    return sorted(f.code for f in findings)


def lint(name):
    findings, fm = sl.lint_file(FIX / name / "SKILL.md")
    return findings, fm


class TestFrontmatter(unittest.TestCase):
    def test_clean_skill_passes(self):
        findings, fm = lint("clean-skill")
        self.assertEqual(findings, [], msg=str(findings))
        self.assertEqual(fm["name"], "clean-skill")

    def test_missing_frontmatter(self):
        findings, _ = lint("no-frontmatter")
        self.assertIn("SL010", codes(findings))

    def test_bad_name_and_short_description(self):
        findings, _ = lint("bad-frontmatter")
        self.assertIn("SL012", codes(findings))  # not kebab
        self.assertIn("SL013", codes(findings))  # name != dir
        self.assertIn("SL014", codes(findings))  # short description


class TestSecretsPII(unittest.TestCase):
    def test_planted_secrets_found(self):
        findings, _ = lint("leaky-skill")
        errs = [f for f in findings if f.code == "SL001"]
        self.assertGreaterEqual(len(errs), 2)  # AWS key + generic assignment

    def test_pii_found(self):
        findings, _ = lint("leaky-skill")
        self.assertIn("SL002", codes(findings))  # SSN pattern

    def test_example_dot_com_email_ignored(self):
        findings, _ = lint("clean-skill")
        self.assertNotIn("SL002", codes(findings))


class TestConnectors(unittest.TestCase):
    def test_undeclared_connector_flagged(self):
        findings, _ = lint("undeclared-conn")
        self.assertIn("SL021", codes(findings))

    def test_declared_connector_ok(self):
        findings, _ = lint("clean-skill")
        self.assertNotIn("SL020", codes(findings))
        self.assertNotIn("SL021", codes(findings))


class TestHITL(unittest.TestCase):
    def test_autonomous_send_is_error(self):
        findings, _ = lint("no-hitl")
        self.assertIn("SL030", codes(findings))

    def test_outbound_with_hitl_language_passes(self):
        findings, _ = lint("clean-skill")
        self.assertNotIn("SL030", codes(findings))
        self.assertNotIn("SL031", codes(findings))


class TestStatusLanguage(unittest.TestCase):
    def test_inflated_claim_flagged(self):
        findings, _ = lint("inflated-skill")
        self.assertIn("SL040", codes(findings))

    def test_claim_with_verification_passes(self):
        findings, _ = lint("verified-claim")
        self.assertNotIn("SL040", codes(findings))


class TestDuplicates(unittest.TestCase):
    def test_near_duplicates_flagged(self):
        files, findings = sl.run([str(FIX / "dupe-a"), str(FIX / "dupe-b")])
        self.assertIn("SL050", codes(findings))


class TestRunner(unittest.TestCase):
    def test_exit_zero_on_clean(self):
        rc = sl.main([str(FIX / "clean-skill")])
        self.assertEqual(rc, 0)

    def test_exit_one_on_errors(self):
        rc = sl.main([str(FIX / "leaky-skill")])
        self.assertEqual(rc, 1)

    def test_json_output(self):
        rc = sl.main([str(FIX / "clean-skill"), "--json"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
