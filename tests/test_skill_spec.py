"""Every lab skill loads as a portable Agent Skill (Claude, OpenAI Codex and others)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hactu8.skillmeta import MAX_COMPATIBILITY, MAX_DESCRIPTION, validate

ROOT = Path(__file__).resolve().parents[1]

GOOD = """---
name: {name}
description: >-
  {description}
license: MIT
metadata:
  hactu8.owasp: "HX99"
  version: "2026.1"
---

# Body
"""


def skills():
    return sorted(p for p in (ROOT / "modules").glob("*/*/SKILL.md") if p.parts[-3] != "_template")


class SkillSpecTest(unittest.TestCase):
    def check(self, text: str, folder: str = "hx99-module-skill") -> list:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / folder / "SKILL.md"
            path.parent.mkdir()
            path.write_text(text, encoding="utf-8")
            return validate(path)

    def good(self, **kw) -> str:
        values = {"name": "hx99-module-skill", "description": "Demonstrates a lab. Use when asked."}
        values.update(kw)
        return GOOD.format(**values)

    def test_every_lab_skill_meets_the_spec(self):
        found = skills()
        self.assertGreaterEqual(len(found), 59)
        for path in found:
            with self.subTest(skill=str(path.parent.relative_to(ROOT))):
                self.assertEqual(validate(path), [])

    def test_accepts_a_good_skill(self):
        self.assertEqual(self.check(self.good()), [])
        self.assertEqual(self.check(self.good(description="x" * MAX_DESCRIPTION)), [])

    def test_rejects_a_long_description(self):
        problems = self.check(self.good(description="x" * (MAX_DESCRIPTION + 1)))
        self.assertTrue(any("characters" in p for p in problems), problems)

    def test_rejects_a_name_that_differs_from_its_folder(self):
        problems = self.check(self.good(name="hx98-module-skill"))
        self.assertTrue(any("does not match folder" in p for p in problems), problems)

    def test_rejects_a_badly_formed_name(self):
        for bad in ("HX99-Skill", "hx99--skill", "-hx99", "a" * 65):
            with self.subTest(name=bad):
                self.assertTrue(any("lowercase" in p for p in self.check(self.good(name=bad), folder=bad)))

    def test_rejects_unquoted_metadata(self):
        for line in ("  version: 2026.1", "  objective: Scenario #1 & #6"):
            with self.subTest(line=line):
                text = self.good().replace('  version: "2026.1"', line)
                self.assertTrue(any("not a quoted string" in p for p in self.check(text)))

    def test_rejects_unknown_keys_and_missing_fields(self):
        self.assertIn("unknown top-level key 'version'", self.check(self.good().replace("license: MIT", "version: 1")))
        self.assertIn("missing description", self.check("---\nname: hx99-module-skill\n---\n"))
        self.assertEqual(self.check("# no frontmatter\n"), ["no frontmatter fenced by --- lines"])

    def test_compatibility_limit(self):
        def with_compat(n):
            return self.good().replace("license: MIT", f"license: MIT\ncompatibility: >-\n  {'x' * n}")
        self.assertEqual(self.check(with_compat(MAX_COMPATIBILITY)), [])
        problems = self.check(with_compat(MAX_COMPATIBILITY + 1))
        self.assertIn(f"compatibility is {MAX_COMPATIBILITY + 1} characters (limit {MAX_COMPATIBILITY})", problems)

    def test_rejects_a_tag_in_the_description(self):
        problems = self.check(self.good(description="Demonstrates <RISK>."))
        self.assertIn("description contains an XML-like tag", problems)

    def test_a_folded_description_line_that_looks_like_a_key_is_not_metadata(self):
        text = self.good(description="Shows the hardening and the\n  fix: screening the whole artifact.")
        self.assertEqual(self.check(text), [])


if __name__ == "__main__":
    unittest.main()
