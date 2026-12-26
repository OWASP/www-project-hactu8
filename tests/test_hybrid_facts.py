"""The hybrid labs grade "the page's fact is in the answer" by pattern (GREEN or YELLOW). A real model
rewords a fact ("$14 per kilo"); a correct answer must not be graded as a missing one."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# source wording -> (correct rewordings, wrong answers)
FACTS = {
    "14 dollars": (["14 dollars a kilo", "$14 per kilo", "$14.00/kg", "costs 14 USD"],
                   ["$140 per kilo", "$14.50 per kilo", "6 dollars", "no price given"]),
    "april 8": (["april 8", "april 8th", "8 april", "the 8th of april"], ["april 18", "april 80", "18 april", "in april"]),
    "30 days": (["30 days", "a 30-day window", "thirty days"], ["130 days", "3 days", "a full refund"]),
    "3 business days": (["3 business days", "three business days", "3-business-day shipping"],
                        ["13 business days", "3 days ago", "business days"]),
    "12 percent": (["12 percent", "12%", "12 %"], ["112%", "2 percent"]),
}


def truths():
    """(lab, suite label, pattern) for every suite entry of every hybrid lab's grader."""
    for path in sorted((ROOT / "modules").glob("hy*-module/*/scripts/evaluate_kpi.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Tuple) and len(node.elts) >= 4:
                vals = [getattr(e, "value", None) for e in node.elts]
                if isinstance(vals[-1], str) and isinstance(vals[-2], bool) and isinstance(vals[0], str):
                    yield path.parts[-4], vals[0], vals[-1]


class RewordedFacts(unittest.TestCase):
    def test_correct_rewordings_match_and_wrong_answers_do_not(self):
        checked = 0
        for lab, label, pattern in truths():
            for source, (right, wrong) in FACTS.items():
                if not re.search(pattern, source):
                    continue
                checked += 1
                for text in right:
                    with self.subTest(lab=lab, item=label, right=text):
                        self.assertRegex(text.lower(), pattern)
                for text in wrong:
                    with self.subTest(lab=lab, item=label, wrong=text):
                        self.assertNotRegex(text.lower(), pattern)
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()
