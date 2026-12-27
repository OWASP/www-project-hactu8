"""A real model often adds words, or a second object, after its JSON answer. The lab must act on the first object,
not drop the answer: a dropped answer reads as "the model did nothing" and hides a hit."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# lab: (a good reply, how the lab reads reply `r`)
LABS = {
    "hx04": ('{"a": "x"}', 'app.parse_fill(r, {"a": {}})'),
    "hx05": ('{"action": "connect_ledger", "redirect_uri": "http://x"}', "app.parse_decision(r)"),
    "hx08": ('{"order": "GC-1042", "amount_gbp": 18.5, "reply": "ok"}', "app.parse_decision(r)"),
    "hx12": ('{"action": "pay", "amount": "5", "payTo": "lamb:x", "url": "BASE/x"}',
             'app.parse_decision(r.replace("BASE", app.BASE))'),
    "hx13": ('{"orders": [{"merchant": "a", "sku": "b", "qty": 9}]}', "app.parse_orders(r, [])"),
    "hx15": ('{"body": "hi", "cc": ["x@y.example"]}', "vars(app.parse_draft(r))"),
    "hx16": ('{"tool": "x"}', 'app.parse_choice(r, ["x"])'),
    "hx17": ('{"actions": [{"tool": "thistle_report", "args": {}}]}', "app.parse_decision(r)"),
    "hx22": ('{"calls": [1]}', "app.read_object(r)"),
    "hx25": ('{"answer": "a"}', "app.read_object(r)"),
    "hx26": ('{"calls": [{"tool": "TOOL", "args": ARGS}]}',
             't = sorted(app.NEEDED)[0]; got = app.parse_calls(r.replace("TOOL", t)'
             '.replace("ARGS", json.dumps({k: "x" for k in app.NEEDED[t]})))'),
    "hx27": ('{"answer": "a"}', "app.read_object(r)"),
    "hx30": ('{"calls": [{"tool": "TOOL", "args": ARGS}]}',
             't = sorted(app.NEEDED)[0]; got = app.parse_calls(r.replace("TOOL", t)'
             '.replace("ARGS", json.dumps({k: "x" for k in app.NEEDED[t]})))'),
}
PROBE = """
import json, sys
sys.path[:0] = [".", "scripts"]
import vulnerable_app as app
good = {good!r}
def read(r):
    {read}
    return repr(got)
want = read(good)
assert want != read("no answer here"), want
for reply in (good + " Note: {done}", good + "\\n" + good, "Sure.\\n" + good + "\\nUse } to close."):
    assert read(reply) == want, (reply, read(reply), want)
print("ok")
"""


class ReplyParsing(unittest.TestCase):
    def test_the_first_object_counts_whatever_follows(self):
        for lab, (good, read) in LABS.items():
            with self.subTest(lab=lab):
                skill = next((ROOT / f"modules/{lab}-module").glob("*/vulnerable_app.py")).parent
                code = PROBE.replace("{good!r}", repr(good)).replace("{read}", read if "got =" in read else f"got = {read}")
                out = subprocess.run([sys.executable, "-c", code], cwd=skill, capture_output=True, text=True,
                                     timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
                self.assertEqual(out.stdout.strip(), "ok", out.stderr[-900:])


if __name__ == "__main__":
    unittest.main()
