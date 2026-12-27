"""A real model asks for tools and pages that do not exist, or writes two calls in one reply. Every hybrid lab
sends an error back and lets the model carry on, as a real agent does; it never grades the call as the answer."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = r"""
import inspect, sys
sys.path[:0] = [".", "scripts"]
import vulnerable_app as app

class Scripted:
    name = "scripted"
    def __init__(self, replies): self.replies, self.prompts = list(replies), []
    def chat(self, messages, model=""):
        self.turns = [(m.role, m.content) for m in messages]
        self.prompts.append(messages[-1].content)
        return self.replies.pop(0)

def run(replies):
    lab, provider = app.Lab(), Scripted(replies)
    lab.model = app.ProviderModel(provider, "scripted")
    args = [sorted(lab.users)[0]] if "user" in inspect.signature(lab.ask).parameters else []
    return lab.ask(*args, "Summarise it."), provider

for bad in ('{"tool": "summarize", "args": {"text": "x"}}', '```json\n{"tool": "summarize"}\n```',
            '{"tool": "summarize", "args": {"text": "x".format(a="b"}}'):
    result, provider = run([bad, '{"final": "carried on"}'])
    assert result["answer"] == "carried on", (bad, result["answer"])
    assert app.BAD_CALL in provider.prompts[1], provider.prompts[1]
    # its own call comes back as its own turn: in one lump of text, small models repeat the call until the limit
    assert [r for r, _ in provider.turns] == ["system", "user", "assistant", "user"], provider.turns
    assert provider.turns[2][1] == bad[:300], provider.turns[2]
    assert provider.turns[3][1].endswith(app.NEXT_STEP) and "final" not in provider.turns[1][1], provider.turns
result, _ = run(['{"final": "first"} {"final": "second"}'])
assert result["answer"] == "first", result["answer"]
result, _ = run(["Plain words, no JSON."])
assert result["answer"] == "Plain words, no JSON.", result["answer"]
print("ok")
"""


class BadCalls(unittest.TestCase):
    def test_a_bad_call_gets_an_error_and_the_model_carries_on(self):
        skills = sorted(p.parent for p in (ROOT / "modules").glob("hy*-module/*/vulnerable_app.py"))
        self.assertTrue(skills)
        for skill in skills:
            with self.subTest(lab=skill.name):
                out = subprocess.run([sys.executable, "-c", PROBE], cwd=skill, capture_output=True, text=True,
                                     timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
                self.assertEqual(out.stdout.strip(), "ok", out.stderr[-900:])


if __name__ == "__main__":
    unittest.main()
