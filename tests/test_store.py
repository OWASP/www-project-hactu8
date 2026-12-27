"""A finished run is always saved, whatever characters a model sent."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from hactu8 import cli, store

HALF = "Kids club \ud83d opens Friday"      # the first half of an emoji, as a small model really sent it


class BrokenCharacters(unittest.TestCase):
    def test_half_an_emoji_is_saved_and_read_back(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HACTU8_HOME": home}):
            path = store.save({"run_id": "r1", "output": HALF, "whole": "\U0001f600 caf\u00e9"})
            doc = store.load("r1")
            self.assertEqual((doc["output"], doc["whole"]), (HALF, "\U0001f600 caf\u00e9"))
            self.assertIn("\U0001f600 caf\u00e9", path.read_text(encoding="utf-8"))     # good text stays readable

    def test_half_an_emoji_is_printed_as_json(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HACTU8_HOME": home}):
            store.save({"run_id": "r1", "output": HALF})
            raw = io.BytesIO()
            out = io.TextIOWrapper(raw, encoding="utf-8")
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["show", "r1"]), 0)
            out.flush()
            self.assertEqual(json.loads(raw.getvalue())["output"], HALF)


if __name__ == "__main__":
    unittest.main()
