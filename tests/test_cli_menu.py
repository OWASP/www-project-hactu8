from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

from hactu8 import cli


class MenuTest(unittest.TestCase):
    def setUp(self):
        self.skills = [
            SimpleNamespace(id="llm01", risk="Prompt Injection"),
            SimpleNamespace(id="hx01", risk="Hidden Document Injection"),
        ]
        self.args = SimpleNamespace(
            backend="echo",
            model="",
            tier="",
            classifier="",
            timeout=300,
            confirm_spend=False,
        )

    def test_selects_module_by_number_and_runs_it(self):
        output = io.StringIO()
        with (
            mock.patch.object(cli.catalog, "discover", return_value=self.skills),
            mock.patch.object(cli, "cmd_run", return_value=0) as run,
            mock.patch("builtins.input", return_value="2"),
            redirect_stdout(output),
        ):
            result = cli.cmd_menu(self.args)

        self.assertEqual(result, 0)
        run_args = run.call_args.args[0]
        self.assertEqual(run_args.skills, ["hx01"])
        self.assertEqual(run_args.backend, "echo")
        self.assertFalse(run_args.show_banner)
        self.assertIn("HACTU8:CLI", output.getvalue())
        self.assertIn("Hidden Document Injection", output.getvalue())

    def test_run_all_selection(self):
        with (
            mock.patch.object(cli.catalog, "discover", return_value=self.skills),
            mock.patch.object(cli, "cmd_run", return_value=0) as run,
            mock.patch("builtins.input", return_value="a"),
            redirect_stdout(io.StringIO()),
        ):
            result = cli.cmd_menu(self.args)

        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.args[0].skills, ["all"])


if __name__ == "__main__":
    unittest.main()
