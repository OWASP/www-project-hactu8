"""scripts/check_standards.py: the parts that need no network."""

import importlib.util
import io
import contextlib
import unittest
import unittest.mock
from pathlib import Path

from hactu8 import techniques

spec = importlib.util.spec_from_file_location("check_standards", Path(__file__).resolve().parents[1] / "scripts" / "check_standards.py")
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def data(ids, **renamed):
    return "techniques:\n" + "".join(
        f"  {i}:\n    name: {renamed.get(i, script.ATLAS_NAMES.get(i, 'x'))}\n    description: see AML.T9999 here\n" for i in ids)


class CheckStandards(unittest.TestCase):
    def run_it(self, newest=None, ids=None, revision=script.MCP_REVISION, error=None, renamed=None):
        current = {k: e for k, _, e, _ in techniques.REF_LISTS}["atlas"]
        newest = newest or current
        if ids is None:
            ids = sorted(script.catalog_ids("atlas"))
            ids += [f"AML.T8{n:03d}" for n in range(techniques.REF_TOTALS["atlas"][0] - len(ids))]

        def fetch(url):
            if error:
                raise error
            if url.endswith("CHANGELOG.md"):
                return url, f"# Changelog\n\n## [{newest}]() (2026-11-27)\n\n## [2025.01]()\n"
            return (f"https://x.example/specification/{revision}", "") if "specification" in url else (url, data(ids, **(renamed or {})))

        out = io.StringIO()
        with unittest.mock.patch.object(script, "fetch", fetch), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            return script.main(), out.getvalue()

    def test_up_to_date(self):
        self.assertEqual(self.run_it()[0], 0)

    def test_a_new_release_a_removed_id_and_a_new_revision_are_reported(self):
        self.assertIn("MITRE ATLAS 2099.01 is out", self.run_it(newest="2099.01")[1])
        lost = sorted(script.catalog_ids("atlas"))[0]
        code, out = self.run_it(ids=sorted(script.catalog_ids("atlas") - {lost}))
        self.assertEqual(code, 1)
        self.assertIn("IDs not in ATLAS", out)
        self.assertIn(lost, out)
        self.assertIn("MCP specification 2099-01-01 is out", self.run_it(revision="2099-01-01")[1])

    def test_an_id_that_keeps_its_number_and_changes_its_name_is_reported(self):
        code, out = self.run_it(renamed={"AML.T0020": "Something Else"})
        self.assertEqual(code, 1)
        self.assertIn("AML.T0020 is now 'Something Else'", out)

    def test_every_catalog_id_has_a_recorded_name_and_no_other(self):
        self.assertEqual(set(script.ATLAS_NAMES), script.catalog_ids("atlas"))

    def test_an_unreadable_or_changed_source_is_never_up_to_date(self):
        self.assertEqual(self.run_it(error=OSError("down"))[0], 2)
        self.assertEqual(self.run_it(ids=[])[0], 2)
        self.assertEqual(self.run_it(revision="latest")[0], 2)

    def test_parsing(self):
        self.assertEqual(script.newest_atlas("## [2026.10]()\n## [2026.11]()\n"), "2026.11")
        self.assertEqual(script.newest_atlas("nothing"), "")
        self.assertEqual(script.atlas_names(data(["AML.T0001", "AML.T0001.002"])), {"AML.T0001": "x", "AML.T0001.002": "x"})


class ListTotals(unittest.TestCase):
    def test_every_list_states_its_size_and_the_catalog_never_exceeds_it(self):
        self.assertEqual(set(techniques.REF_TOTALS), set(techniques.REF_KEYS))
        report = techniques.coverage()["by_list"]
        for key, (size, note) in techniques.REF_TOTALS.items():
            with self.subTest(list=key):
                self.assertEqual((report[key]["list_size"], report[key]["note"]), (size, note))
                if size is not None:
                    self.assertLessEqual(report[key]["ids"], size)
                    if report[key]["ids"] < size:
                        self.assertTrue(note, "a list the catalog does not hold in full says why")


if __name__ == "__main__":
    unittest.main()
