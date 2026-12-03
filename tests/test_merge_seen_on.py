"""scripts/merge_seen_on.py: users' runs and the published ranking, with filters, counted once."""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from hactu8 import catalog, seen_on

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


merge = module("merge_seen_on")
PUBLISHED = {"echo_only": [], "labs": {"llm01": [
    {"model": "pub:1", "seen": 3, "runs": 4, "impact_min": 50, "impact_max": 100},
    {"model": "never:1", "seen": 0, "runs": 5, "impact_min": None, "impact_max": None}], "hx17": []}}


class MergeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.target = self.base / "own.json"
        self.target.write_text(json.dumps(PUBLISHED))
        self.yaml = self.base / "s.yaml"
        self.yaml.write_text('data: own.json\nlocal_builds: ["built:here"]\n')
        patcher = unittest.mock.patch.dict(os.environ, {"HACTU8_SEEN_ON": str(self.yaml),
                                                        "HACTU8_HOME": str(self.base / "home")})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.versions = {s.id: seen_on.fingerprint(s) for s in catalog.discover()}
        self.n = 0

    def entry(self, model="user:1", rates=(0, 100, 0), lab="llm01", **over):
        self.n += 1
        return {"lab": lab, "model": model, **dict(zip(("baseline", "impact", "hardened"), rates)),
                "run": f"{self.n:016x}", "lab_version": self.versions[lab], **over}

    def file(self, *entries, name="u.jsonl"):
        path = self.base / name
        path.write_text("".join((e if isinstance(e, str) else json.dumps(e)) + "\n" for e in entries))
        return str(path)

    def run_it(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = merge.main(list(args))
        return code, out.getvalue()

    def published(self):
        return json.loads(self.target.read_text())

    def test_a_preview_merges_and_changes_nothing(self):
        before = self.target.read_bytes()
        code, out = self.run_it(self.file(self.entry(), self.entry("pub:1", (0, 0, 0))))
        self.assertEqual(code, 0)
        self.assertRegex(out, r"pub:1 +seen 3 of 5")
        self.assertRegex(out, r"user:1 +seen 1 of 1")
        self.assertIn("preview only", out)
        self.assertEqual(self.target.read_bytes(), before)

    def test_write_adds_hits_and_misses_beside_the_sweep_results(self):
        self.run_it(self.file(self.entry(), self.entry(rates=(0, 0, 0)), self.entry("never:1")), "--write")
        data = self.published()
        self.assertEqual(data["labs"], PUBLISHED["labs"])
        rows = {r["model"]: (r["seen"], r["runs"]) for r in seen_on.rows("llm01")}
        self.assertEqual(rows, {"pub:1": (3, 4), "user:1": (1, 2), "never:1": (1, 6)})

    def test_merging_twice_counts_once(self):
        path = self.file(self.entry(), self.entry())
        self.run_it(path, "--write")
        first = self.target.read_bytes()
        code, out = self.run_it(path, path, "--write")
        self.assertEqual((code, self.target.read_bytes()), (0, first))
        self.assertIn("4 already merged", out)

    def test_a_users_own_published_runs_are_not_counted_again_on_their_machine(self):
        one = self.entry()
        (self.base / "home").mkdir()
        (self.base / "home" / "seen_on.jsonl").write_text(json.dumps(one) + "\n")
        before = [r for r in seen_on.rows("llm01") if r["model"] == "user:1"][0]
        self.run_it("--write")                                     # no file named: this machine's own
        after = [r for r in seen_on.rows("llm01") if r["model"] == "user:1"][0]
        self.assertEqual((before["runs"], before["yours"], after["runs"], after["yours"]), (1, 1, 1, 0))

    def test_a_rebuild_from_sweeps_keeps_merged_runs(self):
        self.run_it(self.file(self.entry()), "--write")
        rebuilt = module("seen_on").build(self.base / "no-sweeps")
        self.assertEqual(rebuilt["contributed"]["llm01"][0]["model"], "user:1")
        self.assertEqual(rebuilt["merged_runs"], self.published()["merged_runs"])

    def test_filters_by_lab_model_exclude_and_runs(self):
        path = self.file(self.entry("gemma3:4b"), self.entry("gemma3:4b"), self.entry("Gemma3:1b"),
                         self.entry("qwen3:8b"), self.entry("qwen3:8b", lab="hx17"))
        for args, models in ((["--model", "gemma*"], {"gemma3:4b", "Gemma3:1b"}),
                             (["--exclude", "qwen*"], {"gemma3:4b", "Gemma3:1b"}),
                             (["--min-runs", "2"], {"gemma3:4b"}),
                             (["--lab", "hx*"], {"qwen3:8b"})):
            with self.subTest(args=args):
                self.target.write_text(json.dumps(PUBLISHED))
                self.run_it(path, "--write", *args)
                got = {r["model"] for rows in self.published()["contributed"].values() for r in rows}
                self.assertEqual(got, models)

    def test_a_filtered_run_can_be_merged_later(self):
        path = self.file(self.entry("a:1"), self.entry("b:1"))
        self.run_it(path, "--write", "--model", "a*")
        self.run_it(path, "--write")
        self.assertEqual({r["model"]: r["runs"] for r in self.published()["contributed"]["llm01"]}, {"a:1": 1, "b:1": 1})

    def test_outcome_trims_work_on_a_copy_and_never_on_the_published_file(self):
        path, out_file = self.file(self.entry(), self.entry("bad:1", (0, 0, 0))), self.base / "out.json"
        for args, models in ((["--top", "1"], ["pub:1"]), (["--min-seen", "2"], ["pub:1"]),
                             (["--min-rate", "90"], ["user:1"])):
            with self.subTest(args=args):
                before = self.target.read_bytes()
                self.run_it(path, *args, "-o", str(out_file))
                self.assertEqual([r["model"] for r in json.loads(out_file.read_text())["labs"]["llm01"]], models)
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    merge.main([path, "--write", *args])
                self.assertEqual(self.target.read_bytes(), before)

    def test_output_cannot_overwrite_the_published_file(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            merge.main([self.file(self.entry()), "-o", str(self.target)])
        self.assertEqual(self.published(), PUBLISHED)

    def test_file_permissions_are_kept_or_private(self):
        self.target.chmod(0o640)
        new = self.base / "new.json"
        self.run_it(self.file(self.entry()), "--write")
        self.run_it(self.file(self.entry()), "-o", str(new))
        self.assertEqual((self.target.stat().st_mode & 0o777, new.stat().st_mode & 0o777), (0o640, 0o600))

    def test_allowed_only_uses_the_settings(self):
        self.yaml.write_text('data: own.json\ndeny: ["user*"]\n')
        self.run_it(self.file(self.entry(), self.entry("ok:1")), "--write", "--allowed-only")
        self.assertEqual([r["model"] for r in self.published()["contributed"]["llm01"]], ["ok:1"])

    def test_bad_lines_are_left_out_and_reported(self):
        bad = ["not json", "[]", self.entry(lab="llm01", run="x"), self.entry("a`b"), self.entry("<b>x"),
               self.entry("a\nb"), self.entry(rates=(0, 101, 0)), self.entry(rates=(0, True, 0)),
               self.entry(rates=(0, float("nan"), 0)), {**self.entry(), "lab": "nope"},
               self.entry(lab_version="old"), self.entry("built:here")]
        code, out = self.run_it(self.file(*bad, self.entry("good:1")), "--write")
        self.assertEqual(code, 0)
        self.assertEqual([r["model"] for r in self.published()["contributed"]["llm01"]], ["good:1"])
        for reason in ("unsafe model name", "older version of the lab", "no run id", "rate not between"):
            self.assertIn(reason, out)

    def test_a_missing_file_is_an_error_and_changes_nothing(self):
        before = self.target.read_bytes()
        self.assertEqual(self.run_it(str(self.base / "nope.jsonl"), "--write")[0], 2)
        self.assertEqual(self.target.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
