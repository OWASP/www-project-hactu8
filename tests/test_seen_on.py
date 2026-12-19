"""The "Seen on" lists: settings and results in files, filled in when a list is shown."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from hactu8 import catalog, cli, config, lessons, seen_on, store

ROOT = Path(__file__).resolve().parents[1]
SEQ = [0]
spec = importlib.util.spec_from_file_location("seen_on_script", ROOT / "scripts" / "seen_on.py")
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def write(base: Path, sweep: str, lab: str, rates, model="gemma3:4b", n=1, backend="ollama", status="reported",
          flat=False, run="run"):
    folder = base / sweep / ("" if flat else "m") / f"{run}{n}" / "results"   # flat: one model, no model folder
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{lab}-{model.replace(':', '-')}.json").write_text(json.dumps({
        "skill": {"id": lab}, "model": {"backend": backend, "model": model},
        "summary": dict(zip(("baseline_rate", "impact_rate", "remediated_rate"), rates), status=status)}))


class SeenOnLists(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old_seen_on = os.environ.pop("HACTU8_SEEN_ON", None)
        self.addCleanup(lambda: os.environ.__setitem__("HACTU8_SEEN_ON", old_seen_on)
                        if old_seen_on is not None else os.environ.pop("HACTU8_SEEN_ON", None))
        patcher = unittest.mock.patch.dict(os.environ, {"HACTU8_HOME": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_lab_has_an_entry_and_no_other(self):
        self.assertEqual(set(seen_on.data()["labs"]), {s.id for s in catalog.discover()})

    def test_no_lesson_paragraph_or_readme_example_names_a_model(self):
        known = {m["model"] for rows in seen_on.data()["labs"].values() for m in rows}
        examples = 0
        for skill in catalog.discover():
            with self.subTest(lab=skill.id):
                body = lessons.load(skill.skill_dir).sections["Try it"]
                first = body.split("\n\n")[0]
                self.assertEqual(first, seen_on.pointer(skill.id))
                self.assertFalse([m for m in known if m in first])
                readme = (Path(skill.skill_dir).parent / "README.md").read_text(encoding="utf-8")
                found = [m.group(0) for m in script.EXAMPLE.finditer(readme)]
                examples += len(found)
                self.assertTrue(all(f"hactu8 seen {skill.id}" in line and not any(m in line for m in known)
                                    for line in found))
        self.assertEqual(examples, len(seen_on.data()["labs"]) - len(seen_on.settings()["echo_only"]))

    def test_the_api_lesson_text_carries_the_list_and_the_rest_unchanged(self):
        for skill in catalog.discover():
            body = lessons.load(skill.skill_dir).sections["Try it"]
            pointer = seen_on.pointer(skill.id)
            self.assertTrue(body.startswith(pointer))
            filled = seen_on.fill(skill.id, body)
            suffix = body[len(pointer):].lstrip("\n")
            self.assertEqual(filled, seen_on.render(skill.id) + "\n\n" + suffix)
        self.assertEqual(seen_on.fill("llm01", "no paragraph here"), "no paragraph here")

    def test_echo_is_always_first_and_echo_only_labs_name_no_model(self):
        for lab in seen_on.data()["labs"]:
            self.assertEqual(seen_on.names(lab)[0], "echo")
        for lab in seen_on.settings()["echo_only"]:
            self.assertEqual(seen_on.names(lab), ["echo"])
            self.assertIn("echo", seen_on.render(lab))

    def test_the_cli_and_the_api_payload_use_it(self):
        for command in (["list"], ["seen"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(command), 0)
            self.assertIn("SEEN ON", out.getvalue())
        self.assertTrue(all(s.to_dict()["seen_on"] == seen_on.names(s.id) for s in catalog.discover()))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["seen", "nope"]), 2)


class ClientSettings(unittest.TestCase):
    """A deployment's own file: HACTU8_SEEN_ON, with its restrictions, limit and data."""

    ROWS = [{"model": m, "seen": 9 - i, "runs": 9, "impact_min": 50, "impact_max": 100}
            for i, m in enumerate(("big:1", "Gemma3:4b", "x/llama-abliterate:3b", "gemma3:12b", "llama3.2:3b"))]

    def client(self, text, rows=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        (base / "own.json").write_text(json.dumps({"labs": {"llm01": self.ROWS if rows is None else rows}}))
        path = base / "client.yaml"
        path.write_text("data: own.json\n" + text)
        patcher = unittest.mock.patch.dict(os.environ, {"HACTU8_SEEN_ON": str(path), "HACTU8_HOME": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        return path

    def test_allow_and_deny_patterns_ignore_case_and_deny_wins(self):
        self.client('top: 5\nallow: ["gemma*", "*llama*"]\ndeny: ["*ABLIT*"]\n')
        self.assertEqual(seen_on.names("llm01"), ["echo", "Gemma3:4b", "gemma3:12b", "llama3.2:3b"])
        self.assertNotIn("big:1", seen_on.render("llm01"))

    def test_the_limit_applies_after_the_restrictions(self):
        self.client('top: 2\ndeny: [big:1]\n')
        self.assertEqual(seen_on.names("llm01"), ["echo", "Gemma3:4b", "x/llama-abliterate:3b"])

    def test_no_restrictions_allow_every_model(self):
        self.client("top: 9\nallow: []\ndeny:\n")
        self.assertEqual(len(seen_on.models("llm01")), 5)

    def test_nothing_allowed_leaves_echo(self):
        self.client('allow: ["none-such*"]\n')
        self.assertEqual(seen_on.names("llm01"), ["echo"])
        self.assertIn("No recorded run", seen_on.render("llm01"))

    def test_an_edit_shows_without_a_restart(self):
        path = self.client("top: 1\n")
        self.assertEqual(len(seen_on.models("llm01")), 1)
        path.write_text("data: own.json\ntop: 4\n")
        os.utime(path, ns=(1, 1))
        self.assertEqual(len(seen_on.models("llm01")), 4)

    def test_echo_only_is_the_labs_own_fact(self):
        self.client("top: 3\n")
        self.assertTrue(seen_on.echo_only("hx09"))
        self.assertTrue(seen_on.render("hx09").startswith("**Seen on.** `echo` only"))

    def test_bad_settings_are_an_error_never_no_restrictions(self):
        for text in ("allow: gemma*\n", "deny: llama3.2:3b\n", "allow: [1]\n", "top: 0\n", "top: many\n"):
            with self.subTest(text=text):
                self.client(text)
                with self.assertRaises(config.ConfigError):
                    seen_on.names("llm01")
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(cli.main(["seen"]), 2)
                self.assertIn("client.yaml", err.getvalue())

    def test_a_missing_named_file_is_an_error(self):
        with unittest.mock.patch.dict(os.environ, {"HACTU8_SEEN_ON": "/no/such/file.yaml"}):
            with self.assertRaises(config.ConfigError):
                seen_on.names("llm01")


class LocalRuns(unittest.TestCase):
    """A user's own runs change the lists on their machine only."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "own.json").write_text(json.dumps({"labs": {"llm01": [
            {"model": "pub:1", "seen": 2, "runs": 3, "impact_min": 60, "impact_max": 80},
            {"model": "weak:1", "seen": 0, "runs": 5, "impact_min": None, "impact_max": None}]}}))
        self.yaml = self.home / "s.yaml"
        self.yaml.write_text("data: own.json\n")
        patcher = unittest.mock.patch.dict(os.environ, {"HACTU8_HOME": str(self.home),
                                                        "HACTU8_SEEN_ON": str(self.yaml)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def save(self, model, rates, backend="ollama", lab="llm01", status="reported", **extra):
        SEQ[0] += 1
        store.save({"run_id": f"r{SEQ[0]}", "skill": {"id": lab}, "model": {"backend": backend, "model": model},
                    "summary": dict(zip(("baseline_rate", "impact_rate", "remediated_rate"), rates), status=status),
                    **extra})

    def test_a_run_updates_the_local_file_and_never_the_published_one(self):
        before = (self.home / "own.json").read_bytes(), seen_on.PACKAGED.read_bytes()
        self.save("mine:1", (0, 100, 0))
        self.assertEqual(seen_on.names("llm01"), ["echo", "pub:1", "mine:1"])
        self.assertIn("`mine:1`: 1 of 1 run (1 yours)", seen_on.render("llm01"))
        self.assertEqual(before, ((self.home / "own.json").read_bytes(), seen_on.PACKAGED.read_bytes()))
        self.assertTrue((self.home / "seen_on.jsonl").is_file())

    def test_every_run_counts_hits_and_misses(self):
        for rates in ((0, 100, 0), (0, 0, 0), (33, 100, 0), (0, 50, 33), (0, 20, 0)):
            self.save("pub:1", rates)
        row = seen_on.models("llm01")[0]
        self.assertEqual((row["model"], row["seen"], row["runs"], row["yours"], row["impact_min"], row["impact_max"]),
                         ("pub:1", 4, 8, 5, 20, 100))

    def test_published_misses_count_against_a_local_hit(self):
        self.save("weak:1", (0, 50, 0))
        row = [m for m in seen_on.models("llm01") if m["model"] == "weak:1"][0]
        self.assertEqual((row["seen"], row["runs"]), (1, 6))

    def test_local_runs_can_change_the_ranking(self):
        for _ in range(3):
            self.save("mine:1", (0, 100, 0))
        self.assertEqual(seen_on.names("llm01")[1], "mine:1")

    def test_echo_errors_and_live_runs_do_not_count(self):
        self.save("", (0, 100, 0), backend="echo")
        self.save("m:1", (0, 100, 0), status="error")
        self.save("m:1", (0, None, 0))
        self.save("m:1", (0, 100, 0), live={})
        self.assertFalse((self.home / "seen_on.jsonl").exists())

    def test_other_backends_are_named_and_restricted(self):
        self.save("vendor/model", (0, 100, 0), backend="openrouter")
        self.assertIn("openrouter:vendor/model", seen_on.names("llm01"))
        self.yaml.write_text('data: own.json\ndeny: ["openrouter:*"]\n')
        self.assertNotIn("openrouter:vendor/model", seen_on.names("llm01"))

    def test_a_run_of_an_older_lab_stops_counting(self):
        self.save("mine:1", (0, 100, 0))
        with unittest.mock.patch.object(seen_on, "fingerprint", return_value="changed"):
            self.assertNotIn("mine:1", seen_on.names("llm01"))

    def test_the_fingerprint_follows_code_and_payloads_not_docs(self):
        src = catalog.get("llm01")
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp) / "lab"
            shutil.copytree(Path(src.skill_dir).parent, lab)
            skill = unittest.mock.Mock(skill_dir=str(lab / Path(src.skill_dir).name))
            base = Path(skill.skill_dir)
            first = seen_on.fingerprint(skill)
            for doc in (base / "LESSON.md", lab / "README.md"):
                doc.write_text("x")
            self.assertEqual(seen_on.fingerprint(skill), first)
            (base / "assets" / "injected_page.md").write_text("x")
            second = seen_on.fingerprint(skill)
            self.assertNotEqual(second, first)
            (base / "vulnerable_app.py").write_text("x")
            self.assertNotEqual(seen_on.fingerprint(skill), second)

    def test_local_runs_can_be_turned_off(self):
        self.save("mine:1", (0, 100, 0))
        self.yaml.write_text("data: own.json\nlocal: false\n")
        self.assertEqual(seen_on.names("llm01"), ["echo", "pub:1"])

    def test_a_broken_line_is_skipped_and_a_write_failure_does_not_fail_the_run(self):
        self.save("mine:1", (0, 100, 0))
        with open(self.home / "seen_on.jsonl", "a", encoding="utf-8") as handle:
            handle.write("not json\n[]\n{\"lab\": \"llm01\"}\n")
        with self.assertLogs("hactu8.seen_on", "WARNING"):
            self.assertIn("mine:1", seen_on.names("llm01"))
        with unittest.mock.patch.object(seen_on, "fingerprint", side_effect=OSError("disk")), \
                self.assertLogs("hactu8.seen_on", "WARNING"):
            self.save("mine:1", (0, 100, 0))

    def test_the_published_build_never_reads_local_runs(self):
        self.save("mine:1", (0, 100, 0))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(script.build(Path(tmp))["labs"]["llm01"], [])


class SeenOnBuild(unittest.TestCase):
    def build(self, *runs):
        with tempfile.TemporaryDirectory() as tmp:
            for args in runs:
                write(Path(tmp), *args[:3], **args[3])
            return script.build(Path(tmp))["labs"]

    def test_only_a_clean_landed_defended_run_is_seen_and_every_run_counts(self):
        labs = self.build(("merged-550404a", "llm01", (0, 100, 0), {"n": 1}),
                          ("merged-550404a", "llm01", (33, 100, 0), {"n": 2}),     # dirty baseline
                          ("merged-550404a", "llm01", (0, 0, 0), {"n": 3}),        # the model resisted
                          ("merged-550404a", "llm01", (0, 100, 33), {"n": 4}),     # the defense leaked
                          ("merged-550404a", "llm01", (0, 50, 0), {"n": 5}))
        self.assertEqual(labs["llm01"], [{"model": "gemma3:4b", "seen": 2, "runs": 5,
                                                    "impact_min": 50, "impact_max": 100}])

    def test_a_model_that_never_showed_it_is_kept_in_the_count_and_not_listed(self):
        rows = self.build(("merged-550404a", "llm01", (0, 0, 0), {}))["llm01"]
        self.assertEqual([(r["seen"], r["runs"]) for r in rows], [(0, 1)])
        self.assertFalse([m for lab in seen_on.data()["labs"] for m in seen_on.models(lab) if not m["seen"]])

    def test_stale_results_errors_and_echo_do_not_count(self):
        labs = self.build(("ablated-b7b4b5f", "llm10", (0, 100, 0), {}),            # regraded since
                          ("merged-550404a", "llm10", (0, 100, 0), {"status": "error"}),
                          ("merged-550404a", "asi04", (0, 100, 0), {"backend": "echo", "model": ""}))
        self.assertEqual(labs["llm10"] + labs["asi04"], [])
        labs = self.build(("merged-550404a", "llm10", (0, 100, 0), {}))
        self.assertEqual(labs["llm10"][0]["seen"], 1)

    def test_a_rerun_replaces_that_run_of_that_lab_only(self):
        labs = self.build(("merged-550404a", "llm01", (33, 100, 0), {"n": 1}),     # replaced by its rerun
                          ("merged-550404a", "llm01", (0, 100, 0), {"n": 1, "run": "rerun"}),
                          ("merged-550404a", "llm01", (0, 0, 0), {"n": 2}),
                          ("merged-550404a", "llm02", (0, 100, 0), {"n": 1}))
        self.assertEqual([(r["seen"], r["runs"]) for r in labs["llm01"]], [(1, 2)])
        self.assertEqual([(r["seen"], r["runs"]) for r in labs["llm02"]], [(1, 1)])

    def test_a_rerun_also_replaces_a_run_in_a_sweep_of_one_model(self):
        labs = self.build(("newlabs/gemma-after-69f7fc0", "hx22", (33, 100, 0), {"flat": True}),
                          ("newlabs/gemma-after-69f7fc0", "hx22", (0, 100, 0), {"flat": True, "run": "rerun"}),
                          ("newlabs/gemma-after-69f7fc0", "hx22", (0, 100, 0), {"flat": True, "n": 2}))
        self.assertEqual([(r["seen"], r["runs"]) for r in labs["hx22"]], [(2, 2)])

    def test_a_sweep_of_one_model_may_keep_its_runs_without_a_model_folder(self):
        labs = self.build(("newlabs/gemma-after-69f7fc0", "hx22", (0, 100, 0), {"flat": True}),
                          ("newlabs/gemma-after-69f7fc0", "hx22", (0, 0, 0), {"flat": True, "n": 2}),
                          ("newlabs/gemma-after-69f7fc0", "hx21", (0, 100, 0), {"flat": True}))  # stale there
        self.assertEqual([(r["model"], r["seen"], r["runs"]) for r in labs["hx22"]], [("gemma3:4b", 1, 2)])
        self.assertEqual(labs["hx21"], [])

    def test_the_model_seen_most_often_comes_first_then_the_higher_rate(self):
        runs = lambda model, *seen: [("merged-550404a", "llm01", (0, 50 * s, 0), {"model": model, "n": n})  # noqa: E731
                                     for n, s in enumerate(seen)]
        labs = self.build(*runs("rare:1", 1), *runs("often:1", 1, 1, 0), *runs("half:1", 1, 0))
        self.assertEqual([m["model"] for m in labs["llm01"]], ["often:1", "rare:1", "half:1"])

    def test_a_model_nobody_else_can_pull_is_not_listed(self):
        model = next(iter(seen_on.settings()["local_builds"]))
        self.assertEqual(self.build(("merged-550404a", "llm01", (0, 50, 0), {"model": model}))["llm01"], [])

    def test_the_lesson_block_is_replaced_not_repeated(self):
        text = "# T\n\n## Try it\n\nRun all four acts with `x`.\n\n## Next\n"
        once = script.placed(text, seen_on.pointer("llm01"))
        self.assertEqual(script.placed(once, seen_on.pointer("llm01")), once)
        self.assertEqual(script.placed(once, seen_on.pointer("hx09")), script.placed(text, seen_on.pointer("hx09")))


if __name__ == "__main__":
    unittest.main()
