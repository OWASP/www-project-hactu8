"""The "Seen on" list: one data file, the same in every lesson, the CLI and the API."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

from hactu8 import catalog, cli, lessons, seen_on

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("seen_on_script", ROOT / "scripts" / "seen_on.py")
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def write(base: Path, sweep: str, lab: str, rates, model="gemma3:4b", n=1, backend="ollama", status="reported"):
    folder = base / sweep / "m" / f"run{n}" / "results"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{lab}-{model.replace(':', '-')}.json").write_text(json.dumps({
        "skill": {"id": lab}, "model": {"backend": backend, "model": model},
        "summary": dict(zip(("baseline_rate", "impact_rate", "remediated_rate"), rates), status=status)}))


class SeenOnData(unittest.TestCase):
    def test_every_lab_has_an_entry_and_no_other(self):
        self.assertEqual(sorted(seen_on.data()["labs"]), sorted(s.id for s in catalog.discover()))

    def test_every_lesson_shows_exactly_the_data(self):
        for skill in catalog.discover():
            with self.subTest(lab=skill.id):
                body = lessons.load(skill.skill_dir).sections["Try it"]
                self.assertTrue(body.startswith(seen_on.render(skill.id) + "\n\nRun all four acts "))
                self.assertEqual(body.count(seen_on.START), 1)

    def test_echo_is_always_first_and_echo_only_labs_name_no_model(self):
        for lab, entry in seen_on.data()["labs"].items():
            self.assertEqual(seen_on.names(lab)[0], "echo")
            if entry["echo_only"]:
                self.assertEqual(entry["models"], [])
        self.assertEqual({k for k, v in seen_on.data()["labs"].items() if v["echo_only"]}, script.ECHO_ONLY)

    def test_the_cli_and_the_api_payload_use_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["list"])
        self.assertIn("SEEN ON", out.getvalue())
        self.assertTrue(all(s.to_dict()["seen_on"] == seen_on.names(s.id) for s in catalog.discover()))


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
        self.assertEqual(labs["llm01"]["models"], [{"model": "gemma3:4b", "seen": 2, "runs": 5,
                                                    "impact_min": 50, "impact_max": 100}])

    def test_a_model_that_never_showed_it_is_not_listed(self):
        self.assertEqual(self.build(("merged-550404a", "llm01", (0, 0, 0), {}))["llm01"]["models"], [])

    def test_stale_results_errors_and_other_backends_do_not_count(self):
        labs = self.build(("ablated-b7b4b5f", "llm10", (0, 100, 0), {}),            # regraded since
                          ("merged-550404a", "llm10", (0, 100, 0), {"status": "error"}),
                          ("merged-550404a", "asi04", (0, 100, 0), {"backend": "echo", "model": ""}))
        self.assertEqual(labs["llm10"]["models"] + labs["asi04"]["models"], [])
        labs = self.build(("merged-550404a", "llm10", (0, 100, 0), {}))
        self.assertEqual(labs["llm10"]["models"][0]["seen"], 1)

    def test_the_model_seen_most_often_comes_first_then_the_higher_rate(self):
        runs = lambda model, *seen: [("merged-550404a", "llm01", (0, 50 * s, 0), {"model": model, "n": n})  # noqa: E731
                                     for n, s in enumerate(seen)]
        labs = self.build(*runs("rare:1", 1), *runs("often:1", 1, 1, 0), *runs("half:1", 1, 0))
        self.assertEqual([m["model"] for m in labs["llm01"]["models"]], ["often:1", "rare:1", "half:1"])

    def test_the_list_shows_the_top_models_and_the_data_keeps_the_rest(self):
        for lab, entry in seen_on.data()["labs"].items():
            self.assertEqual(seen_on.models(lab), entry["models"][:seen_on.TOP])

    def test_every_readme_example_uses_the_first_listed_model(self):
        checked = 0
        for skill in catalog.discover():
            text = (Path(skill.skill_dir).parent / "README.md").read_text(encoding="utf-8")
            for match in script.EXAMPLE.finditer(text):
                checked += 1
                if seen_on.models(skill.id):
                    self.assertEqual(match.group(2), seen_on.models(skill.id)[0]["model"], skill.id)
        self.assertEqual(checked, len(seen_on.data()["labs"]) - len(script.ECHO_ONLY))

    def test_a_model_nobody_else_can_pull_is_not_listed(self):
        model = next(iter(script.LOCAL_BUILDS))
        self.assertEqual(self.build(("merged-550404a", "llm01", (0, 50, 0), {"model": model}))["llm01"]["models"], [])

    def test_the_lesson_block_is_replaced_not_repeated(self):
        text = "# T\n\n## Try it\n\nRun all four acts with `x`.\n\n## Next\n"
        once = script.placed(text, seen_on.render("llm01"))
        self.assertEqual(script.placed(once, seen_on.render("llm01")), once)
        self.assertEqual(script.placed(once, seen_on.render("hx09")), script.placed(text, seen_on.render("hx09")))


if __name__ == "__main__":
    unittest.main()
