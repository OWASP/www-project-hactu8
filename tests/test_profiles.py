"""Phase 2: app profiles and the red and blue role tracks are honest views over the labs."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from hactu8 import catalog, cli, defenses, profiles, techniques

ROOT = Path(__file__).resolve().parents[1]


class ProfileDataTest(unittest.TestCase):
    def setUp(self):
        self.skills = catalog.discover(ROOT)

    def test_every_lab_has_known_profiles(self):
        for s in self.skills:
            with self.subTest(lab=s.id):
                self.assertTrue(s.profiles, "add hactu8.profiles to SKILL.md")
                self.assertEqual(profiles.unknown(s.profiles), [])

    def test_lab_profiles_agree_with_the_ranking(self):
        # The ranking draft and the labs' metadata must say the same; change both together.
        ranked = {r["id"]: set(r["profiles"]) for r in json.loads((ROOT / profiles.RANKING_FILE).read_text())}
        for s in self.skills:
            if s.id in ranked:
                with self.subTest(lab=s.id):
                    self.assertEqual(set(s.profiles), ranked[s.id])

    def test_score_matches_the_ranking_method(self):
        # llm01: Access 3, measured Success 4 -> likelihood 3.5; Harm 2, Spread 3 -> impact 2.5.
        self.assertEqual(profiles.ranking_scores(ROOT)["llm01"], 8.75)
        self.assertEqual([profiles.band(x) for x in (16, 12, 11.9, 9, 6, 5.9)],
                         ["critical", "critical", "high", "high", "medium", "low"])
        self.assertEqual(profiles.band(None), "")


class ProfileViewTest(unittest.TestCase):
    def setUp(self):
        self.skills = catalog.discover(ROOT)

    def test_profile_lists_exactly_its_labs_highest_risk_first(self):
        for pid in profiles.PROFILE_IDS:
            with self.subTest(profile=pid):
                view = profiles.profile_view(self.skills, pid, ROOT)
                self.assertEqual({l["id"] for l in view["labs"]}, {s.id for s in self.skills if pid in s.profiles})
                scores = [l["score"] for l in view["labs"] if l["score"] is not None]
                self.assertEqual(scores, sorted(scores, reverse=True))
                self.assertIn("draft", view["order"])

    def test_without_the_ranking_the_order_is_the_learning_path_and_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            view = profiles.profile_view(self.skills, "pay", Path(tmp))
        self.assertEqual(view["order"], "learning path")
        steps = [l["step"] for l in view["labs"]]
        self.assertEqual(steps, sorted(steps))
        self.assertTrue(all(l["score"] is None and l["band"] == "" for l in view["labs"]))

    def test_unknown_profile_and_track_are_refused(self):
        with self.assertRaises(profiles.ProfileError):
            profiles.profile_view(self.skills, "nope", ROOT)
        with self.assertRaises(profiles.ProfileError):
            profiles.track_view(self.skills, "green", "", ROOT)
        with self.assertRaises(profiles.ProfileError):
            profiles.track_view(self.skills, "red", "nope", ROOT)


class TrackTest(unittest.TestCase):
    def setUp(self):
        self.skills = catalog.discover(ROOT)

    def test_red_track_has_every_lab_once_in_family_order(self):
        view = profiles.red_track(self.skills, "", ROOT)
        ids = [l["id"] for g in view["groups"] for l in g["labs"]]
        self.assertEqual(Counter(ids), Counter(s.id for s in self.skills))
        order = list(techniques.FAMILIES)
        self.assertEqual([g["id"] for g in view["groups"]], sorted((g["id"] for g in view["groups"]), key=order.index))
        for g in view["groups"]:
            for lab in g["labs"]:
                with self.subTest(lab=lab["id"]):
                    self.assertTrue(lab["going_deeper"], "every red-track lab needs a Going deeper section")
                    self.assertTrue(any(lab["id"] in t["labs"] and t["family"] == g["id"]
                                        for t in techniques.TECHNIQUES.values()))

    def test_blue_track_lists_each_lab_under_each_of_its_controls(self):
        view = profiles.blue_track(self.skills, "", ROOT)
        pairs = Counter((l["id"], c["id"]) for g in view["groups"] for c in g["controls"] for l in c["labs"])
        self.assertEqual(pairs, Counter((s.id, p) for s in self.skills for p in s.protections))
        kinds = [g["id"] for g in view["groups"]]
        self.assertEqual(kinds, [k for k in profiles.KIND_ORDER if k in kinds])
        for g in view["groups"]:
            for c in g["controls"]:
                self.assertEqual(defenses.KIND[c["id"]], g["id"])

    def test_a_profile_narrows_both_tracks(self):
        for pid in profiles.PROFILE_IDS:
            allowed = {s.id for s in self.skills if pid in s.profiles}
            red = profiles.red_track(self.skills, pid, ROOT)
            blue = profiles.blue_track(self.skills, pid, ROOT)
            with self.subTest(profile=pid):
                self.assertEqual({l["id"] for g in red["groups"] for l in g["labs"]}, allowed)
                self.assertEqual({l["id"] for g in blue["groups"] for c in g["controls"] for l in c["labs"]}, allowed)


class GuidePagesTest(unittest.TestCase):
    def test_guide_pages_are_up_to_date(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("profile_pages", ROOT / "scripts" / "profile_pages.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for rel, text in mod.pages(ROOT).items():
            with self.subTest(page=rel.as_posix()):
                self.assertEqual((ROOT / rel).read_text(encoding="utf-8"), text,
                                 "run python3 scripts/profile_pages.py")
        summary = (ROOT / "docs" / "guide" / "SUMMARY.md").read_text(encoding="utf-8")
        for rel in mod.pages(ROOT):
            self.assertIn(rel.relative_to(Path("docs") / "guide").as_posix(), summary)


class CliTest(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_overview_profile_and_tracks(self):
        code, out, _ = self.run_cli("profiles")
        self.assertEqual(code, 0)
        self.assertIn("Run with the wolves", out)
        self.assertIn("Protect the lamb", out)
        code, out, _ = self.run_cli("profiles", "pay", "--track", "blue")
        self.assertEqual(code, 0)
        self.assertIn("pays or approves money", out)
        code, out, _ = self.run_cli("profiles", "docs", "--track", "red", "--json")
        self.assertEqual(json.loads(out)["profile"], "docs")

    def test_unknown_profile_exits_2(self):
        code, _, err = self.run_cli("profiles", "nope")
        self.assertEqual(code, 2)
        self.assertIn("unknown profile", err)


try:
    from fastapi.testclient import TestClient
except ImportError:  # optional API dependencies
    TestClient = None


@unittest.skipIf(TestClient is None, "API optional dependencies not installed")
class ApiTest(unittest.TestCase):
    def setUp(self):
        from hactu8.api import create_app
        self.client = TestClient(create_app(ROOT), base_url="https://127.0.0.1:8000")

    def test_endpoints(self):
        r = self.client.get("/api/profiles")
        self.assertEqual(r.status_code, 200)
        self.assertEqual([p["id"] for p in r.json()["profiles"]], list(profiles.PROFILE_IDS))
        self.assertEqual(self.client.get("/api/profiles/pay").json()["id"], "pay")
        self.assertEqual(self.client.get("/api/profiles/nope").status_code, 404)
        r = self.client.get("/api/tracks/blue", params={"profile": "pay"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["name"], "Protect the lamb")
        self.assertEqual(self.client.get("/api/tracks/green").status_code, 404)
        self.assertEqual(self.client.get("/api/tracks/red", params={"profile": "nope"}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
