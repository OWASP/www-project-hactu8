"""python3 docs/video/tools/test_youtube_tracker.py"""
import tempfile
import unittest
from pathlib import Path

from youtube_check import CHECK_COLS, PEOPLE_COLS, CheckFailed, next_step, read_tracker, write_tracker

A = "https://youtu.be/aaaaaaaaaaa"


def row(file="a.mp4", version="Story Mode", **k):
    return {**dict.fromkeys(CHECK_COLS, ""), "version": version, "file": file, "verdict": "OK", "youtube": A,
            "build_id": "b-1", **k}


class Tracker(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / "t.csv"

    def refresh(self, *new, full=True):
        write_tracker(self.path, list(new), full)
        return {(r["version"], r["file"]): r for r in read_tracker(self.path)[1]}

    def type_in(self, **k):
        """Someone fills in cells of the first row, adding a column where there is none."""
        import csv
        cols, rows = read_tracker(self.path)
        rows[0].update(k)
        with self.path.open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, cols + [c for c in k if c not in cols], restval="")
            w.writeheader()
            w.writerows(rows)

    def test_new_rows_are_to_do_and_versions_are_apart(self):
        got = self.refresh(row(), row(version="Lab Mode"))
        self.assertEqual([(r["review"], r["upload"]) for r in got.values()], [("to review", "to upload")] * 2)

    def test_refresh_keeps_everything_typed(self):
        self.refresh(row())
        typed = {"review": "Reviewed", "reviewed_on": "12/29/26", "review_notes": 'two\nlines, "quoted"',
                 "upload": "uploaded", "uploaded_on": "Dec 30", "upload_notes": "Zoë", "priority": "high"}
        self.type_in(**typed)
        got = self.refresh(row(verdict="DETAILS", reasons="tags: x"), row("b.mp4"))[("Story Mode", "a.mp4")]
        self.assertEqual({k: got[k] for k in typed}, typed)
        self.assertEqual((got["verdict"], got["reasons"]), ("DETAILS", "tags: x"))

    def test_a_rebuild_reopens_both_sides(self):
        self.refresh(row())
        self.type_in(review="reviewed", upload="uploaded", review_notes="keep")
        got = self.refresh(row(build_id="b-2"))[("Story Mode", "a.mp4")]
        self.assertEqual((got["review"], got["upload"], got["review_notes"]), ("review again", "upload again", "keep"))

    def test_a_rebuild_leaves_other_values(self):
        self.refresh(row())
        self.type_in(review="needs changes")
        got = self.refresh(row(build_id="b-2"))[("Story Mode", "a.mp4")]
        self.assertEqual((got["review"], got["upload"]), ("needs changes", "to upload"))

    def test_next_step(self):
        for review, upload, verdict, want in (
            ("to review", "to upload", "REPLACE", "reviewer: review"),
            ("review again", "uploaded", "OK", "reviewer: review"),
            ("needs changes", "to upload", "OK", "rebuild: the reviewer asked for changes"),
            ("Reviewed ", "to upload", "NOT PUBLIC", "uploader: upload"),
            ("reviewed", "uploaded", "NOT PUBLIC", "make public when agreed"),
            ("reviewed", "uploaded", "REPLACE", "uploader: upload the new file"),
            ("reviewed", "", "DETAILS", "uploader: fix details"),
            ("reviewed", "", "OK", "done"),
        ):
            self.assertEqual(next_step({"review": review, "upload": upload, "verdict": verdict}), want)

    def test_typed_link_is_kept_and_going_public_is_no_change(self):
        self.refresh(row(youtube="", verdict="NOT PUBLIC"))
        self.type_in(youtube="https://www.youtube.com/watch?v=aaaaaaaaaaa&t=3", review="reviewed")
        got = self.refresh(row(youtube="", verdict="NOT PUBLIC"))[("Story Mode", "a.mp4")]
        self.assertIn("aaaaaaaaaaa", got["youtube"])
        got = self.refresh(row())[("Story Mode", "a.mp4")]
        self.assertEqual((got["youtube"], got["review"]), (A, "reviewed"))

    def test_missing_videos_keep_their_row(self):
        self.refresh(row(), row("b.mp4"))
        self.type_in(review_notes="keep")
        self.assertEqual(self.refresh(row("b.mp4"), full=False)[("Story Mode", "a.mp4")]["verdict"], "OK")
        got = self.refresh(row("b.mp4"))[("Story Mode", "a.mp4")]
        self.assertEqual((got["verdict"], got["review_notes"]), ("REMOVED", "keep"))

    def test_old_version_names_are_the_same_videos(self):
        self.refresh(row(version="Whimsical"))
        self.type_in(version="Whimsical", review_notes="keep")
        got = self.refresh(row())
        self.assertEqual({k: r["review_notes"] for k, r in got.items()}, {("Story Mode", "a.mp4"): "keep"})

    def test_a_file_it_cannot_trust_is_left_alone(self):
        head = ",".join(CHECK_COLS + PEOPLE_COLS)
        line = ",OK,Story Mode,a.mp4" + "," * 12
        for bad in (b"file;notes\na;b\n", (head + "\n" + line + "caf\xe9\n").encode("cp1252"),
                    f"{head}\n{line}\n{line}\n".encode(), f"{head}\n{line},extra\n".encode(), b""):
            with self.subTest(bad[-20:]):
                self.path.write_bytes(bad)
                with self.assertRaises(CheckFailed):
                    write_tracker(self.path, [row()], True)
                self.assertEqual(self.path.read_bytes(), bad)


if __name__ == "__main__":
    unittest.main()
