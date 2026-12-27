import contextlib
import csv
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import asvs_review as v


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = v.main([str(a) for a in argv])
        except SystemExit as e:
            code = e.code
    return code, out.getvalue() + err.getvalue()


class Data(unittest.TestCase):
    def test_counts_of_the_standard(self):
        self.assertEqual([len(v.requirements(n)) for n in (1, 2, 3)], [70, 253, 345])

    def test_list_filters(self):
        self.assertIn("1 of 70", run("list", "--level", 1, "--chapter", "v1.2.4")[1])
        code, out = run("list", "--level", 1, "--chapter", "V1")
        self.assertEqual(code, 0)
        self.assertNotIn("V10.", out)                  # V1 is not a prefix match for V10
        self.assertIn("SQL", run("list", "--level", 1, "--search", "sql")[1])


    def test_whole_list_prints_on_an_old_windows_code_page(self):
        for page in ("cp1252", "cp1256"):
            r = subprocess.run([sys.executable, v.__file__, "list", "--level", "3"], capture_output=True, env={**os.environ, "PYTHONIOENCODING": page})
            self.assertEqual(r.returncode, 0)
            self.assertIn(b"345 of 345", r.stdout)


class Review(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.root = self.dir / "app"
        self.root.mkdir()
        (self.root / "db.py").write_text("import x\n\ncur.execute(q, (a,))\n", encoding="utf-8")
        (self.dir / "outside.txt").write_text("x\n", encoding="utf-8")
        self.csv = self.dir / "review.csv"
        self.assertEqual(run("start", "--level", 1, "--out", self.csv, "--skip", "V10=no OAuth")[0], 0)

    def edit(self, change):
        with self.csv.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        rows = change(rows) or rows
        with self.csv.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    def check(self, *extra):
        return run("check", self.csv, "--level", 1, "--root", self.root, *extra)

    def fill(self, evidence="db.py:3"):
        def go(rows):
            for r in rows:
                if r["status"] != "na":
                    r.update(status="pass", evidence=evidence)
        self.edit(go)

    def test_where_one_piece_of_evidence_ends(self):
        (self.root / "my dir").mkdir()
        for name in ("Dockerfile", ".env", "my dir/x.py"):
            (self.root / name).write_text("a\nb\n", encoding="utf-8")
        for good in ("db.py:3; Dockerfile:2", "db.py:3; .env:1", "db.py:3; my dir/x.py:1", "seen: sent a wrong password; Dockerfile:2",
                     "seen: started it without a cookie; localhost:8080", "seen: opened the page by address; http://127.0.0.1:8080", "db.py:3; seen: got 401 back",
                     "seen: login refused; status:401; no cookie set", "seen: sent a wrong password; my dir/x.py:1"):
            self.fill(good)
            self.assertEqual(self.check()[0], 0, good)
        for bad in ("db.py:3; Dockerfile:9", "db.py:3; gone:1", "seen: sent a wrong password; gone.py:1", "db.py:3; looked fine",
                    "seen: sent a wrong password; my dir/x.py:9", "seen: sent a wrong password; my dir/gone.py:1"):
            self.fill(bad)
            self.assertEqual(self.check()[0], 1, bad)

    def test_a_new_review_is_not_a_pass(self):
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("0 mistakes", out)
        self.assertRegex(out, r"0 pass, 0 fail, \d+ na, \d+ not-checked")

    def test_complete_review(self):
        self.fill()
        self.assertEqual(self.check()[0], 0)
        self.edit(lambda rows: rows[0].update(status="Pass"))
        self.assertEqual(self.check()[0], 0)
        self.fill("db.py:1-3; seen: ran the login page and got 401")
        self.assertEqual(self.check()[0], 0)
        for good in ("seen: sent a request without a cookie; got 401 back; db.py:3", "seen: started it without a cookie; opened localhost:8080"):
            self.fill(good)
            self.assertEqual(self.check()[0], 0, good)

    def test_report_never_replaces_the_review(self):
        before = self.csv.read_bytes()
        self.assertEqual(self.check("--md", self.csv)[0], 2)
        self.assertEqual(self.csv.read_bytes(), before)

    def test_evidence_must_exist(self):
        for bad in ("", "looks fine", "gone.py:1", "db.py:99", "db.py:2", "db.py:0", "db.py:3-1", "../outside.txt:1", "seen: ok", "seen: sent a request and got 401; gone.py:1", "db.py:3; looks fine"):
            self.fill(bad)
            code, out = self.check()
            self.assertEqual(code, 1, bad)
            self.assertNotIn(" 0 mistakes", out, bad)

    def test_ids(self):
        self.fill()
        self.edit(lambda rows: rows[1:] + [rows[5]] + [dict(rows[6], id="V99.1.1")])
        _, out = self.check()
        for text in ("missing from the review", "listed 2 times", "V99.1.1: not a requirement in this scope"):
            self.assertIn(text, out)

    def test_status_and_notes(self):
        self.fill()

        def spoil(rows):
            rows[0]["status"] = "ok"
            rows[1].update(status="fail", note="")
            rows[2].update(status="na", note="")
            rows[3].update(status="fail", note="query built with +")
        self.edit(spoil)
        code, out = self.check("--md", self.dir / "r.md")
        self.assertEqual(code, 1)
        self.assertIn("status 'ok'", out)
        self.assertIn("fail needs a note", out)
        self.assertIn("na needs a note", out)
        md = (self.dir / "r.md").read_text(encoding="utf-8")
        self.assertIn("query built with +", md)
        self.assertIn("not finished", md)
        self.assertIn("CC BY-SA 4.0", md)

    def test_only_some_sections(self):
        part = self.dir / "part.csv"
        code, out = run("start", "--level", 1, "--out", part, "--only", "v1.2, V6.2")
        self.assertEqual(code, 0)
        self.assertIn("13 requirements", out)
        self.assertIn("13 not-checked; 0 mistakes", run("check", part, "--level", 1, "--root", self.root, "--only", "V1.2 V6.2", "--md", self.dir / "p.md")[1])
        self.assertIn("only V1.2 V6.2", (self.dir / "p.md").read_text(encoding="utf-8"))
        self.assertIn("57 mistakes", run("check", part, "--level", 1, "--root", self.root)[1])
        self.assertEqual(run("start", "--level", 1, "--out", self.dir / "x.csv", "--only", "V1.2 V77")[0], 2)

    def test_usage_errors(self):
        self.assertEqual(run("start", "--level", 1, "--out", self.csv)[0], 2)              # never overwrites
        for skip in ("V17", "V99=x", "V17="):
            self.assertEqual(run("start", "--level", 1, "--out", self.dir / "n.csv", "--skip", skip)[0], 2)
        self.assertEqual(run("check", self.dir / "none.csv", "--level", 1, "--root", self.root)[0], 2)
        self.assertEqual(run("check", self.csv, "--level", 1, "--root", self.dir / "none")[0], 2)


if __name__ == "__main__":
    unittest.main()
