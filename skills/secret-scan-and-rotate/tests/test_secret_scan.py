"""Tests for secret_scan.py. Fake keys are built at run time so this file holds no key-shaped string."""
import base64
import contextlib
import io
import json
import random
import os
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import secret_scan as ss  # noqa: E402

def _force_rm(path):
    """git marks its object files read-only; on Windows rmtree must clear that bit first."""
    def onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    key = "onexc" if sys.version_info >= (3, 12) else "onerror"
    shutil.rmtree(path, **{key: onerror})


rnd = random.Random(7)


def rand(n, chars=string.ascii_letters + string.digits):
    return "".join(rnd.choice(chars) for _ in range(n))


AWS = "AK" + "IA" + rand(16, string.ascii_uppercase + string.digits)
GH = "gh" + "p_" + rand(36)
STRIPE = "sk" + "_live_" + rand(24)
GENERIC = rand(28)


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secscan-"))

    def tearDown(self):
        _force_rm(self.root)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def run_cli(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ss.main([str(self.root), *extra])
        return code, out.getvalue()


class Planted(Base):
    def test_finds_each_planted_key(self):
        self.write("config.py", f'AWS_KEY = "{AWS}"\n')
        self.write("deploy/ci.yml", f"token: {GH}\n")
        self.write("billing.js", f"const stripe = '{STRIPE}';\n")
        self.write("app/settings.ini", f"api_secret = {GENERIC}\n")
        rules = {f["rule"] for f in ss.scan(self.root, history=False)}
        self.assertTrue({"aws-access-key-id", "github-token", "stripe-live-key",
                         "high-entropy-assignment"} <= rules, rules)

    def test_env_file_is_flagged_but_example_is_not(self):
        self.write(".env", "DEBUG=1\n")
        self.write(".env.example", "API_KEY=your_api_key_here\n")
        files = [f["file"] for f in ss.scan(self.root, history=False)]
        self.assertEqual(files, [".env"])

    def test_values_are_masked_in_output_and_json(self):
        self.write("config.py", f'AWS_KEY = "{AWS}"\n')
        out_json = self.root.parent / (self.root.name + ".json")
        try:
            code, text = self.run_cli("--json", str(out_json), "--no-history")
            self.assertEqual(code, 1)
            self.assertNotIn(AWS, text)
            self.assertNotIn(AWS, out_json.read_text(encoding="utf-8"))
            self.assertIn(AWS[:4] + "********", text)
        finally:
            out_json.unlink(missing_ok=True)

    def test_secret_only_in_git_history(self):
        git(self.root, "init", "-q")
        self.write("settings.py", f'GITHUB_TOKEN = "{GH}"\n')
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        self.write("settings.py", 'GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n')
        git(self.root, "commit", "-qam", "remove")
        found = ss.scan(self.root)
        hist = [f for f in found if f["where"] == "history"]
        self.assertEqual(len(hist), 1)
        self.assertFalse(hist[0]["still_in_files"])
        self.assertFalse([f for f in found if f["where"] == "files"])
        code, text = self.run_cli()
        self.assertIn("(history only)", text)
        self.assertNotIn(GH, text)


class ReviewFixes(Base):
    def test_quoted_key_names_in_json(self):
        self.write("config.json", '{"api_secret": "%s"}\n' % GENERIC)
        self.assertEqual([f["rule"] for f in ss.scan(self.root, history=False)], ["high-entropy-assignment"])

    def test_anthropic_key_reported_once(self):
        key = "sk-" + "ant-api03-" + rand(40)
        self.write("a.env.py", f'ANTHROPIC_API_KEY = "{key}"\n')
        self.assertEqual([f["rule"] for f in ss.scan(self.root, history=False)], ["anthropic-key"])

    def test_non_ascii_path_in_history(self):
        git(self.root, "init", "-q")
        self.write("docs/configuración.py", f'TOKEN = "{GH}"\n')
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        (self.root / "docs" / "configuración.py").unlink()
        git(self.root, "commit", "-qam", "remove")
        hist = [f for f in ss.scan(self.root) if f["where"] == "history"]
        self.assertEqual([f["file"] for f in hist], ["docs/configuración.py"])

    def test_subfolder_of_a_repo_scans_its_history(self):
        git(self.root, "init", "-q")
        self.write("packages/api/keys.py", f'K = "{AWS}"\n')
        self.write("packages/web/ok.js", "x = 1\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        (self.root / "packages/api/keys.py").write_text("K = None\n", encoding="utf-8")
        git(self.root, "commit", "-qam", "remove")
        api = [f for f in ss.scan(self.root / "packages/api") if f["where"] == "history"]
        web = [f for f in ss.scan(self.root / "packages/web") if f["where"] == "history"]
        self.assertEqual(len(api), 1)
        self.assertEqual(web, [])

    def test_gitignored_env_is_info_not_failure(self):
        git(self.root, "init", "-q")
        self.write(".gitignore", ".env\n")
        self.write(".env", f"SESSION_SECRET={GENERIC}\n")
        found = ss.scan(self.root)
        self.assertTrue(found and all(f["local_only"] for f in found))
        code, text = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("info:", text)

    def test_tracked_env_in_history_is_flagged(self):
        git(self.root, "init", "-q")
        self.write(".env", "DEBUG=1\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "oops")
        git(self.root, "rm", "-q", "--cached", ".env"); self.write(".gitignore", ".env\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "untrack")
        hist = [f for f in ss.scan(self.root) if f["where"] == "history"]
        self.assertEqual([(f["rule"], f["file"]) for f in hist], [("sensitive-file", ".env")])

    def test_committed_env_still_present_is_not_history_only(self):
        git(self.root, "init", "-q")
        self.write(".env", "DEBUG=1\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "oops")
        hist = [f for f in ss.scan(self.root) if f["where"] == "history"]
        self.assertTrue(hist[0]["still_in_files"])

    def test_git_quoted_paths_are_decoded(self):
        self.assertEqual(ss.unquote_git_path('"b/a\\tb.py"'), "b/a\tb.py")
        self.assertEqual(ss.unquote_git_path('"b/say \\"hi\\".py"'), 'b/say "hi".py')
        self.assertEqual(ss.unquote_git_path('"b/caf\\303\\251.py"'), "b/café.py")
        self.assertEqual(ss.unquote_git_path("b/plain.py"), "b/plain.py")

    def test_short_password_fully_masked(self):
        pw = "Hunter2024x"
        self.write("db.txt", f"postgres://app:{pw}@db/prod\n")
        f = ss.scan(self.root, history=False)[0]
        self.assertEqual(f["rule"], "url-with-password")
        self.assertNotIn("Hunt", f["masked"])


def fake_jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return enc({"alg": "HS256", "typ": "JWT"}) + "." + enc({"iss": "supabase", "ref": rand(20), "role": role}) + "." + rand(43)


class AdvisorFixes(Base):
    def test_supabase_anon_key_is_not_a_leak(self):
        self.write("src/supabase.js", f'createClient(url, "{fake_jwt("anon")}")\n')
        self.assertEqual(ss.scan(self.root, history=False), [])

    def test_supabase_service_role_jwt_is_named(self):
        self.write("server/admin.js", f'const k = "{fake_jwt("service_role")}"\n')
        self.assertEqual([f["rule"] for f in ss.scan(self.root, history=False)], ["supabase-service-role-jwt"])

    def test_new_supabase_keys(self):
        self.write("a.js", 'const pub = "sb_' + 'publishable_' + rand(30) + '"\nconst sec = "sb_' + 'secret_' + rand(30) + '"\n')
        self.assertEqual([f["rule"] for f in ss.scan(self.root, history=False)], ["supabase-secret-key"])

    def test_allowed_line_also_clears_its_history_copy(self):
        git(self.root, "init", "-q")
        self.write("fixture.py", f'K = "{AWS}"\n')
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        self.write("fixture.py", f'K = "{AWS}"  # secret-scan: allow (documented fake)\n')
        git(self.root, "commit", "-qam", "allow")
        self.assertEqual(ss.scan(self.root), [])
        self.assertEqual(self.run_cli()[0], 0)

    def test_history_failure_is_not_reported_clean(self):
        git(self.root, "init", "-q")
        self.write("a.py", "x = 1\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        (self.root / ".git" / "HEAD").write_text("garbage\n", encoding="utf-8")
        code, text = self.run_cli()
        self.assertEqual(code, 3, text)
        self.assertIn("history NOT scanned", text)
        self.assertNotIn("clean: no leaked", text)

    def test_shallow_clone_is_flagged(self):
        src = self.root / "src"
        src.mkdir()
        git(src, "init", "-q")
        for i in range(3):
            (src / "f.txt").write_text(str(i), encoding="utf-8")
            git(src, "add", "-A"); git(src, "commit", "-qm", f"c{i}")
        dst = self.root / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", src.resolve().as_uri(), str(dst)], check=True, capture_output=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ss.main([str(dst)])
        self.assertEqual(code, 3, out.getvalue())
        self.assertIn("SHALLOW", out.getvalue())

    def test_template_passwords_are_placeholders(self):
        self.write("cfg.py", 'A = f"postgres://admin:{DB_PASSWORD}@db:5432/app"\nB = "mysql://u:%(pw)s@h/db"\n')
        self.assertEqual([f for f in ss.scan(self.root, history=False)], [])

    def test_fresh_repo_without_commits_is_clean(self):
        git(self.root, "init", "-q")
        self.write("a.py", "x = 1\n")
        code, text = self.run_cli()
        self.assertEqual(code, 0, text)

    def test_allow_does_not_hide_other_files_history(self):
        git(self.root, "init", "-q")
        self.write("real.py", f'K = "{AWS}"\n')
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "leak")
        (self.root / "real.py").unlink()
        self.write("fixture.py", f'K = "{AWS}"  # secret-scan: allow (fake)\n')
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "move")
        hist = [f for f in ss.scan(self.root) if f["where"] == "history"]
        self.assertEqual([f["file"] for f in hist], ["real.py"])

    def test_json_is_still_a_list(self):
        self.write("config.py", f'AWS_KEY = "{AWS}"\n')
        out_json = self.root.parent / (self.root.name + "-list.json")
        try:
            self.run_cli("--json", str(out_json), "--no-history")
            self.assertIsInstance(json.loads(out_json.read_text(encoding="utf-8")), list)
        finally:
            out_json.unlink(missing_ok=True)

    def test_status_reports_commit_count(self):
        git(self.root, "init", "-q")
        self.write("a.py", "x = 1\n")
        git(self.root, "add", "-A"); git(self.root, "commit", "-qm", "add")
        status = {}
        ss.scan(self.root, status=status)
        self.assertEqual((status["scanned"], status["commits"]), (True, 1))


class Clean(Base):
    def test_clean_project(self):
        self.write("app.py", 'import os\nKEY = os.environ["API_KEY"]\npassword = input()\n')
        self.write("README.md", "Set API_KEY=xxxxxxxxxxxxxxxx in your environment.\n")
        self.write("docs/example.yml", "token: <your_token>\nsecret: ${SECRET}\n")
        code, text = self.run_cli()
        self.assertEqual(code, 0, text)

    def test_allow_comment(self):
        self.write("test_keys.py", f'K = "{AWS}"  # secret-scan: allow (documented test key)\n')
        self.assertEqual(ss.scan(self.root, history=False), [])

    def test_low_entropy_assignment_ignored(self):
        self.write("a.cfg", "password = aaaaaaaaaaaaaaaaaaaa\n")
        self.assertEqual(ss.scan(self.root, history=False), [])

    def test_a_password_that_starts_with_a_brace_is_found(self):
        def found(value):
            (self.root / "db.py").write_text(f'u = "postgres://admin:{value}@db/app"\n', encoding="utf-8")
            return [f for f in ss.scan(self.root, history=False)]
        self.assertTrue(found("{" + "Zq7" + rand(9)))
        self.assertTrue(found("{ab}" + "Zq7" + rand(9)))
        self.assertTrue(found("{ab}SuperSecretPassWordHere"))
        self.assertTrue(found("Winter{x}Longpassword"))
        for template in ("{password}", "{cfg.password}", "{{db_password}}", "{first}{second}", "{pw}_{env}", "{pw}-x", "{prefix}-production", "{quote(pw)}"):
            self.assertEqual(found(template), [], template)

    def test_bad_folder(self):
        self.assertEqual(ss.main([str(self.root / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
