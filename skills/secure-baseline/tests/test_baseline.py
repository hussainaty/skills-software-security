"""Tests for baseline.py: a project with planted problems must FAIL each check by id; a clean one must pass."""
import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "scripts"))
import baseline as bl  # noqa: E402

def _force_rm(path):
    """git marks its object files read-only; on Windows rmtree must clear that bit first."""
    def onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    key = "onexc" if sys.version_info >= (3, 12) else "onerror"
    shutil.rmtree(path, **{key: onerror})


KEY = "AK" + "IA" + "Z3XQ7PLM2WRT8KVB"   # fake, built at run time


def status(report, cid):
    return {i["id"]: i["status"] for i in report.items}[cid]


class Project(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="baseline-"))
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)

    def tearDown(self):
        _force_rm(self.root)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


class Planted(Project):
    def setUp(self):
        super().setUp()
        self.write(".gitignore", "node_modules\n")
        self.write(".env", "DEBUG=1\n")
        self.write("package.json", '{"name":"x"}\n')
        self.write("requirements.txt", "flask\nrequests==2.32.3\n")
        self.write("server/settings.py", "DEBUG = True\n")
        self.write("server/config.py", f'AWS = "{KEY}"\n')
        self.write("src/lib/db.js", "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)\n")
        self.write("firestore.rules", "match /{doc=**} { allow read, write: if true; }\n")
        self.write("server/cors.js", "app.use(cors({ origin: '*', credentials: true }))\n")
        self.write("server/auth.py", 'jwt.decode(t, options={"verify_signature": False})\n')
        self.write("server/q.py", 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n')
        self.write("supabase/migrations/001.sql",
                   "create table public.notes (id int);\ncreate table profiles (id int);\n"
                   "alter table profiles enable row level security;\n")
        self.write("Dockerfile", "FROM python:3.12\nCOPY . .\nCMD python app.py\n")
        self.write(".github/workflows/ci.yml",
                   "on: pull_request_target\njobs:\n  b:\n    steps:\n"
                   "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
                   "      - uses: someone/deploy-action@v2\n")
        self.r = bl.baseline(self.root)

    def test_each_planted_problem_found(self):
        for cid in ("secrets", "gitignore-env", "lockfile-node", "debug-mode", "service-role-in-frontend",
                    "firebase-open-rules", "cors-wildcard-credentials", "jwt-unverified", "supabase-rls",
                    "ci-pr-target"):
            self.assertEqual(status(self.r, cid), "FAIL", cid)
        for cid in ("pinned-python", "sql-string-building", "docker-user", "ci-pinned-actions"):
            self.assertEqual(status(self.r, cid), "WARN", cid)

    def test_rls_names_the_table(self):
        detail = {i["id"]: i["detail"] for i in self.r.items}["supabase-rls"]
        self.assertIn("notes", detail)
        self.assertNotIn("profiles", detail)

    def test_exit_code_and_no_key_in_output(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = bl.main([str(self.root)])
        self.assertEqual(code, 1)
        self.assertNotIn(KEY, out.getvalue())


class Noise(Project):
    def test_test_files_and_missing_env_are_not_failures(self):
        self.write("tests/test_auth.py", 'jwt.decode(t, options={"verify_signature": False})\n')
        self.write("src/app.test.js", "cors({ origin: '*', credentials: true })\n")
        r = bl.baseline(self.root)
        self.assertEqual(status(r, "jwt-unverified"), "PASS")
        self.assertEqual(status(r, "cors-wildcard-credentials"), "PASS")
        self.assertEqual(status(r, "gitignore-env"), "WARN")


class ReviewFixes(Project):
    def test_gitignored_local_env_is_not_a_leak(self):
        self.write(".gitignore", ".env\n")
        self.write(".env", "SESSION_SECRET=4f9a7c2e81b64d0f9e3a5c7b1d2e8f60\nNODE_ENV=development\n")  # secret-scan: allow (fake test value)
        r = bl.baseline(self.root)
        self.assertEqual(status(r, "secrets"), "PASS")
        self.assertEqual(status(r, "gitignore-env"), "PASS")
        self.assertEqual(status(r, "debug-mode"), "PASS")

    def test_env_local_rule_does_not_ignore_env(self):
        self.write(".gitignore", ".env.local\n")
        self.write(".env", "A=1\n")
        self.assertEqual(status(bl.baseline(self.root), "gitignore-env"), "FAIL")

    def test_globstar_env_rule_counts(self):
        self.write(".gitignore", "**/.env\n")
        self.write(".env", "A=1\n")
        self.assertEqual(status(bl.baseline(self.root), "gitignore-env"), "PASS")

    def test_rls_only_for_supabase(self):
        self.write("schema.sql", "create table users (id int);\n")
        self.assertEqual(status(bl.baseline(self.root), "supabase-rls"), "SKIP")
        self.write("supabase/config.toml", "[api]\n")
        self.write("tests/fixtures/seed.sql", "create table scratch (id int);\n")
        self.write("supabase/migrations/1.sql", "create table auth_audit.log (id int);\n"
                   "create table public.ok (id int);\nalter table public.ok enable row level security;\n")
        r = bl.baseline(self.root)
        self.assertEqual(status(r, "supabase-rls"), "FAIL")   # schema.sql's users is unqualified
        detail = {i["id"]: i["detail"] for i in r.items}["supabase-rls"]
        self.assertIn("users", detail)
        self.assertNotIn("scratch", detail)
        self.assertNotIn("log", detail)

    def test_service_role_in_server_code_is_fine(self):
        self.write("app/api/admin/route.ts", "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)\n")
        self.write("src/lib/admin.server.ts", "const k = process.env.SUPABASE_SERVICE_ROLE_KEY\n")
        self.assertEqual(status(bl.baseline(self.root), "service-role-in-frontend"), "PASS")
        self.write("app/dashboard/page.tsx", "'use client'\ncreateClient(u, process.env.NEXT_PUBLIC_SERVICE_ROLE)\n")
        self.assertEqual(status(bl.baseline(self.root), "service-role-in-frontend"), "FAIL")

    def test_public_prefix_service_role_fails_anywhere(self):
        self.write("src/api/client.js", "createClient(u, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)\n")
        self.assertEqual(status(bl.baseline(self.root), "service-role-in-frontend"), "FAIL")

    def test_docs_warning_about_public_service_role_is_fine(self):
        self.write("docs/security.yml", "note: never set VITE_SUPABASE_SERVICE_ROLE_KEY\n")
        self.write("server/x.py", "# do not expose NEXT_PUBLIC_SERVICE_ROLE\n")
        self.assertEqual(status(bl.baseline(self.root), "service-role-in-frontend"), "PASS")

    def test_secrets_pass_says_history_was_scanned(self):
        self.write("a.py", "x = 1\n")
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "a"], check=True)
        r = bl.baseline(self.root)
        detail = {i["id"]: i["detail"] for i in r.items}["secrets"]
        self.assertEqual(status(r, "secrets"), "PASS")
        self.assertIn("git history scanned", detail)

    def test_docker_final_stage_decides(self):
        self.write("Dockerfile", "FROM node AS build\nUSER node\nRUN npm ci\nFROM node:20-slim\nCMD node app.js\n")
        self.assertEqual(status(bl.baseline(self.root), "docker-user"), "WARN")
        self.write("Dockerfile", "FROM node:20-slim\nUSER 0:0\n")
        self.assertEqual(status(bl.baseline(self.root), "docker-user"), "WARN")
        self.write("Dockerfile", "FROM node AS build\nFROM node:20-slim\nUSER node\n")
        self.assertEqual(status(bl.baseline(self.root), "docker-user"), "PASS")


class Clean(Project):
    def test_clean_project_passes(self):
        self.write(".gitignore", ".env\n.env.*\n!.env.example\nnode_modules\n")
        self.write(".env.example", "SUPABASE_URL=your_url\n")
        self.write("package.json", '{"name":"x"}\n')
        self.write("package-lock.json", "{}\n")
        self.write("server/settings.py", 'import os\nDEBUG = os.environ.get("DEBUG") == "1"\n')
        self.write("server/q.py", 'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))\n')
        self.write("supabase/migrations/001.sql",
                   "create table notes (id int);\nalter table notes enable row level security;\n")
        self.write("Dockerfile", "FROM python:3.12\nUSER app\n")
        r = bl.baseline(self.root)
        self.assertFalse(r.failed, [i for i in r.items if i["status"] != "PASS"])
        self.assertFalse([i for i in r.items if i["status"] == "WARN"])


class Headers(unittest.TestCase):
    def serve(self, headers):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}/"

    def test_missing_headers_and_weak_cookie(self):
        r = bl.Report()
        bl.check_url(self.serve([("Set-Cookie", "sid=1; Path=/")]), r)
        s = {i["id"]: i["status"] for i in r.items}
        self.assertEqual(s["hdr-hsts"], "FAIL")        # plain http
        self.assertEqual(s["hdr-csp"], "WARN")
        self.assertEqual(s["cookies"], "WARN")

    def test_good_headers(self):
        good = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin"),
                ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")]
        r = bl.Report()
        bl.check_url(self.serve(good), r)
        s = {i["id"]: i["status"] for i in r.items}
        for cid in ("hdr-csp", "hdr-nosniff", "hdr-referrer", "hdr-framing", "cookies"):
            self.assertEqual(s[cid], "PASS", cid)


if __name__ == "__main__":
    unittest.main()
