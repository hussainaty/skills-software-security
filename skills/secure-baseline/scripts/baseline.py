#!/usr/bin/env python3
"""Security baseline for a small project: each check is PASS / FAIL / WARN / SKIP with an id.

    python baseline.py <project-dir> [--url https://your-site] [--json out.json] [--online]

--url    also checks the live site's security headers and cookies (one GET, to the user's own site)
--online also runs `npm audit` / `pip-audit` when they are installed (they contact their advisory DBs)

Exit 0 = no FAIL, 1 = at least one FAIL, 2 = usage error. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "coverage"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".rb", ".php", ".go",
            ".java", ".cs", ".sql", ".rules", ".json", ".yml", ".yaml", ".toml", ".env", ".html"}
TEST_PATHS = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|testdata|examples?)/|(^|/)(test_[^/]*|[^/]*_test\.\w+|[^/]*\.(test|spec)\.\w+)$", re.I)
SERVER_PATHS = re.compile(r"(^|/)(api|server|functions|supabase/functions|backend|actions)/|\.server\.\w+$|(^|/)(route|middleware)\.(t|j)sx?$", re.I)
FRONTEND_DIRS = re.compile(r"(^|/)(src|app|pages|components|public|static|frontend|client|web)/")


class Report:
    def __init__(self):
        self.items = []

    def add(self, cid, status, detail):
        self.items.append({"id": cid, "status": status, "detail": detail})

    @property
    def failed(self):
        return any(i["status"] == "FAIL" for i in self.items)


def files(root: Path):
    for dirpath, dirs, fns in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in fns:
            p = Path(dirpath, fn)
            if p.suffix.lower() in CODE_EXT and not fn.startswith(".env") or fn in {"Dockerfile", ".gitignore"}:
                try:
                    if p.stat().st_size < 1_000_000:
                        yield p.relative_to(root).as_posix(), p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass


def grep(texts, rx, path_rx=None, skip_rx=None):
    hits = []
    for rel, text in texts:
        if TEST_PATHS.search(rel):          # planted examples in tests are not findings
            continue
        if (path_rx and not path_rx.search(rel)) or (skip_rx and skip_rx.search(rel)):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                hits.append(f"{rel}:{i}")
    return hits


def check_secrets(root: Path, r: Report):
    here = Path(__file__).resolve().parent
    for cand in (here.parent.parent / "secret-scan-and-rotate" / "scripts", here):
        if (cand / "secret_scan.py").is_file():
            sys.path.insert(0, str(cand))
            import secret_scan  # noqa: E402
            status: dict = {}
            found = secret_scan.scan(root, history=True, status=status)
            local = [f for f in found if f.get("local_only")]
            found = [f for f in found if not f.get("local_only")]
            note = f" ({len(local)} more in git-ignored local files, not leaked)" if local else ""
            hist = ("git history scanned" if status.get("scanned") and not status.get("shallow")
                    else "SHALLOW clone: older history not scanned (CI: fetch-depth: 0)" if status.get("shallow")
                    else f"git history NOT scanned: {status.get('reason')}")
            if found:
                where = sorted({f["file"] + (" (history)" if f["where"] == "history" else "") for f in found})
                r.add("secrets", "FAIL", f"{len(found)} leaked secret(s): {', '.join(where[:8])}; rotate them (secret-scan-and-rotate){note}")
            elif status.get("scanned") and not status.get("shallow") or status.get("not_git"):
                r.add("secrets", "PASS", f"no secrets in files; {hist if not status.get('not_git') else 'not a git repo'}" + note)
            else:
                r.add("secrets", "WARN", f"no secrets in files, but {hist}" + note)
            return
    r.add("secrets", "SKIP", "secret-scan-and-rotate skill not installed next to this one")


def in_git(root: Path) -> bool:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                              capture_output=True, text=True).stdout.strip() == "true"
    except OSError:
        return False


def git_ignores(root: Path, rel: str) -> bool:
    """Ask git itself, so every .gitignore form (**/.env, .env*, nested files) is understood."""
    return subprocess.run(["git", "-C", str(root), "check-ignore", "-q", "--no-index", rel],
                          capture_output=True).returncode == 0


def check_gitignore(root: Path, r: Report):
    if not in_git(root):
        r.add("gitignore-env", "SKIP", "not a git repository")
        return
    if git_ignores(root, ".env"):
        r.add("gitignore-env", "PASS", ".env is ignored")
        return
    env_files = [p.relative_to(root).as_posix() for p in root.rglob(".env*")
                 if p.is_file() and not set(p.relative_to(root).parts) & SKIP_DIRS
                 and not re.search(r"\.(example|sample|template|dist)$", p.name)
                 and not git_ignores(root, p.relative_to(root).as_posix())]
    if env_files:
        r.add("gitignore-env", "FAIL", f".env file(s) not ignored, one `git add -A` from being committed: {', '.join(env_files[:5])}")
    else:
        r.add("gitignore-env", "WARN", "no .env yet; add `.env` and `.env.*` (with `!.env.example`) to .gitignore before there is one")


def check_lockfile(root: Path, r: Report):
    if (root / "package.json").is_file():
        locks = [n for n in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock") if (root / n).is_file()]
        r.add("lockfile-node", "PASS" if locks else "FAIL",
              f"lockfile: {locks[0]}" if locks else "no lockfile: installs are not reproducible and can pull a hijacked version")
    req = root / "requirements.txt"
    if req.is_file():
        lines = [l.strip() for l in req.read_text(encoding="utf-8", errors="replace").splitlines()
                 if l.strip() and not l.startswith(("#", "-"))]
        loose = [l for l in lines if "==" not in l and "@" not in l and "<" not in l]
        r.add("pinned-python", "WARN" if loose else "PASS",
              f"{len(loose)} unpinned requirement(s), e.g. {loose[0]}" if loose else "requirements pinned")


PATTERNS = [
    ("debug-mode", "FAIL", re.compile(r"^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|NODE_ENV\s*=\s*['\"]?development"),
     None, "debug mode on in committed code: stack traces and debug consoles leak to visitors"),
    ("service-role-in-frontend", "FAIL", re.compile(r"service_role|SUPABASE_SERVICE_ROLE|serviceRoleKey", re.I),
     FRONTEND_DIRS, "Supabase service_role key referenced in frontend code: it bypasses row-level security; keep it server-side only"),
    ("firebase-open-rules", "FAIL", re.compile(r"allow\s+read\s*,\s*write\s*:\s*if\s+true|allow\s+(read|write)\s*:\s*if\s+true"),
     None, "Firebase rules allow anyone to read/write"),
    ("cors-wildcard-credentials", "FAIL", re.compile(r"origin\s*:\s*['\"]\*['\"].*credentials\s*:\s*true|credentials\s*:\s*true.*origin\s*:\s*['\"]\*", re.I),
     None, "CORS allows any origin with credentials"),
    ("jwt-unverified", "FAIL", re.compile(r"verify_signature['\"]?\s*:\s*False|algorithms\s*=\s*\[\s*['\"]none['\"]|ignoreExpiration\s*:\s*true", re.I),
     None, "JWT signature or expiry checks disabled"),
    ("tls-verify-off", "WARN", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true"),
     None, "TLS certificate checks turned off"),
    ("sql-string-building", "WARN", re.compile(r"(execute|query)\s*\(\s*f?['\"`][^'\"`]*(SELECT|INSERT|UPDATE|DELETE)[^'\"`]*(\{|\$\{|['\"`]\s*\+)", re.I),
     None, "SQL built from strings: use parameters"),
]


PUBLIC_SERVICE_ROLE = re.compile(r"\b(VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_)\w*SERVICE_ROLE")
CODE_ONLY = re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|html)$|(^|/)\.env", re.I)   # not docs or config prose


def check_patterns(texts, r: Report):
    for cid, sev, rx, path_rx, msg in PATTERNS:
        hits = grep(texts, rx, path_rx, SERVER_PATHS if cid == "service-role-in-frontend" else None)
        if cid == "service-role-in-frontend":   # a public env prefix ships the value to browsers from any folder
            hits = sorted(set(hits) | set(grep(texts, PUBLIC_SERVICE_ROLE, CODE_ONLY)))
        r.add(cid, sev if hits else "PASS", f"{msg}: {', '.join(hits[:6])}" if hits else "none found")


def check_rls(texts, r: Report):
    uses_supabase = any(rel.startswith("supabase/") or (rel.endswith("package.json") and "@supabase/" in t)
                        or (rel.endswith(".toml") and "[supabase" in t.lower()) for rel, t in texts)
    sql = [(rel, t) for rel, t in texts if rel.endswith(".sql") and not TEST_PATHS.search(rel)]
    if not uses_supabase or not sql:
        r.add("supabase-rls", "SKIP", "not a Supabase project" if not uses_supabase else "no SQL migrations")
        return
    def exposed(name):   # only the API-exposed schema matters: public, or no schema given
        parts = name.replace('"', "").lower().split(".")
        return parts[-1] if len(parts) == 1 or parts[0] == "public" else None
    created = {exposed(m.group(1)) for _, t in sql
               for m in re.finditer(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", t)} - {None}
    enabled = {m.group(1).split(".")[-1].strip('"').lower() for _, t in sql
               for m in re.finditer(r"(?i)alter\s+table\s+(?:only\s+)?([\w.\"]+)\s+enable\s+row\s+level\s+security", t)}
    missing = sorted(created - enabled)
    r.add("supabase-rls", "FAIL" if missing else "PASS",
          f"tables without row-level security: {', '.join(missing)}" if missing else f"RLS on all {len(created)} table(s)")


def check_docker(root: Path, r: Report):
    dfs = [p for p in root.rglob("Dockerfile") if not set(p.relative_to(root).parts) & SKIP_DIRS]
    if not dfs:
        r.add("docker-user", "SKIP", "no Dockerfile")
        return
    def runs_as_root(text):
        last = re.split(r"(?mi)^\s*FROM\s", text)[-1]          # only the final stage ships
        users = re.findall(r"(?mi)^\s*USER\s+(\S+)", last)
        return not users or re.fullmatch(r"(root|0)(:\S*)?", users[-1], re.I) is not None
    root_run = [p.relative_to(root).as_posix() for p in dfs
                if runs_as_root(p.read_text(encoding="utf-8", errors="replace"))]
    r.add("docker-user", "WARN" if root_run else "PASS",
          f"container runs as root: {', '.join(root_run)}" if root_run else "containers set a non-root USER")


def check_actions(root: Path, r: Report):
    wf = root / ".github" / "workflows"
    ymls = list(wf.glob("*.y*ml")) if wf.is_dir() else []
    if not ymls:
        r.add("ci-workflows", "SKIP", "no GitHub Actions workflows")
        return
    bad, unpinned = [], []
    for p in ymls:
        t = p.read_text(encoding="utf-8", errors="replace")
        if "pull_request_target" in t and re.search(r"github\.event\.pull_request\.head\.(sha|ref)", t):
            bad.append(p.name)
        for m in re.finditer(r"uses:\s*([\w.\-]+/[\w.\-/]+)@([\w.\-]+)", t):
            owner, ref = m.group(1).split("/")[0], m.group(2)
            if owner not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", ref):
                unpinned.append(f"{m.group(1)}@{ref}")
    r.add("ci-pr-target", "FAIL" if bad else "PASS",
          f"pull_request_target checks out untrusted PR code with secrets available: {', '.join(bad)}" if bad else "no unsafe pull_request_target")
    r.add("ci-pinned-actions", "WARN" if unpinned else "PASS",
          f"third-party actions not pinned to a commit SHA: {', '.join(sorted(set(unpinned))[:6])}" if unpinned else "third-party actions pinned")


HEADERS = [
    ("hdr-hsts", "strict-transport-security", "FAIL", "HSTS missing: browsers may be downgraded to plain HTTP"),
    ("hdr-csp", "content-security-policy", "WARN", "no Content-Security-Policy: no second line of defence against XSS"),
    ("hdr-nosniff", "x-content-type-options", "WARN", "X-Content-Type-Options: nosniff missing"),
    ("hdr-referrer", "referrer-policy", "WARN", "Referrer-Policy missing: full URLs leak to other sites"),
]


def check_url(url: str, r: Report, opener=urllib.request.urlopen):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "secure-baseline-check"})
        with opener(req, timeout=15) as resp:
            h = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
    except Exception as e:  # noqa: BLE001
        r.add("url", "SKIP", f"could not fetch {url}: {e}")
        return
    for cid, name, sev, msg in HEADERS:
        if cid == "hdr-hsts" and not url.startswith("https://"):
            r.add(cid, "FAIL", "site is not served over HTTPS")
            continue
        r.add(cid, "PASS" if name in h else sev, f"{name}: {h[name][:80]}" if name in h else msg)
    frame = "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", "")
    r.add("hdr-framing", "PASS" if frame else "WARN", "framing restricted" if frame else "no X-Frame-Options or CSP frame-ancestors: clickjacking possible")
    weak = [c.split("=", 1)[0] for c in cookies
            if not all(f in c.lower() for f in ("secure", "httponly", "samesite"))]
    r.add("cookies", "WARN" if weak else "PASS",
          f"cookies missing Secure/HttpOnly/SameSite: {', '.join(weak)}" if weak else f"{len(cookies)} cookie(s) flagged correctly")


def check_online(root: Path, r: Report):
    if (root / "package-lock.json").is_file() and shutil.which("npm"):
        p = subprocess.run([shutil.which("npm"), "audit", "--json", "--omit=dev"], cwd=root, capture_output=True, text=True)
        try:
            v = json.loads(p.stdout).get("metadata", {}).get("vulnerabilities", {})
            hi = v.get("high", 0) + v.get("critical", 0)
            r.add("npm-audit", "FAIL" if hi else "PASS", f"{hi} high/critical, {v.get('moderate', 0)} moderate")
        except json.JSONDecodeError:
            r.add("npm-audit", "SKIP", "npm audit gave no JSON")
    if (root / "requirements.txt").is_file() and shutil.which("pip-audit"):
        p = subprocess.run(["pip-audit", "-r", "requirements.txt", "-f", "json"], cwd=root, capture_output=True, text=True)
        try:
            deps = json.loads(p.stdout).get("dependencies", [])
            n = sum(len(d.get("vulns", [])) for d in deps)
            r.add("pip-audit", "FAIL" if n else "PASS", f"{n} known vulnerabilities")
        except json.JSONDecodeError:
            r.add("pip-audit", "SKIP", "pip-audit gave no JSON")


def baseline(root: Path, url: str | None = None, online: bool = False, opener=urllib.request.urlopen) -> Report:
    r = Report()
    texts = list(files(root))
    check_secrets(root, r)
    check_gitignore(root, r)
    check_lockfile(root, r)
    check_patterns(texts, r)
    check_rls(texts, r)
    check_docker(root, r)
    check_actions(root, r)
    if url:
        check_url(url, r, opener)
    if online:
        check_online(root, r)
    return r


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Security baseline for a small project.")
    ap.add_argument("root", type=Path)
    ap.add_argument("--url")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--online", action="store_true")
    a = ap.parse_args(argv)
    if not a.root.is_dir():
        print(f"not a folder: {a.root}", file=sys.stderr)
        return 2
    r = baseline(a.root.resolve(), a.url, a.online)
    order = {"FAIL": 0, "WARN": 1, "SKIP": 2, "PASS": 3}
    for i in sorted(r.items, key=lambda i: order[i["status"]]):
        print(f"{i['status']:4}  {i['id']:26} {i['detail']}")
    counts = {s: sum(1 for i in r.items if i["status"] == s) for s in order}
    print("  ".join(f"{k} {v}" for k, v in counts.items()))
    if a.json:
        a.json.write_text(json.dumps(r.items, indent=2), encoding="utf-8")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
