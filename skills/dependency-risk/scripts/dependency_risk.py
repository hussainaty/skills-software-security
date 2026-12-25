#!/usr/bin/env python3
"""dependency_risk.py - supply-chain check of a project's dependencies.

  python dependency_risk.py DIR [--online [--send-all-names]] [--min-age-days 7] [--json out.json]

Offline by default. --online sends package names and versions (nothing else) to api.osv.dev for known
vulnerabilities, and direct npm/PyPI names to their registries for release dates.
Exit codes: 0 no FAIL, 1 a FAIL, 2 no dependency files or bad path, 3 --online asked for but something
could not be looked up (a service failed, or packages from another registry, whose names are never sent).
"""
from __future__ import annotations
import argparse, datetime as dt, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
try:
    import tomllib
except ImportError:                                    # Python 3.10
    tomllib = None

SKIP = {"node_modules", ".git", ".venv", "venv", "vendor", "dist", "build", ".next", "site-packages", "__pycache__", "target"}
POPULAR = {
    "npm": """react react-dom lodash express axios typescript webpack eslint prettier chalk commander next vue vite jest zod
              tailwindcss playwright puppeteer mongoose sequelize dotenv moment cross-env electron rxjs redux socket.io
              jsonwebtoken bcrypt nodemailer esbuild rollup postcss autoprefixer uuid debug supabase prisma""".split(),
    "PyPI": """requests numpy pandas scipy matplotlib django flask fastapi pydantic sqlalchemy pytest setuptools urllib3
               cryptography pillow tensorflow torch transformers scikit-learn beautifulsoup4 selenium boto3 openai anthropic
               httpx aiohttp celery redis psycopg2 uvicorn jinja2 colorama python-dateutil pyyaml streamlit""".split()}
REAL = {"npm": {"preact", "reacts", "chalk-cli", "vuex", "nest", "vitest", "jose", "rest", "test", "text", "nuxt"},
        "PyPI": {"scapy", "httpx2", "flasks", "aioredis", "numba", "request"}}


def edit1(a: str, b: str) -> bool:
    """True when one insert, delete, swap or change turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:] == b[i + 1:] or \
        (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def finding(status, rule, where, text):
    return dict(status=status, id=rule, where=where, message=text)


def names_check(eco, name, where, out):
    n = name.lower().replace("_", "-") if eco == "PyPI" else name.lower()
    if n.startswith("@") or len(n) < 5 or n in POPULAR[eco] or n in REAL[eco]:
        return
    near = next((p for p in POPULAR[eco] if len(p) > 4 and edit1(n, p)), None)
    if near:
        out.append(finding("WARN", "lookalike-name", where, f"'{name}' is one letter away from the popular package '{near}'; check it is the one you meant"))


def workspace_parents(folder: Path, scan_root: Path):
    """Folders above that may hold a shared lockfile: up to the scanned folder, or its Git root when it is inside one."""
    ups = list(folder.parents)
    top = next((p for p in [scan_root, *scan_root.parents] if (p / ".git").exists()), scan_root)
    return ups[:ups.index(top) + 1] if top in ups else []


PUBLIC = {"npm": {"registry.npmjs.org", "registry.yarnpkg.com"}, "PyPI": {"pypi.org", "files.pythonhosted.org", "download.pytorch.org", "download-r2.pytorch.org"},
          "crates.io": {"index.crates.io"}}


SEND_ALL = False          # --send-all-names: the user says no package name here is private


def other_registry(eco: str, url: str):
    """Host of a private or mirror registry, or None for the public one. Its package names may be private."""
    if eco == "crates.io" and re.fullmatch(r"registry\+https://github\.com/rust-lang/crates\.io-index/?", url):
        return None                                        # any other github.com source is a git dependency or a private index
    try:
        host = urllib.parse.urlsplit(re.sub(r"^(registry|sparse|git)\+", "", url)).hostname or "an unknown source"
    except ValueError:
        host = "an unknown source"
    return None if host in PUBLIC[eco] or SEND_ALL and not url.startswith("git+") else host


def report_others(rel: str, others: list, out: list):
    if others:
        out.append(finding("WARN", "other-registry", rel, f"{len(others)} package(s) come from {', '.join(sorted(set(others))[:4])}, not the public registry: "
                           "not looked up, because the names may be private (use that registry's own scanner, or --send-all-names)"))


def npm(root: Path, rel: str, out: list, pk: set, direct: set, scan_root: Path):
    try:
        m = json.loads((root / "package.json").read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as e:
        out.append(finding("WARN", "unreadable", rel, f"package.json could not be read: {type(e).__name__}"))
        return
    deps = {**(m.get("dependencies") or {}), **(m.get("devDependencies") or {}), **(m.get("optionalDependencies") or {})}
    for n, v in deps.items():
        names_check("npm", n, rel, out)
        if v in ("*", "", "latest", "x"):
            out.append(finding("FAIL", "any-version", rel, f"{n} accepts any version ('{v}')"))
        elif re.match(r"(git|github:|https?:|[\w.-]+/[\w.-]+(#|$))", str(v)) and not re.search(r"#[0-9a-f]{40}$", str(v)):
            out.append(finding("WARN", "not-from-registry", rel, f"{n} comes from {str(v).split('#')[0][:70]} without a fixed commit"))
    for s in ("preinstall", "install", "postinstall"):
        c = (m.get("scripts") or {}).get(s, "")
        if re.search(r"(curl|wget|iwr|irm)\b[^|\n]*\|\s*(ba)?(sh|iex)\b", c):
            out.append(finding("FAIL", "install-script-download", rel, f"{s} downloads and runs code"))
    lock = root / "package-lock.json"
    if not lock.exists():
        other = next((x for x in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb") if (root / x).exists()), None)
        if other:
            out.append(finding("WARN", "lock-not-read", rel, f"{other} is present but only package-lock.json is read here; use that tool's own audit"))
        elif deps and not any((p / x).exists() for p in workspace_parents(root, scan_root) for x in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")):
            out.append(finding("WARN", "no-lockfile", rel, "no lockfile, so every install can bring different code"))
        return
    try:
        pkgs = json.loads(lock.read_text(encoding="utf-8-sig")).get("packages")
    except (ValueError, OSError):
        pkgs = None
    if not pkgs:
        out.append(finding("WARN", "lock-not-read", rel, "package-lock.json is old (version 1) or unreadable; run npm install to renew it"))
        return
    scripts, others = [], []
    for p, v in pkgs.items():
        if not p or v.get("link") or "node_modules/" not in p:
            continue
        n = v.get("name") or p.split("node_modules/")[-1]
        url, ver = v.get("resolved", ""), v.get("version")
        other = other_registry("npm", url) if url and not url.startswith("file:") else None
        if other:
            others.append(other)
        elif ver and not url.startswith("file:"):
            pk.add(("npm", n, ver))
            if n in deps:
                direct.add(("npm", n, ver))
        if url.startswith("http://"):
            out.append(finding("FAIL", "plain-http", rel, f"{n} is downloaded over http"))
        elif url and not v.get("integrity") and not v.get("inBundle") and url.startswith("https"):
            out.append(finding("WARN", "no-hash", rel, f"{n}@{ver} has no integrity hash in the lockfile"))
        if v.get("hasInstallScript"):
            scripts.append(n)
    report_others(rel, others, out)
    if scripts:
        out.append(finding("INFO", "install-scripts", rel, f"{len(set(scripts))} package(s) run code on install: {', '.join(sorted(set(scripts))[:12])}"))


def norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def company_index(files: list):
    """Host of the first non-public index named in any requirements file: files include each other, so it counts for all of them."""
    for f in files:
        for line in f.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = re.sub(r"(^|\s)#.*", "", line)
            for a, b in re.findall(r"(?:^|\s)(?:--(?:extra-)?index-url[ =]+(\S+)|-i[ =]*(https?://\S+|\$\S+))", line):
                host = other_registry("PyPI", (a or b).strip("\"'"))
                if host:
                    return host
    return None


def requirements(f: Path, rel: str, out: list, pk: set, direct: set, index=None):
    loose, others = [], []
    text = f.read_text(encoding="utf-8-sig", errors="replace")
    for line in text.splitlines():
        s = re.sub(r"(^|\s)#.*", "", line).strip().rstrip("\\").strip()
        if not s:
            continue
        if s.startswith("-"):
            u = re.match(r"(?:--index-url|-i|--extra-index-url)[ =]+(\S+)", s)
            if u and u.group(1).startswith("http://"):
                out.append(finding("FAIL", "plain-http", rel, "packages are downloaded over http"))
            if s.startswith("--extra-index-url"):
                out.append(finding("WARN", "extra-index", rel, "--extra-index-url lets a public package replace a private one with the same name"))
            continue
        m = re.match(r"([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*(.*)", s)
        if not m:
            continue
        name, spec = m.group(1), m.group(2).split(";")[0].split(" --hash")[0].strip()
        names_check("PyPI", name, rel, out)
        if spec.startswith("@") or "://" in s:
            if not re.search(r"@[0-9a-f]{40}\b", s):
                out.append(finding("WARN", "not-from-registry", rel, f"{name} is installed from a link without a fixed commit"))
            continue
        e = re.fullmatch(r"={2,3}\s*([\w.+!\-]+)", spec)
        if e and index:
            others.append(index)
        elif e:
            pk.add(("PyPI", norm(name), e.group(1))); direct.add(("PyPI", norm(name), e.group(1)))
        else:
            loose.append(name)
    report_others(rel, others, out)
    if loose:
        out.append(finding("WARN", "not-pinned", rel, f"{len(loose)} package(s) without an exact version: {', '.join(loose[:10])}"))


def pyproject_names(f: Path) -> set:
    """Direct dependency names from the pyproject.toml beside a lockfile (PEP 621, dependency groups, Poetry, uv)."""
    try:
        d = tomllib.loads(f.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError):
        return set()
    proj, tool = d.get("project", {}), d.get("tool", {})
    poetry = tool.get("poetry", {})
    specs = [*proj.get("dependencies", []), *tool.get("uv", {}).get("dev-dependencies", [])]
    for group in (*proj.get("optional-dependencies", {}).values(), *d.get("dependency-groups", {}).values()):
        specs += [s for s in group if isinstance(s, str)]
    names = [m.group(0) for s in specs if (m := re.match(r"[A-Za-z0-9][\w.\-]*", s))]
    for table in (poetry, {"dependencies": poetry.get("dev-dependencies", {})}, *poetry.get("group", {}).values()):
        names += [n for n in table.get("dependencies", {}) if n.lower() != "python"]
    return {norm(n) for n in names}


def toml_lock(f: Path, rel: str, out: list, pk: set, direct: set, eco: str):
    if not tomllib:
        out.append(finding("WARN", "lock-not-read", rel, "reading this lockfile needs Python 3.11 or later"))
        return
    try:
        d = tomllib.loads(f.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        out.append(finding("WARN", "lock-not-read", rel, "the lockfile could not be read"))
        return
    names, others = pyproject_names(f.parent / "pyproject.toml") if eco == "PyPI" else set(), []
    for p in d.get("package", []):                         # uv: the project itself is a local package that lists its dependencies
        if eco == "PyPI" and isinstance(p.get("source"), dict) and {"editable", "virtual"} & set(p["source"]):
            groups = [p.get("dependencies", []), *p.get("optional-dependencies", {}).values(), *p.get("dev-dependencies", {}).values()]
            names |= {norm(x["name"]) for g in groups for x in g if isinstance(x, dict) and "name" in x}
    for p in d.get("package", []):
        src = p.get("source")
        local = isinstance(src, dict) and (src.get("type") in ("directory", "file")      # Poetry; uv uses the key names
                                              or any(k in src for k in ("editable", "virtual", "directory", "path"))) or eco == "crates.io" and not src
        if not p.get("version") or local:
            continue
        url = (src.get("registry") or src.get("url") or src.get("git") or "") if isinstance(src, dict) else src or ""
        other = other_registry(eco, url) if url else None
        if isinstance(src, dict) and (src.get("type") == "git" or "git" in src):
            other = "a git repository"
        if other:
            others.append(other)
            continue
        item = (eco, norm(p["name"]) if eco == "PyPI" else p["name"], p["version"])
        pk.add(item)
        if item[1] in names:
            direct.add(item)
    report_others(rel, others, out)
    if eco == "PyPI" and not names:
        out.append(finding("INFO", "direct-unknown", rel, "no pyproject.toml dependencies found beside it, so release dates are not checked"))


def collect(root: Path):
    out, pk, direct, files, reqs = [], set(), set(), [], []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        b = Path(base)
        for n in names:
            rel = str((b / n).relative_to(root)).replace("\\", "/")
            if n == "package.json":
                npm(b, rel, out, pk, direct, root)
            elif re.fullmatch(r"requirements[\w.\-]*\.txt", n):
                reqs.append((b / n, rel))
            elif n in ("uv.lock", "poetry.lock"):
                toml_lock(b / n, rel, out, pk, direct, "PyPI")
            elif n == "Cargo.lock":
                toml_lock(b / n, rel, out, pk, direct, "crates.io")
            else:
                continue
            files.append(rel)
    index = company_index([f for f, _ in reqs])
    for f, rel in reqs:
        requirements(f, rel, out, pk, direct, index)
    return out, pk, direct, files


# ---- online part ----
def get(url, body=None, timeout=25):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json", "User-Agent": "dependency-risk"})
    with urllib.request.urlopen(r, timeout=timeout) as f:
        return json.load(f)


def severity(v: dict) -> str:
    s = str((v.get("database_specific") or {}).get("severity", "")).upper()
    return {"MODERATE": "MEDIUM"}.get(s, s) or "UNKNOWN"


def osv(pk, fetch=get):
    out = [finding("WARN", "npm-placeholder", f"{n}@{v}", "npm replaced this package with an empty placeholder; nothing runs, but remove the dependency")
           for e, n, v in sorted(pk) if e == "npm" and v == "0.0.1-security"]
    pk, hits = sorted(p for p in pk if p[2] != "0.0.1-security"), {}
    for i in range(0, len(pk), 500):
        part = pk[i:i + 500]
        ans = fetch("https://api.osv.dev/v1/querybatch",
                    {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})
        for p, r in zip(part, ans["results"]):
            for x in r.get("vulns") or []:
                hits.setdefault(x["id"], []).append(p)
    with ThreadPoolExecutor(8) as ex:
        info = dict(zip(hits, ex.map(lambda i: fetch("https://api.osv.dev/v1/vulns/" + urllib.parse.quote(i)), hits)))
    seen = set()
    for i, ps in hits.items():
        v = info[i]
        if v.get("withdrawn"):
            continue
        alias = min([i, *v.get("aliases", [])], key=lambda a: (not a.startswith("GHSA"), a))
        sev, bad = severity(v), i.startswith("MAL-")
        for e, n, ver in ps:
            if (alias, n, ver) in seen:
                continue
            seen.add((alias, n, ver))
            fixed = sorted({ev["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name", "").lower() == n.lower()
                            for r in a.get("ranges", []) if r.get("type") != "GIT" for ev in r.get("events", []) if "fixed" in ev})
            out.append(finding("FAIL" if bad or sev in ("CRITICAL", "HIGH") else "WARN", "malicious-package" if bad else "known-vulnerability", f"{n}@{ver}",
                               f"{alias} {'MALICIOUS' if bad else sev}: {(v.get('summary') or 'no summary')[:90]}" + (f" (fixed in {', '.join(fixed[:4])})" if fixed else " (no fix listed)")))
    return out


def ages(direct, days, now=None, fetch=get):
    now = now or dt.datetime.now(dt.timezone.utc)

    def one(p):
        e, n, v = p
        if e == "npm":
            t = fetch("https://registry.npmjs.org/" + urllib.parse.quote(n, safe="@")).get("time", {}).get(v)
        else:
            u = fetch(f"https://pypi.org/pypi/{urllib.parse.quote(n)}/{urllib.parse.quote(v)}/json").get("urls") or [{}]
            t = u[0].get("upload_time_iso_8601")
        if t and (now - dt.datetime.fromisoformat(t.replace("Z", "+00:00"))).days < days:
            return finding("WARN", "very-new-release", f"{n}@{v}", f"published {t[:10]}, less than {days} days ago; hijacked releases are usually caught within days")
    with ThreadPoolExecutor(8) as ex:
        return [x for x in ex.map(one, sorted(direct)) if x]


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir"); ap.add_argument("--online", action="store_true")
    ap.add_argument("--send-all-names", action="store_true", help="also look up packages from other registries: no name here is private")
    ap.add_argument("--min-age-days", type=int, default=7); ap.add_argument("--json")
    a = ap.parse_args(argv)
    global SEND_ALL
    SEND_ALL = a.send_all_names
    root = Path(a.dir).resolve()
    if not root.is_dir():
        print(f"error: not a folder: {root}", file=sys.stderr)
        return 2
    try:
        out, pk, direct, files = collect(root)
    finally:
        SEND_ALL = False
    if not files:
        print("error: no package.json, requirements*.txt, uv.lock, poetry.lock or Cargo.lock found", file=sys.stderr)
        return 2
    failed = []
    if a.online:
        for what, f in (("vulnerability check (osv.dev)", lambda: osv(pk)), ("release dates", lambda: ages(direct, a.min_age_days))):
            try:
                out += f()
            except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                failed.append(f"{what}: {type(e).__name__}")
        if any(r["id"] == "other-registry" for r in out):
            failed.append("vulnerabilities in packages from another registry (see other-registry)")
    order = {"FAIL": 0, "WARN": 1, "INFO": 2}
    out.sort(key=lambda r: (order[r["status"]], r["id"], r["where"]))
    for r in out:
        print(f"{r['status']:<5} {r['id']:<24} {r['where']}: {r['message']}")
    n = {k: sum(r["status"] == k for r in out) for k in order}
    print(f"\n{len(files)} dependency file(s), {len(pk)} exact package version(s). FAIL {n['FAIL']}  WARN {n['WARN']}")
    if failed:
        print("NOT CHECKED: " + "; ".join(failed))
    elif not a.online:
        print("NOT CHECKED: known vulnerabilities and release dates (add --online)")
    if a.online and any(e == "crates.io" for e, _, _ in pk):
        print("NOT CHECKED: release dates of Rust packages (not supported)")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    return 1 if n["FAIL"] else 3 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
