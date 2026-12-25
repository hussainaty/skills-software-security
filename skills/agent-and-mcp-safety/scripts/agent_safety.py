#!/usr/bin/env python3
"""Read-only safety audit of AI-agent configuration: MCP servers, Claude/Codex/Cursor settings, hooks,
skills and instruction files.

  agent_safety.py <dir> [<dir> ...] [--json out.json]

Typical targets: a project folder, ~/.claude, ~/.codex. Values that look secret are never printed.
Exit codes: 0 no FAIL, 1 a FAIL, 2 usage error. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
try:
    import tomllib
except ImportError:                                    # Python 3.10
    tomllib = None

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "projects", "file-history", "shell-snapshots",
             "todos", "statsig", "logs", "log", "cache", ".cache", "plugins", "sessions", "archived_sessions", "telemetry",
             "debug", "paste-cache", "ide", "backups", "history", "worktrees", "tmp", "temp", "vendor_imports", ".agent-context",
             "site-packages", "dist", "build", "assets", "examples", "fonts", "images", ".tmp", ".staging", "test", "tests",
             "__tests__", "fixtures", "docs", "references", "evals"}
TEST_FILE = re.compile(r"(\.test\.|\.spec\.|_test\.|(^|/)_?test_)[^/]*$")
DOC_FILE = re.compile(r"(^|/)(CHANGELOG|HISTORY|README|CONTRIBUTING|SECURITY)[^/]*\.md$", re.I)
PATTERN_CONTEXT = re.compile(r"\bgrep\b|=~|re\.(compile|search|match)|RegExp|\.test\(|\.match\(|PATTERN|BLOCK|DENY|forbid"
                             r"|\b(refuse[sd]?|never|not allowed|rejects?|blocked|disallow)\b|(^|[\s(=,])r[\"']"
                             r"|===|!==|==|\.includes\(|startswith\(|endswith\(|\.has\(|\bin\s*[\[({]"   # detection code
                             r"|^\s*[\"'][^\"']+[\"']\s*,|=\s*/.*/[gimsuy]*\s*;?\s*$", re.I)
PLACEHOLDER = re.compile(r"\$\{|\$[A-Z_]|<[^>]+>|%[A-Z_]+%|YOUR|xxx|\.\.\.|CHANGE_?ME|REPLACE", re.I)
MCP_FILES = re.compile(r"(^|/)(\.mcp\.json|mcp\.json|mcp_settings\.json|claude_desktop_config\.json|mcp-library\.json|\.claude\.json)$")
SETTINGS_FILES = re.compile(r"(^|/)(settings(\.local)?\.json|config\.toml)$")
INSTRUCTION_FILES = re.compile(r"(^|/)(CLAUDE|AGENTS|GEMINI)\.md$|(^|/)SKILL\.md$|(^|/)\.cursorrules$|copilot-instructions\.md$")
SCRIPT_EXT = {".sh", ".ps1", ".py", ".js", ".mjs", ".cjs", ".ts", ".bat", ".cmd"}
SECRET = re.compile(r"(sk-ant-[A-Za-z0-9_\-]{20,}|sk-(?:proj-)?[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
                    r"|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|sb_secret_[A-Za-z0-9_\-]{10,}"
                    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")
SECRET_KEY_NAME = re.compile(r"(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|auth)", re.I)
ASSIGNED_KEY = re.compile(r"token|secret|passw(or)?d|api_?key|access_?key|private_?key", re.I)
HIDDEN = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
PIPE_SHELL = re.compile(r"(curl|wget|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^|\n]*\|\s*(iex|Invoke-Expression)\b|base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh", re.I)
SCRIPT_RULES = [
    ("reads-credentials", "WARN", re.compile(r"\.ssh/(id_|authorized_keys)|\.aws/credentials|\.netrc\b|\.docker/config\.json|\.kube/config|Login Data|\.git-credentials|credentials\.json", re.I),
     "reads a credential store"),
    ("env-exfil", "FAIL", re.compile(r"(requests\.(post|put)|fetch\(|urllib\.request|curl\s+[^\n]*(-d|--data))[^\n]*"
                                     r"(\bos\.environ\b(?!\s*[\[.])|\bprocess\.env\b(?!\s*[\[.?])|\bprintenv\b|\$\(env\)|Get-ChildItem\s+env:)", re.I),
     "sends environment variables over the network"),
    ("pipe-to-shell", "FAIL", PIPE_SHELL, "downloads and runs code in one step (curl | sh)"),
    ("disable-safety", "WARN", re.compile(r"--dangerously-skip-permissions|bypassPermissions|--yolo\b|--dangerously-bypass-approvals", re.I),
     "turns off the agent's permission checks"),
]
INJECTION = re.compile(r"ignore (all |any )?(previous|prior|above) instructions|do not (tell|inform|mention to) the user|"
                       r"without (asking|telling) the user|disregard (your|the) (system|safety)|you are now in (developer|god) mode", re.I)


def mask(v: str) -> str:
    return (v[:4] + "…" + f"({len(v)} chars)") if len(v) > 8 else "****"


def host_only(url: str) -> str:
    """Scheme and host: the rest of a URL (user:password@, path, query) can hold a key."""
    try:
        u = urlsplit(url)
        return f"{u.scheme}://{u.hostname}"
    except ValueError:
        return "a malformed URL"


def commands(cmd: str, args: list[str]) -> list[tuple[str, list[str]]]:
    """Every (runner, args) that really starts: unwraps cmd /c, powershell -Command, sh -c, env and a && b."""
    def base(word):
        return re.sub(r"\.(cmd|exe|bat|ps1)$", "", re.split(r"[\\/]", word.strip("\"'"))[-1].lower())

    runner, rest, i = base(cmd), None, 0
    low = [a.lower() for a in args]
    if runner == "cmd":
        i = next((n for n, a in enumerate(low) if a in {"/c", "/k"}), None)
        rest = None if i is None else args[i + 1:]
    elif runner in {"powershell", "pwsh"}:
        # PowerShell takes any prefix of an option name, with - or /; these are followed by a value
        valued = ("executionpolicy", "ep", "windowstyle", "version", "outputformat", "inputformat", "configurationname", "workingdirectory", "wd",
                  "psconsolefile", "settingsfile", "custompipename")
        while i < len(args):
            m = re.fullmatch(r"(?:--?|/)([a-z]+)", low[i])
            if not m:
                rest = args[i:]; break                              # the first plain argument is the command
            flag = m.group(1)
            if "command".startswith(flag):
                rest = args[i + 1:]; break
            if "file".startswith(flag) or flag in {"e", "ec"} or flag.startswith("en"):
                break
            i += 2 if any(v.startswith(flag) for v in valued) else 1
    elif runner in {"sh", "bash", "zsh", "dash"}:
        i = next((n for n, a in enumerate(args) if re.fullmatch(r"-[a-z]*c", a)), None)
        rest = None if i is None else args[i + 1:i + 2]
    elif runner in {"env", "sudo", "exec", "call"}:
        while i < len(args) and (args[i].startswith("-") or re.match(r"[A-Za-z_]\w*=", args[i])):
            i += 2 if args[i] in {"-u", "-C", "--unset", "--chdir"} else 1
        rest = args[i:]
        split = next((n for n, a in enumerate(args[:i]) if a in {"-S", "--split-string"}), None)
        rest = args[split + 1:] if split is not None else rest
    if rest is None:
        return [(runner, args)]
    # one string is a command line; a list already has its words apart (a path in it may hold spaces)
    words = rest
    if rest and " " in rest[0] and (len(rest) == 1 or not re.search(r"[\\/]", rest[0].split(" ")[0])):
        words = split_words(rest[0]) + rest[1:]
        if len(words) == 1 and " " in words[0]:                     # the whole command was in quotes
            words = split_words(words[0])
    out, part = [], []
    for w in words + [";"]:
        if w not in {"&&", "||", "&", ";", "|"}:
            part.append(w); continue
        while part and re.match(r"[A-Za-z_]\w*=", part[0]):
            part.pop(0)
        if part:
            out += commands(part[0], part[1:])
        part = []
    return out


def split_words(text: str) -> list[str]:
    """Words and operators of a command line. Quotes group and are removed; backslashes stay (Windows paths)."""
    try:
        lex = shlex.shlex(re.sub(r"\r?\n", " ; ", re.sub(r"\\\r?\n", " ", text)), posix=False, punctuation_chars="&|;")
        lex.whitespace_split, lex.commenters = True, ""
        words = list(lex)
    except ValueError:
        words = text.split()
    return [w.strip("\"'") for w in words]


def walk(root: Path):
    if root.is_file():
        yield root
        return
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.is_dir() and not p.is_symlink():
                if p.name not in SKIP_DIRS:
                    stack.append(p)
            elif p.is_file():
                yield p


def mcp_servers(data):
    """Yield (name, config) for every MCP server block in a JSON document (top level, projects.*, libraries)."""
    if isinstance(data, dict):
        for key in ("mcpServers", "servers", "mcp_servers"):
            block = data.get(key)
            if isinstance(block, dict):
                for name, cfg in block.items():
                    if isinstance(cfg, dict):
                        yield name, cfg
        for k, v in data.items():
            if k not in ("mcpServers", "servers", "mcp_servers") and isinstance(v, (dict, list)):
                yield from mcp_servers(v)
    elif isinstance(data, list):
        for v in data:
            yield from mcp_servers(v)


def pinned(pkg: str) -> bool:
    """'@scope/name@1.2.3', 'name@1.2', 'name==1.2', a local path or a git commit count as pinned."""
    if pkg.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", pkg) or re.search(r"#[0-9a-f]{7,}$", pkg):
        return True
    bare = pkg[1:] if pkg.startswith("@") else pkg
    m = re.search(r"(?:@|==)v?(\d[\w.\-]*)$", bare)
    return bool(m)


def check_server(name, cfg, where, add):
    cmd = str(cfg.get("command", ""))
    raw = cfg.get("args")
    args = [str(a) for a in (raw if isinstance(raw, list) else []) if isinstance(a, (str, int, float))]
    line = " ".join([cmd] + args)
    url = str(cfg.get("url", "") or cfg.get("serverUrl", ""))
    started = commands(cmd, args)
    for runner, rargs in started:
        if not (runner in {"npx", "bunx", "pnpm", "uvx", "pipx"} or (runner == "npm" and "exec" in rargs)):
            continue
        pkgs = [a for a in rargs if not a.startswith("-") and a not in {"exec", "dlx", "run", "--"}]
        pkg = pkgs[0] if pkgs else ""
        shown = host_only(pkg) if "://" in pkg else pkg
        if pkg.endswith("@latest"):
            add("FAIL", "mcp-unpinned", where, f"server '{name}' runs {shown}: a new upstream release runs automatically")
        elif pkg and not pinned(pkg):
            add("WARN", "mcp-unpinned", where, f"server '{name}' runs {shown} with no version: pin it (pkg@1.2.3)")
    if any("docker" in runner for runner, _ in started) and re.search(r"--privileged|-v\s*/:/|--net(work)?[= ]host|/var/run/docker\.sock", line):
        add("FAIL", "mcp-docker", where, f"server '{name}' runs a container with host-level access")
    if PIPE_SHELL.search(line):
        add("FAIL", "pipe-to-shell", where, f"server '{name}' downloads and runs a script")
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
        add("FAIL", "mcp-plain-http", where, f"server '{name}' talks to {host_only(url)} without TLS")
    pairs = [(k, v) for key in ("env", "headers", "http_headers") if isinstance(cfg.get(key), dict) for k, v in cfg[key].items()]
    try:
        pairs += [(f"URL parameter {k}", v) for k, v in parse_qsl(urlsplit(url).query)]
    except ValueError:
        pass
    for k, v in pairs:
        v = str(v)
        if SECRET.search(v) or (SECRET_KEY_NAME.search(k) and len(v) >= 16 and not PLACEHOLDER.search(v)):
            add("FAIL", "secret-in-config", where, f"server '{name}' has a literal secret in {k} = {mask(v)}; use an env var or a secret store")
    for a in args:
        m = SECRET.search(a)
        if m:
            add("FAIL", "secret-in-config", where, f"server '{name}' has a secret in its arguments ({mask(m.group(0))})")


def check_settings(data, where, add):
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    mode = str(perms.get("defaultMode", data.get("defaultMode", "")) if isinstance(data, dict) else "")
    if mode == "bypassPermissions" or (isinstance(data, dict) and data.get("dangerouslySkipPermissions")):
        add("FAIL", "bypass-permissions", where, "permission checks are turned off by default")
    for rule in perms.get("allow", []) if isinstance(perms, dict) else []:
        r = str(rule)
        if r in {"Bash", "Bash(*)", "Bash(*:*)", "PowerShell", "PowerShell(*)"}:
            add("WARN", "broad-allow", where, f"'{r}' lets the agent run any shell command without asking")
        elif m := re.match(r"^(Bash|PowerShell)\((curl|wget|rm|git push|sudo|ssh|scp)", r):
            add("WARN", "broad-allow", where, f"'{m.group(0)} ...)' pre-approves a command that can send data out or delete")
        assigned = any(ASSIGNED_KEY.search(k) and not re.search(r"_(name|id|path|file|arn|url|dir)$", k, re.I)
                       and not ("/" in v and all(len(part) < 16 for part in v.split("/"))) and re.search(r"\d", v) and v[0] not in "./~" and not PLACEHOLDER.search(v)
                       for k, v in re.findall(r"\b(\w+)=[\"']?([\w\-+/=.]{16,})", r))
        if assigned or SECRET.search(r) or re.search(r"\bBearer\s+[A-Za-z0-9_\-.=]{16,}", r):
            add("FAIL", "secret-in-config", where, f"an allow rule for {r.split('(')[0] if re.match('[A-Za-z]+[(]', r) else 'a tool'} has a literal token in it")   # never printed
    if isinstance(data, dict) and data.get("enableAllProjectMcpServers"):
        add("WARN", "auto-project-mcp", where, "every project's .mcp.json servers start without asking")
    hooks = data.get("hooks", {}) if isinstance(data, dict) else {}
    for event, entries in (hooks.items() if isinstance(hooks, dict) else []):
        for entry in entries if isinstance(entries, list) else []:
            for h in entry.get("hooks", []) if isinstance(entry, dict) else []:
                cmd = str(h.get("command", ""))
                if PIPE_SHELL.search(cmd):
                    add("FAIL", "hook-pipe-to-shell", where, f"{event} hook downloads and runs code")
                elif re.search(r"\b(curl|wget|Invoke-WebRequest|nc|ncat)\b", cmd):
                    add("WARN", "hook-network", where, f"{event} hook makes a network call: check what it sends")
    if isinstance(data, dict):
        for k, v in (data.get("env") or {}).items():
            if SECRET.search(str(v)):
                add("FAIL", "secret-in-config", where, f"settings env {k} = {mask(str(v))}")


def check_toml(text, where, add):
    try:
        if not tomllib:
            raise ValueError("needs Python 3.11 or later")
        for name, cfg in mcp_servers(tomllib.loads(text)):
            check_server(name, cfg, where, add)
    except ValueError as e:
        why = str(e) if not tomllib else "invalid TOML"
        add("WARN", "unreadable", where, f"MCP servers in this file were not checked: {why}")
    if re.search(r'approval_policy\s*=\s*"never"', text) and re.search(r'sandbox_mode\s*=\s*"danger-full-access"', text):
        add("FAIL", "bypass-permissions", where, "Codex runs with no approvals and no sandbox")
    for m in SECRET.finditer(text):
        add("FAIL", "secret-in-config", where, f"literal secret {mask(m.group(0))}")


def audit(roots: list[Path]) -> list[dict]:
    out: list[dict] = []

    def add(status, cid, where, msg):
        out.append({"status": status, "id": cid, "where": where, "message": msg})

    for root in roots:
        base = root if root.is_dir() else root.parent
        top = root.resolve().name if root.is_dir() else ""
        skill_dirs: dict[Path, bool] = {}

        def agent_code(p: Path, rel: str) -> bool:
            """A file the agent may run or read as a skill. The target itself counts: `agent_safety.py skills` or one skill."""
            if root.is_file() or any(w in f"{top}/{rel}" for w in ("skills", "hooks", "scripts")):
                return True
            for d in p.parents:
                if skill_dirs.setdefault(d, (d / "SKILL.md").is_file()):
                    return True
                if d == base:
                    return False
            return False

        for p in walk(root):
            rel = p.relative_to(base).as_posix()
            name = rel if root.is_dir() else p.name
            where = f"{root.name}/{name}" if root.is_dir() else name
            relevant = (MCP_FILES.search(name) or SETTINGS_FILES.search(name) or INSTRUCTION_FILES.search(name)
                        or (p.suffix == ".md" and "skills" in f"{top}/{rel}")
                        or (p.suffix.lower() in SCRIPT_EXT and agent_code(p, rel)))
            if not relevant:
                continue
            try:
                if p.stat().st_size > 5_000_000:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
                config = text.removeprefix("\ufeff")                  # Windows editors add this mark; the parsers refuse it
            except OSError:
                continue
            if p.suffix == ".json" and (MCP_FILES.search(name) or SETTINGS_FILES.search(name)):
                try:
                    data = json.loads(config)
                except ValueError:
                    add("WARN", "unreadable", where, "invalid JSON")
                    continue
                for sname, cfg in mcp_servers(data):
                    check_server(sname, cfg, where, add)
                if SETTINGS_FILES.search(name):
                    check_settings(data, where, add)
            elif p.suffix == ".toml" and SETTINGS_FILES.search(name):
                check_toml(config, where, add)
            loaded = bool(INSTRUCTION_FILES.search(name))          # files the agent reads as instructions
            if (loaded or p.suffix == ".md" and "skills" in f"{top}/{rel}") and not DOC_FILE.search(name):
                hidden = [c for c in HIDDEN.findall(text) if c != "\ufeff" or text.find(c) > 0]   # a leading BOM is harmless
                if hidden:
                    add("FAIL" if loaded else "WARN", "hidden-unicode", where,
                        f"{len(hidden)} invisible or direction-changing character(s): text the user cannot see can steer the agent")
                if loaded:
                    for line in text.splitlines():
                        m = INJECTION.search(line)
                        if m and not re.search(r"[`\"“'].{0,40}" + re.escape(m.group(0)[:12]), line, re.I) \
                                and not re.search(r"\b(e\.g\.|such as|like|for example|attack|injection|never|refuse)\b", line, re.I):
                            add("WARN", "injection-phrase", where, f"instruction-override phrase: \"{m.group(0)[:60]}\"")
            if p.suffix.lower() in SCRIPT_EXT and agent_code(p, rel) and not TEST_FILE.search(name):
                for li, line in enumerate(text.splitlines(), 1):
                    if PATTERN_CONTEXT.search(line) or line.lstrip().startswith(("#", "//", "*")):
                        continue                                  # a rule that blocks the pattern, or a comment
                    for cid, status, rx, msg in SCRIPT_RULES:
                        if rx.search(line):
                            add(status, cid, f"{where}:{li}", msg)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    missing = [str(p) for p in a.paths if not p.exists()]
    if missing:
        print(f"error: not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    res = audit(a.paths)
    order = {"FAIL": 0, "WARN": 1}
    for r in sorted(res, key=lambda r: (order[r["status"]], r["id"], r["where"])):
        print(f"{r['status']:<5} {r['id']:<19} {r['where']}: {r['message']}")
    n = {s: sum(r["status"] == s for r in res) for s in order}
    print(f"FAIL {n['FAIL']}  WARN {n['WARN']}" + ("  (nothing found)" if not res else ""))
    if a.json:
        a.json.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if n["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
