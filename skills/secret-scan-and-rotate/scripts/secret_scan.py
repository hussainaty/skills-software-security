#!/usr/bin/env python3
"""Find leaked secrets in a project's files and its git history. Values are always masked.

    python secret_scan.py <project-dir> [--json out.json] [--no-history]

Exit 0 = clean, 1 = findings, 2 = usage error. Standard library only.
A finding in history but not in the current files is still live until the key is rotated:
deleting the line does not un-leak it.

To accept a line on purpose (a documented test key), put `secret-scan: allow` on the same line.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

RULES = [
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("github-token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})\b")),
    ("github-fine-grained-token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,})\b")),
    ("gitlab-token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("slack-token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("openai-key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})\b")),
    ("anthropic-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{32,})\b")),
    ("supabase-service-jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b")),
    ("private-key", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----)")),
    ("url-with-password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s:/@]{6,})@[^\s/]+")),
]
ASSIGN = re.compile(
    r"""(?i)\b[\w.\-]*(?:api[_\-]?key|secret|token|passw(?:or)?d|pwd|access[_\-]?key|auth(?!or))[\w.\-]*"""
    r"""\s*[:=]\s*["']?([A-Za-z0-9_\-/+=.]{16,})["']?""")
PLACEHOLDER = re.compile(r"(?i)(x{4,}|your[_\-]|example|changeme|placeholder|dummy|sample|\$\{|<[a-z_]+>|redacted|\*{3,}|0{8,})")
CODE_LIKE = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$|^[A-Za-z_]+$")  # a.b.c expressions, plain words
ALLOW = "secret-scan: allow"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
SENSITIVE_FILES = re.compile(r"(?i)(^|/)(\.env(\.[\w-]+)?|id_rsa|id_ed25519|.*\.pem|.*\.p12|.*\.pfx|credentials(\.json)?|\.npmrc|\.pypirc)$")
SAFE_ENV = re.compile(r"(?i)\.env\.(example|sample|template|dist)$")
MAX_BYTES = 2_000_000


def entropy(s: str) -> float:
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def mask(value: str) -> str:
    return value[:4] + "*" * 8 + f" (len {len(value)})" if len(value) > 8 else "*" * 8


def scan_line(line: str):
    if ALLOW in line:
        return
    seen = set()
    for rule, rx in RULES:
        for m in rx.finditer(line):
            v = m.group(1)
            if rule != "private-key" and PLACEHOLDER.search(v):
                continue
            seen.add(v)
            yield rule, v
    for m in ASSIGN.finditer(line):
        v = m.group(1)
        if v in seen or PLACEHOLDER.search(v) or entropy(v) < 3.5 or CODE_LIKE.match(v) \
                or not (re.search(r"\d", v) and re.search(r"[A-Za-z]", v)):
            continue
        yield "high-entropy-assignment", v


def scan_tree(root: Path):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            p = Path(dirpath, fn)
            rel = p.relative_to(root).as_posix()
            if SENSITIVE_FILES.search(rel) and not SAFE_ENV.search(rel):
                yield {"rule": "sensitive-file", "where": "files", "file": rel, "line": 0, "value": ""}
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                for rule, v in scan_line(line):
                    yield {"rule": rule, "where": "files", "file": rel, "line": i, "value": v}


def scan_history(root: Path):
    try:
        out = subprocess.run(["git", "-C", str(root), "log", "--all", "-p", "--no-color", "-U0",
                              "--format=@@COMMIT %H"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return
    commit, file = "", ""
    for line in out.splitlines():
        if line.startswith("@@COMMIT "):
            commit = line.split()[1][:10]
        elif line.startswith("+++ "):
            file = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and not line.startswith("+++") and file:
            for rule, v in scan_line(line[1:]):
                yield {"rule": rule, "where": "history", "file": file, "commit": commit, "value": v}


def scan(root: Path, history: bool = True) -> list[dict]:
    findings = list(scan_tree(root))
    current = {f["value"] for f in findings if f["value"]}
    if history and (root / ".git").exists():
        seen = set()
        for f in scan_history(root):
            if f["value"] in seen:
                continue
            seen.add(f["value"])
            f["still_in_files"] = f["value"] in current
            findings.append(f)
    for f in findings:          # never keep the raw value past this point
        f["masked"] = mask(f.pop("value")) if f.get("value") else ""
    return findings


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Find leaked secrets (masked) in files and git history.")
    ap.add_argument("root", type=Path)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--no-history", action="store_true")
    a = ap.parse_args(argv)
    if not a.root.is_dir():
        print(f"not a folder: {a.root}", file=sys.stderr)
        return 2
    findings = scan(a.root.resolve(), history=not a.no_history)
    for f in findings:
        where = f"{f['file']}:{f['line']}" if f["where"] == "files" else \
            f"{f['file']} @ {f['commit']}" + ("" if f.get("still_in_files") else " (history only)")
        print(f"{f['rule']:26} {where}  {f['masked']}")
    print(f"{len(findings)} finding(s)" if findings else "clean: no secrets found")
    if a.json:
        a.json.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
