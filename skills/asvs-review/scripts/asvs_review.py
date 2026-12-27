#!/usr/bin/env python3
"""Work through OWASP ASVS 5.0.0 with evidence for every requirement.

  list   --level 1 [--chapter V6] [--search password]
  start  --level 1 --out review.csv [--only "V1.2 V6"] [--skip "V17=no WebRTC in this app" ...]
  check  review.csv --level 1 --root <project> [--only "V1.2 V6"] [--md report.md]

Status is one of: pass, fail, na, not-checked. The script never decides a pass: it only refuses one without evidence.
Evidence for a pass: path:line inside --root (several with ;), or "seen: what was run or looked at and the result".
Exit codes: 0 complete with no fail, 1 a fail, a mistake or something not checked, 2 usage error. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "references" / "asvs-5.0.0" / "requirements.csv"
STATUS = ("pass", "fail", "na", "not-checked")
COLUMNS = ("id", "status", "evidence", "note")


def under(rid: str, prefix: str) -> bool:
    return rid == prefix or rid.startswith(prefix + ".")


def requirements(level: int, only: str | None = None) -> dict[str, dict]:
    """Levels add up: level 2 also holds everything in level 1. `only` keeps the named chapters or sections."""
    with DATA.open(encoding="utf-8", newline="") as f:
        need = {r["id"]: r for r in csv.DictReader(f) if int(r["level"]) <= level}
    if only is None:
        return need
    parts = only.upper().replace(",", " ").split()
    if not parts or (wrong := [p for p in parts if not any(under(i, p) for i in need)]):
        raise ValueError(f"--only {only!r}: nothing at level {level} has that id" + (f" ({', '.join(wrong)})" if parts else ""))
    return {i: r for i, r in need.items() if any(under(i, p) for p in parts)}


def is_place(piece: str, root: Path) -> bool:
    """path:line rather than words that end in a number: the file is there, or the name looks like a file."""
    m = re.fullmatch(r"(.+):\d+(-\d+)?", piece)
    if not m or "//" in piece:
        return False
    return (root / m[1]).is_file() or "/" in m[1] or bool(re.search(r"\w\.[A-Za-z]\w*$", m[1]))


def split_evidence(text: str, root: Path) -> list[str]:
    """Items are separated by semicolons, but a semicolon inside a "seen:" sentence belongs to the sentence."""
    parts: list[str] = []
    for piece in (p.strip() for p in text.split(";")):
        in_sentence = parts and parts[-1].lower().startswith("seen:")
        if in_sentence and piece and not is_place(piece, root) and not piece.lower().startswith("seen:"):
            parts[-1] += "; " + piece
        elif piece:
            parts.append(piece)
    return parts


def bad_evidence(text: str, root: Path) -> str | None:
    """Why this evidence does not hold, or None."""
    parts = split_evidence(text, root)
    if not parts:
        return "a pass needs evidence"
    for part in parts:
        if part.lower().startswith("seen:"):
            if len(part[5:].split()) < 3:
                return f"{part!r} does not say what was looked at"
            continue
        m = re.fullmatch(r"(.+?):(\d+)(?:-(\d+))?", part)
        if not m:
            return f"{part!r} is neither path:line nor 'seen: ...'"
        path = (root / m[1]).resolve()
        if not path.is_relative_to(root.resolve()):
            return f"{m[1]} is outside the project"
        if not path.is_file():
            return f"{m[1]} does not exist"
        with path.open("rb") as f:
            lines = f.read().splitlines()
        first, last = int(m[2]), int(m[3] or m[2])
        if not 1 <= first <= last <= len(lines):
            return f"{m[1]} has {len(lines)} lines, not {last}"
        if not any(l.strip() for l in lines[first - 1:last]):
            return f"{part} is an empty line"
    return None


def check(review: Path, need: dict, level: int, root: Path):
    with review.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if missing := [c for c in COLUMNS if c not in (reader.fieldnames or [])]:
            raise ValueError(f"{review.name}: missing column {', '.join(missing)}")
        rows = [{c: (r[c] or "").strip() for c in COLUMNS} for r in reader]
    for r in rows:
        r["status"] = r["status"].lower()
    problems, seen = [], Counter(r["id"] for r in rows)
    problems += [f"{i}: listed {n} times" for i, n in seen.items() if n > 1]
    problems += [f"{i}: not a requirement in this scope (level {level})" for i in seen if i not in need]
    problems += [f"{i}: missing from the review" for i in need if i not in seen]
    for r in rows:
        if r["status"] not in STATUS:
            problems.append(f"{r['id']}: status {r['status']!r} is not one of {', '.join(STATUS)}")
        elif r["status"] == "pass":
            if why := bad_evidence(r["evidence"], root):
                problems.append(f"{r['id']}: {why}")
        elif r["status"] in ("fail", "na") and not r["note"]:
            problems.append(f"{r['id']}: {r['status']} needs a note saying why")
    return rows, problems


def report(need, rows, problems, level, only) -> str:
    count = Counter(r["status"] for r in rows)
    out = [f"# Security requirements review: ASVS 5.0.0 level {level}" + (f", only {only}" if only else ""), "",
           f"{len(need)} requirements: " + ", ".join(f"{count[s]} {s}" for s in STATUS) + ".", ""]
    if problems:
        out += ["This review is not finished: " + str(len(problems)) + " entries are missing or have no valid evidence.", ""]
    for status, title in (("fail", "Not met"), ("not-checked", "Not checked")):
        hit = [r for r in rows if r["status"] == status and r["id"] in need]
        if hit:
            out += [f"## {title}", ""] + [f"- **{r['id']}** (level {need[r['id']]['level']}) {need[r['id']]['requirement']}" + (f" *{r['note']}*" if r["note"] else "") for r in hit] + [""]
    out += ["Requirement text: OWASP ASVS 5.0.0, CC BY-SA 4.0. This is a self-review, not a certification."]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("list", "start", "check"):
        q = sub.add_parser(name)
        q.add_argument("--level", type=int, choices=(1, 2, 3), required=True)
        if name != "list":
            q.add_argument("--only", help="chapters or sections, for example \"V1.2 V6\"")
        if name == "list":
            q.add_argument("--chapter")
            q.add_argument("--search")
        elif name == "start":
            q.add_argument("--out", type=Path, required=True)
            q.add_argument("--skip", action="append", default=[], metavar="ID=REASON")
        else:
            q.add_argument("review", type=Path)
            q.add_argument("--root", type=Path, required=True)
            q.add_argument("--md", type=Path)
    a = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):            # the standard uses characters a Windows console code page lacks
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        need = requirements(a.level, getattr(a, "only", None))
        if a.cmd == "list":
            hits = [r for r in need.values() if (not a.chapter or under(r["id"], a.chapter.upper()))
                    and (not a.search or a.search.lower() in (r["requirement"] + r["section"] + r["chapter"]).lower())]
            for r in hits:
                print(f"{r['id']} [L{r['level']}] {r['section']}: {r['requirement']}")
            print(f"{len(hits)} of {len(need)} requirements at level {a.level}")
            return 0
        if a.cmd == "start":
            if a.out.exists():
                raise ValueError(f"{a.out} already exists; it is not overwritten")
            skip = {}
            for s in a.skip:
                prefix, _, why = s.partition("=")
                prefix = prefix.strip().upper()
                if not why.strip():
                    raise ValueError(f"--skip {s!r} needs a reason after =")
                if not any(under(i, prefix) for i in need):
                    raise ValueError(f"--skip {prefix}: nothing at level {a.level} has that id")
                skip[prefix] = why.strip()
            with a.out.open("w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow([*COLUMNS, "requirement"])
                n = 0
                for r in need.values():
                    why = next((v for k, v in skip.items() if under(r["id"], k)), "")
                    n += bool(why)
                    w.writerow([r["id"], "na" if why else "not-checked", "", why, r["requirement"]])
            print(f"{a.out}: {len(need)} requirements, {n} not applicable, {len(need) - n} to check")
            return 0
        if a.md and a.md.resolve() == a.review.resolve():
            raise ValueError("--md would overwrite the review")
        if not a.root.is_dir():
            raise ValueError(f"{a.root} is not a folder")
        rows, problems = check(a.review, need, a.level, a.root)
    except (ValueError, OSError) as e:
        print(f"usage error: {e}", file=sys.stderr)
        return 2
    for x in problems:
        print(f"FAIL {x}")
    for r in rows:
        if r["status"] == "fail":
            print(f"FAIL {r['id']}: not met: {r['note']}")
    count = Counter(r["status"] for r in rows)
    print(f"level {a.level}, {len(need)} requirements: " + ", ".join(f"{count[s]} {s}" for s in STATUS) + f"; {len(problems)} mistakes in the review")
    if a.md:
        try:
            a.md.write_text(report(need, rows, problems, a.level, a.only), encoding="utf-8")
        except OSError as e:
            print(f"usage error: {e}", file=sys.stderr)
            return 2
    return int(bool(problems or count["fail"] or count["not-checked"]))


if __name__ == "__main__":
    sys.exit(main())
