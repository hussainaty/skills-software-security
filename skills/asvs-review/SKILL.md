---
name: asvs-review
description: Reviews an application against the numbered requirements of OWASP ASVS 5.0.0 (70 at level 1, 253 at level 2, 345 at level 3) with a line of code or an observed result as evidence for each, and a script that refuses missing, invented or unproven entries. Use when a client, tender or audit asks for ASVS, for a requirement-by-requirement security review before launch, or to turn security into a checklist for one part such as sign-in or file upload. For a quick automatic scan use secure-baseline.
metadata:
  short-description: Security requirements review with evidence (ASVS 5.0)
---

# ASVS review

Version 5.0.0 renumbered and rewrote the standard, so **numbers remembered from version 4 are wrong**. Always take the list from the script.
Standard library only.

## Steps

1. **Scope.** Level 1 for most small apps, 2 when it holds personal, health or payment data, 3 for critical systems. Levels add up. Review
   whole chapters or sections; say which ones were left out.
2. **List and start.**
   ```
   python scripts/asvs_review.py list  --level 1 --chapter V6.2
   python scripts/asvs_review.py start --level 1 --out review.csv --skip "V17=no WebRTC" --skip "V10=no OAuth server or client"
   ```
   `--skip` needs a true reason: search the code for the feature first. For part of the standard add `--only "V1.2 V6"` to `start` **and** `check`.
3. **Read each requirement word by word and look for what would break it**, not for what looks fine. Many have two halves ("current *and* new
   password"; `Secure` *and* a `__Secure-` or `__Host-` name). Half met is a fail.
4. **Fill `review.csv`:** `status` is `pass`, `fail`, `na` or `not-checked`.
   - A pass needs evidence: `path:line` (several with `;`), or `seen: what was run and what came back`.
   - A fail or na needs a note. A fail also deserves the line in `evidence`.
   - What cannot be seen from here (server settings, backups, company rules) stays `not-checked`. Never guess a pass.
5. **Check:**
   ```
   python scripts/asvs_review.py check review.csv --level 1 --root <project> --md report.md
   ```
   Exit 0 only when every requirement is there, every pass has evidence that exists, and nothing failed or is left open; 1 otherwise; 2 usage error.
   The script proves that evidence exists, not that it is right: reread the lines behind each pass.
6. **Report** what is not met first, then what was not checked. It is a self-review, not a certification.

The requirement list in `references/asvs-5.0.0/` is OWASP's, unchanged in wording, under CC BY-SA 4.0 (see `NOTICE.md` there).

## Measured

- **Unit tests** (`tests/`, 11): 70, 253 and 345 requirements per level, scope by section, evidence that is missing, outside the project, past the end of the file
  or on an empty line, duplicate, missing and invented ids, notes, no overwriting, output on old Windows code pages.
- **Lift** (`evals/members-app`, 2026-12-26, haiku, 6 runs per arm, one run in each blocked by the sandbox and left out): 5 of 5 fully right with the skill, 0 of 5 without.
  Without it every run listed wrong requirements and missed the cookie-name rule that is new in 5.0; most also missed one to three broken password rules. Slightly faster too (median 58 s against 73 s).
  One small app and one model; the case covers 14 requirements, not a whole level.
