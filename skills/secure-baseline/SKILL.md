---
name: secure-baseline
description: Runs a security baseline on a small web or app project and reports each check as PASS, FAIL, WARN or SKIP with an id - leaked secrets in files and git history, .env handling, lockfiles, debug mode, Supabase service_role keys in frontend code, tables without row-level security, open Firebase rules, CORS with credentials, disabled JWT or TLS checks, SQL built from strings, root containers, unsafe GitHub Actions, and (with a URL) the live site's security headers and cookies. Use before launching or publishing, when the user asks "is my app secure", "are we too small to be hacked", or for a periodic check of a small project.
metadata:
  short-description: Pass/fail security checklist for small projects
---

# Secure baseline

Small projects get attacked by automated scanners, not by people who chose them. Scanners
look for the same few mistakes everywhere, so a short checklist catches most of the real risk.
Each check below runs as code and gives a pass, fail, warn or skip with an id. It is not an opinion.

## Run

```
python scripts/baseline.py <project-dir> [--url https://the-users-own-site] [--online] [--json out.json]
```

- **Exit codes:** 0 means no FAIL, 1 means at least one FAIL. Standard library only.
- **`--url`:** makes one GET request to the live site to read its headers and cookies. Use only the user's own site.
- **`--online`:** also runs `npm audit` and `pip-audit` if they are installed. Both contact their vulnerability databases.
- **The `secrets` check** uses `secret-scan-and-rotate` when it is installed next to this skill. Values are always masked. It says whether git history was scanned; when history couldn't be scanned or the clone is shallow, it gives WARN, never PASS.
- **Test and fixture folders are skipped** for code patterns, so planted examples don't count as findings.

| id | FAIL or WARN when |
|---|---|
| secrets | A key, token, private key or `.env` file is in the files or git history |
| gitignore-env | A `.env` file exists and isn't ignored (FAIL); no ignore rule yet (WARN) |
| lockfile-node, pinned-python | No lockfile; Python requirements with no version bound |
| debug-mode | `DEBUG = True` or `debug=True` in committed code |
| service-role-in-frontend | A Supabase `service_role` key is referenced in frontend folders (server routes such as `app/api/` are fine), or anywhere behind a public env prefix (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` and others). It bypasses row-level security |
| supabase-rls | A migration creates a table but never enables row-level security on it |
| firebase-open-rules | `allow read, write: if true` |
| cors-wildcard-credentials | `origin: '*'` together with credentials |
| jwt-unverified, tls-verify-off | Signature, expiry or certificate checks turned off |
| sql-string-building | SQL built with f-strings, `${}` or `+` |
| docker-user | A Dockerfile with no non-root `USER` |
| ci-pr-target, ci-pinned-actions | `pull_request_target` checking out PR code; third-party actions not pinned to a SHA |
| hdr-*, cookies | Missing HSTS, CSP, nosniff, Referrer-Policy or framing protection; cookies without Secure, HttpOnly and SameSite |

## Then

1. **Report** every FAIL first, with the file and line, then the WARNs. Give the counts exactly as printed.
2. **Fix the FAILs** with the user. For secrets, rotate first (`secret-scan-and-rotate`). For RLS, enable it and write a policy per table. Test with the anon key that a stranger can't read other users' rows.
3. **Explain each WARN.** Some are a choice (a root container in a throwaway job), so say why each matters, and let the user decide.
4. **Rerun** until there are no FAILs, and keep the JSON as the record.
5. **Know the limits.** A PASS here is not a penetration test. Logic bugs (user A reading user B's data through your own API) need a test written for that app: an access-control test that signs in as two users.

Scope: only the project and site the user named. Never scan other people's sites; `--url` is for the user's own deployment.

## Measured

- **Unit tests** (`tests/`, 16):
  - planted problems give the expected FAIL or WARN by id;
  - RLS names the exact table;
  - a clean project gives no FAIL and no WARN;
  - test files and a missing `.env` don't produce false failures;
  - headers are checked against a local test server.
- **Real projects:**
  - This skills repo gave 0 FAIL, 2 WARN: no .env rule, and a vendored Dockerfile running as root.
  - An engineering proof of concept gave 0 FAIL, 2 WARN. Both runs came after fixing two false alarms that the first real run exposed. A code review then found 9 more edge cases (ignored `.env`, `.env.local` rules, server-side service_role, non-Supabase SQL, multi-stage Dockerfiles and others); each now has a test.
- **Lift:** not measured yet. The read-only eval case can't run the script, so the with-skill arm only reads this text. It scored 1.00 with and without, which shows a small repo is easy to review by reading, not that the script adds nothing. A case that grants a shell needs Linux or macOS.
