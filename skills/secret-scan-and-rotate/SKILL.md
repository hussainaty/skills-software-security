---
name: secret-scan-and-rotate
description: Finds leaked secrets (API keys, tokens, passwords, private keys, .env files) in a project's current files AND its whole git history, always printing values masked, then walks through replacing each leaked key without breaking the app. Use when the user asks whether a repo is safe to publish, before making a repo public, after a key may have leaked, when a provider emails about an exposed key, or as part of a security baseline.
metadata:
  short-description: Find leaked keys in files and git history, then rotate them
---

# Secret scan and rotate

A key deleted from the code is still leaked: it remains in git history, forks and caches.
The only fix is to **rotate** it, meaning issue a new key and revoke the old one.

## 1. Scan

```
python scripts/secret_scan.py <project-dir> --json findings.json
```

- **What it scans:** the working files, plus every commit on every branch (`git log --all -p`).
- **Exit codes:** 0 clean, 1 findings, 2 bad input, 3 files clean but history not (fully) scanned. No installs needed.
- **History status is always printed:** either the number of commits scanned, or `history NOT scanned` with the reason (git missing, a refused or unreadable repo, git falling back to a parent repo). A shallow clone is flagged too. In CI, check out the full history first (GitHub Actions: `fetch-depth: 0`); otherwise old leaks are invisible.
- **What it looks for:**
  - provider formats: AWS, GitHub, GitLab, Slack, Stripe live, Google, OpenAI, Anthropic, Supabase `sb_secret_` keys, and JWTs. A JWT whose role is `service_role` is named as such; a Supabase `anon` JWT and `sb_publishable_` keys are public by design and are not reported;
  - private-key blocks;
  - URLs with an embedded password;
  - `.env`, `.pem`, `id_rsa` and `credentials.json` files (`.env.example` is fine);
  - high-entropy values assigned to names like `api_key`, `secret`, `token` or `password`.
- **`(history only)`** marks a key that is gone from the files but still in history. It still needs rotating.
- **Git-ignored local files** (like your own `.env`) are listed as info, not as leaks, because they never left the machine.
- **A subfolder** of a bigger repo works: only that folder's history is scanned.
- **Submodules have their own history.** Scanning a parent repo doesn't cover them; the scan says how many there are, so scan each one.
- **An allowed line covers its history too:** once a value is marked `secret-scan: allow`, earlier commits of the same value aren't reported.
- **Values are masked.** Provider keys show only their public prefix (such as `AKIA` or `ghp_`) plus `********`; passwords and generic secrets are fully masked. Never print, paste or log a full secret, including in your reply to the user.
- **A documented test key is fine:** add `secret-scan: allow` on that line, with a reason.

Rules for the scan itself:
- Scan only the project the user named, never a whole drive or home folder. Those hold the user's private files.
- If the user wants a second opinion, `gitleaks` and `trufflehog` are good free scanners. Install them only with the user's OK.

## 2. Triage each finding

| Finding | Action |
|---|---|
| Live key, in files or history | Rotate now (step 3), whether or not the repo is public |
| Test-mode, fake or example key | Confirm with the user, then mark `secret-scan: allow` with the reason |
| `.env` or key file tracked by git | Remove it from git (`git rm --cached`), add it to `.gitignore`, rotate what it held |
| False positive | Mark it allowed with the reason; if a rule is noisy, say so |
| Google `AIza` browser key (Firebase web config) | Meant to ship in the app, but restrict it in Google Cloud by HTTP referrer and API, and check the database rules. Rotate only if it was unrestricted |

## 3. Rotate without breaking the app

Follow [references/rotate.md](references/rotate.md). The order matters:
1. Create the new key.
2. Deploy it.
3. Verify the app works.
4. Revoke the old key.
5. Check the provider's logs for use you don't recognise.

Rotating is outward-facing. The user does steps 1 and 4 in the provider's dashboard, or gives explicit approval for each step. Never paste a new key into chat or into files that git tracks.

## 4. Stop it happening again

- Keep secrets in environment variables or the platform's secret store. Keep `.env` in `.gitignore`, with a committed `.env.example` holding placeholder values.
- Add the scan as a pre-commit hook or CI step that fails on findings.
- Turn on GitHub secret scanning and push protection for the repo.
- Rewriting history (`git filter-repo`) is optional and comes only after rotating. It rewrites every commit hash: forks and clones keep the old history, so it never replaces rotation. Ask before doing it.

## Measured

- **Unit tests** (`tests/`, 29): planted keys in 4 formats; keys and `.env` files present only in history; quoted JSON key names; non-ASCII paths; a subfolder of a larger repo; git-ignored local `.env` reported as info, not as a leak; masking in output and JSON; a clean project; the allow comment; Supabase anon vs service_role JWTs and new `sb_secret_` keys; allowed values in history; failed, fallback and shallow history reported instead of "clean".
- **Real-repo check:** the umbrella repo and each of its 10 area repos were scanned separately, with full history (2 to 46 commits each): 0 findings. That came after fixing a false positive on `DEFAULT_AUTHORING_SOURCE = PACKAGE_ROOT.parent`.
- **Lift** (`evals/leak-in-history`, 2026-12-25): measured with `skill-eval` on Linux, haiku, 3 runs per arm: no difference (3 of 3 both ways), even for the token that exists only in git history.
