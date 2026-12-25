---
name: dependency-risk
description: Supply-chain check of a project's dependencies (package.json and package-lock.json, requirements.txt, uv.lock, poetry.lock, Cargo.lock) - known vulnerabilities and malicious packages from OSV with the version that fixes them, releases published in the last few days, look-alike package names, "latest" or any-version ranges, missing lockfiles, packages from links without a fixed commit, http downloads, missing integrity hashes and install scripts. Use before adding or updating a dependency, before a release, when reviewing a pull request that changes a lockfile, or after news of a hijacked npm or PyPI package.
metadata:
  short-description: Vulnerable, fake, too-new or unpinned dependencies
---

# Dependency risk

```
python scripts/dependency_risk.py DIR                 # offline: names, pins, lockfile, hashes, install scripts
python scripts/dependency_risk.py DIR --online        # also OSV vulnerabilities and release dates
```

Standard library only (TOML lockfiles need Python 3.11+). It installs nothing and runs no package code.
`--online` sends package names and versions to api.osv.dev, and direct dependency names to the npm or PyPI
registry. Packages locked to any other registry, or in requirements files where one names a company
index, are listed as `other-registry` and never sent. `--send-all-names` looks them up too: use it only when no name
is private. An index set only in `pip.conf` or an environment variable is not seen. Ask first if a
project uses private package names.

Exit codes: 0 no FAIL, 1 a FAIL, 2 nothing to check, 3 `--online` could not look something up: a service did not
answer, or packages come from another registry (never treated as a pass).

| id | Status | Means |
|---|---|---|
| malicious-package | FAIL | OSV lists this version as malware: remove it and rotate every key the machine could reach |
| known-vulnerability | FAIL critical/high, WARN lower | the line gives the first fixed versions |
| any-version, plain-http, install-script-download | FAIL | `latest` or `*`; http download; the project's own install script pipes a download to a shell |
| lookalike-name | WARN | one letter away from a very popular package |
| very-new-release | WARN | a direct dependency published less than 7 days ago |
| no-lockfile, not-pinned, no-hash, not-from-registry, extra-index | WARN | an install can bring different code than the one you tested |
| other-registry | WARN | packages from a company mirror or private registry: use that registry's own scanner |
| npm-placeholder | WARN | npm emptied this package; harmless, but remove it |
| install-scripts | INFO | packages that run code when installed |

## Act on it

1. Fix FAILs first: raise to the fixed version, renew the lockfile, run the project's own tests, then check again.
2. A vulnerability in a build-only tool matters less than one in code that serves users. Say which it is.
3. Do not take a major version jump only to silence a WARN. Show the user the breaking change.
4. pnpm, yarn and bun lockfiles are reported as not read: use `pnpm audit`, `yarn npm audit` or `bun audit`.

## Measured

- **Unit tests** (`tests/`, 17): risky and clean npm projects, workspaces, requirements files, TOML lockfiles, company mirrors, direct uv and Poetry packages, OSV alias merging
  and ranking, release age, and a dead service giving exit 3 instead of a pass.
- **Real project** (`claude-collab`, 2026-12-25): 20 FAIL and 39 WARN before the update, 0 FAIL and 3 WARN after. The first run
  called npm's empty `fs` placeholder malware; that is now its own WARN and a test.
- **Lift** (`evals/lockfile-review`, 2026-12-25): measured with `skill-eval` on Linux, haiku, 3 runs per arm: no difference (3 of 3 both ways). The case is offline, so it does not test the `--online` lookups.
