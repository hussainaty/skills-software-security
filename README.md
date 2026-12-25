# Software security

Area 10 of 10 under [ai-agent-skills](https://github.com/hussainaty/ai-agent-skills), which installs every area together.

Everyday security for small projects: the checks a solo developer or small team can run on their own code, keys, dependencies and AI agents. Every check is a command with a pass/fail result, not an opinion. Each skill's lift is to be measured with `skill-eval` (in skills-ai-agents) against a run without it; the table below says where that measurement stands.

Skills:

| Skill | Status | What it does |
|---|---|---|
| `secret-scan-and-rotate` | done | Finds keys in files and git history (values masked) and gives the steps to replace a leaked key without breaking the app |
| `secure-baseline` | done | Checklist audit: secrets, dependencies, sign-in and sessions, security headers, database and storage access, backups, admin accounts |
| `dependency-risk` | done | Known vulnerabilities and malware (OSV), look-alike names, very new releases, missing pins, hashes and lockfiles |
| `agent-and-mcp-safety` | done | Audits MCP servers, agent settings, hooks and skills: unpinned servers, keys in config, bypass modes, hidden text |
| `threat-model-lite` | not built | A one-page threat model has no pass/fail result to test, and `secure-baseline` already covers the checks it would list |
| `static-analysis-triage` | not built | Claude Code's own `/security-review` and `/code-review` already do this; it would need Semgrep or CodeQL installed to add anything |

## Measured (2026-12-25)

| Skill | Unit tests | Real projects | Lift with `skill-eval` (haiku, 3 runs per arm) |
|---|---|---|---|
| `secret-scan-and-rotate` | 28 pass: key formats, history-only keys and files, quoted JSON names, non-ASCII paths, monorepo subfolders, git-ignored local `.env` as info, masking, Supabase anon vs service_role keys, history reported as not scanned instead of "clean" | Umbrella and all 10 area repos, each with full history: 0 findings | Not measured yet. The case that needs a shell (`leak-in-history`) can't run on Windows, where `plugin eval` refuses unsandboxed shells; it needs Linux or macOS. The advice-only case was too easy (1.00 with and without) and was dropped |
| `secure-baseline` | 16 pass: 14 planted problems found by id, clean project passes, no false alarms on test files, ignored `.env`, server-side service_role, non-Supabase SQL, multi-stage Dockerfiles; headers against a local server | Two real projects: 0 FAIL, 2 WARN each, after fixing 2 false alarms the first real run found | Not measured yet. The read-only `launch-readiness` case can't run the script (no shell), so it only tests the checklist text: 1.00 with and without. In a small repo the model spots these 5 problems by reading. A shell case needs Linux or macOS |
| `agent-and-mcp-safety` | 5 pass | The author's own agent setup: 147 FAIL and 87 WARN in the first version, nearly all false alarms; 0 FAIL and 8 WARN after fixing the rules | Not measured yet |
| `dependency-risk` | 10 pass | `claude-collab`: 20 FAIL and 39 WARN before its update, 0 FAIL and 3 WARN after | Not measured yet |

What the skills add, even without measured lift: the same answer on every run, a CI or pre-commit check that needs no model, git history, and live headers.

## Check

```
python tools/validate_skills.py
python tools/skill_pack.py verify
```

Further reading: [Trail of Bits skills](https://github.com/trailofbits/skills) (CC BY-SA 4.0), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OSV](https://osv.dev/).
