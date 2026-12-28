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
| `asvs-review` | done | Goes through OWASP ASVS 5.0.0 requirement by requirement and refuses a pass without evidence |
| `threat-model-lite` | not built | A one-page threat model has no pass/fail result to test, and `secure-baseline` already covers the checks it would list |
| `static-analysis-triage` | not built | Claude Code's own `/security-review` and `/code-review` already do this; it would need Semgrep or CodeQL installed to add anything |

## Measured (2026-12-25)

| Skill | Unit tests | Real projects | Lift with `skill-eval` (haiku, on Linux) |
|---|---|---|---|
| `secret-scan-and-rotate` | 29 pass: key formats, history-only keys and files, quoted JSON names, non-ASCII paths, monorepo subfolders, git-ignored local `.env` as info, masking, Supabase anon vs service_role keys, history reported as not scanned instead of "clean" | Umbrella and all 10 area repos, each with full history: 0 findings | 3 runs per arm: no difference (3 of 3 both ways), even for the token that exists only in git history. |
| `secure-baseline` | 16 pass: 14 planted problems found by id, clean project passes, no false alarms on test files, ignored `.env`, server-side service_role, non-Supabase SQL, multi-stage Dockerfiles; headers against a local server | Two real projects: 0 FAIL, 2 WARN each, after fixing 2 false alarms the first real run found | 3 runs per arm: no difference (3 of 3 both ways). The case gives no shell, so it tests this text and not the script. |
| `agent-and-mcp-safety` | 11 pass | The author's own agent setup: 147 FAIL and 87 WARN in the first version, nearly all false alarms; 0 FAIL and 8 WARN after fixing the rules | 6 runs per arm: 5 of 6 fully right with the skill, 3 of 6 without. The misses without it were the invisible characters; the one miss with it never opened the skill and saved its report in the wrong folder. |
| `dependency-risk` | 17 pass | `claude-collab`: 20 FAIL and 39 WARN before its update, 0 FAIL and 3 WARN after | 3 runs per arm: no difference (3 of 3 both ways). The case is offline, so it does not test the `--online` lookups. |
| `asvs-review` | 12 pass | None yet | 6 runs per arm, one in each blocked by the test sandbox: 5 of 5 fully right with the skill, 0 of 5 without. Without it, runs listed wrong requirements and missed the cookie-name rule that is new in 5.0. |

What the skills add even where the lift is zero: the same answer on every run, a CI or pre-commit check that needs no model, git history, and live headers.

## External tools

Larger security tools that are their own projects. Links only: nothing here is copied into this repo, installed, vendored or tested.

| Tool | Licence | What it is | Needs |
|---|---|---|---|
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Apache-2.0 | An autonomous red-team (penetration-testing) agent: an AI that plans and carries out an engagement against a target, with red and blue modes. The installable release is a terminal CLI on a Docker Compose stack; `pip install decepticon` is a client SDK that still needs those runtime services and a model key. | Docker with Compose v2, Python 3.13+, your own LLM API key (provider charges apply) |

**Only on systems you own or have written permission to test.** This is an offensive tool that acts on a target by itself; running it against anything else is illegal. Our own skills in this repo are the opposite kind — read-only checks on your own code, keys and dependencies. Keep this as a pointer; if you ever want to use it, do it in a lab or an authorised engagement, never from this machine's accounts.

## Check

```
python tools/validate_skills.py
python tools/skill_pack.py verify
```

Further reading: [Trail of Bits skills](https://github.com/trailofbits/skills) (CC BY-SA 4.0), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OSV](https://osv.dev/).
