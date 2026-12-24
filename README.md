# Software security

Area 10 of 10 under [ai-agent-skills](https://github.com/hussainaty/ai-agent-skills), which installs every area together.

Everyday security for small projects: the checks a solo developer or small team can run on their own code, keys, dependencies and AI agents. Every check is a command with a pass/fail result, not an opinion, and every skill is measured with `skill-eval` (in skills-ai-agents) against a run without it.

Planned skills:

| Skill | Status | What it does |
|---|---|---|
| `secret-scan-and-rotate` | building | Finds keys in files and git history (values masked) and gives the steps to replace a leaked key without breaking the app |
| `secure-baseline` | building | Checklist audit: secrets, dependencies, sign-in and sessions, security headers, database and storage access, backups, admin accounts |
| `dependency-risk` | planned | Known vulnerabilities, look-alike package names, abandoned packages (`npm audit`, `pip-audit`, OSV) |
| `agent-and-mcp-safety` | planned | Prompt injection, over-broad tools and token leaks in AI agents and MCP servers |
| `threat-model-lite` | planned | One-page threat model: what to protect, from whom, and which check covers it |
| `static-analysis-triage` | trial first | Semgrep/CodeQL findings filtered by AI, kept only when they repeat across runs |

Skills are added here only when one is written and tested; this repo stays a scope note until then.

Further reading: [Trail of Bits skills](https://github.com/trailofbits/skills) (CC BY-SA 4.0), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OSV](https://osv.dev/).
