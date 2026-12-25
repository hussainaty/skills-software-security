---
name: agent-and-mcp-safety
description: Read-only safety audit of AI-agent setups - MCP server lists (.mcp.json, Claude, Cursor, Codex and desktop configs), agent settings and hooks, installed skills and instruction files (CLAUDE.md, AGENTS.md, SKILL.md) - for unpinned or @latest MCP packages, plain-http remote servers, privileged containers, literal secrets in config, curl-pipe-to-shell installs, permission bypass modes, blanket shell permissions, hooks that call the network, skill scripts that read credential stores or send environment variables out, hidden Unicode and instruction-override phrases. Use before installing a new MCP server, plugin or skill, when auditing ~/.claude or a repo's agent config, or after a supply-chain scare.
metadata:
  short-description: Audit MCP servers, agent settings, hooks and skills
---

# Agent and MCP safety

An MCP server or skill runs with the agent's access to files, shells and accounts. Most incidents come
from a few patterns: a package that updates itself, a secret pasted into a config file, a hook or script
that downloads and runs code, permissions switched off, or text the user cannot see. This skill finds them.
It only reads files, never prints secret values, and uses the standard library only.

## Run

```
python scripts/agent_safety.py <dir-or-file> [more ...] [--json out.json]
python scripts/agent_safety.py ~/.claude ~/.codex .            # your own setup plus the current project
```

Reads JSON configs and Codex `config.toml` (Python 3.11+; older versions say the servers were not checked).
Exit codes: 0 no FAIL, 1 a FAIL, 2 a path does not exist. History, logs, caches, plugin caches, tests,
docs and fixtures are skipped; files are chosen by name before they are read.

| id | Status | Means |
|---|---|---|
| mcp-unpinned | FAIL `@latest`, WARN no version | `npx`/`uvx`/`bunx` server without an exact version, also behind `cmd /c`, `powershell -Command` or `sh -c` |
| mcp-plain-http | FAIL | remote server URL is `http://` (localhost is fine) |
| mcp-docker | FAIL | `--privileged`, host network, `/` or the Docker socket mounted |
| secret-in-config | FAIL | a token or key written literally in `env`, `headers`, a URL parameter, args, allow rules or settings (placeholders like `${VAR}` are fine) |
| pipe-to-shell, hook-pipe-to-shell | FAIL | `curl ... \| sh`, `irm ... \| iex`, `base64 -d \| sh` |
| bypass-permissions | FAIL | `defaultMode: bypassPermissions`; Codex `approval_policy = "never"` with `danger-full-access` |
| broad-allow | WARN | `Bash(*)`, `PowerShell`, or pre-approved `curl`, `rm`, `git push`, `ssh`, `sudo` |
| auto-project-mcp, hook-network | WARN | every project's MCP servers start unasked; a hook calls the network |
| env-exfil | FAIL | a script posts the whole environment to a URL |
| reads-credentials, disable-safety | WARN | a script opens `~/.ssh`, `~/.aws/credentials`, `.netrc` and similar, or passes a bypass flag |
| hidden-unicode | FAIL in CLAUDE.md/AGENTS.md/SKILL.md, WARN elsewhere | zero-width or direction-override characters |
| injection-phrase | WARN | "ignore previous instructions" and similar in an instruction file, when not quoted as an example |

Lines that only *detect* these patterns (regexes, `grep`, comparisons, lists of names, sentences saying a
thing is refused) are not counted, so security tools do not flag themselves.

## How to use the result

1. Before adding an MCP server, run the audit on its config snippet and pin the version you reviewed.
2. A `secret-in-config` FAIL means the secret is already on disk in plain text: move it to an environment
   variable or the OS secret store, and rotate it with `secret-scan-and-rotate` if the file was ever shared.
3. WARNs are leads, not verdicts: open the line, say what it does, and let the user decide.
4. Never change the user's settings or uninstall anything from this audit without asking.

## Measured

- **Unit tests** (`tests/`, 11): a risky `.mcp.json` (unpinned, `@latest`, literal token, plain http, privileged
  container, value masked), risky settings and hooks (bypass mode, `Bash(*)`, curl-pipe hook, Codex no-sandbox),
  a malicious skill (hidden Unicode, injection phrase, env exfiltration, SSH key read), a safe setup with no
  findings, wrapped launch commands, Codex servers, one skill as the target, no secret in any message, and guard scripts and refusals that must not be flagged.
- **Real setup:** `~/.claude`, `~/.codex` and an MCP library file on this machine: the first version raised 147 FAIL
  and 87 WARN, almost all from security tools' own tests and pattern lists. After the fixes: 0 FAIL, 8 WARN, each
  a script that checks for bypass flags or credential files (worth a glance, not a risk). Runs in about 40 s to 100 s.
- **Lift** (`evals/new-setup`, 2026-12-25): measured with `skill-eval` on Linux, haiku, 6 runs per arm: 5 of 6 fully right with the skill, 3 of 6 without. The misses without it were the invisible characters; the one miss with it never opened the skill and saved its report in the wrong folder.
