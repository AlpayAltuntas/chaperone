# Chaperone

[![CI](https://github.com/AlpayAltuntas/chaperone/actions/workflows/ci.yml/badge.svg)](https://github.com/AlpayAltuntas/chaperone/actions/workflows/ci.yml)

Chaperone is a command-line security scanner for self-hosted personal AI
agents. It audits an agent's local install (its config, its skills, its
gateway, its MCP servers) and produces a prioritized, OWASP-mapped report
of what's dangerous, why it matters, and how to fix it. Think of it as a
linter for your AI agent's security posture.

It runs offline, reads only, and never prints a secret.

## Why

Self-hosted agents (OpenClaw, Clawdbot/Moltbot-style assistants, Claude
Code with MCP servers, and similar) run on your machine, read your
messages, keep memory, and **take real actions** through skills and
tools: shell commands, file writes, API calls. Put an LLM, broad local
access and untrusted inbound messages together and small setup mistakes
become serious: plaintext API keys, a gateway listening on every
interface, a chat channel anyone can message wired to a tool that runs
any command. Chaperone finds those in your own install and tells you
what to change.

**Chaperone is a defensive tool.** It audits the setup you point it at,
on your own machine, read-only. It has no exploitation features. See
[Security & ethics](#security--ethics).

## Install

```bash
npm install -g @alpay_altuntas/chaperone
```

Requires Node.js ≥ 22.12. Works on macOS, Linux and Windows.

## Scan

```bash
chaperone scan ~/.openclaw   # or wherever your agent's config lives
chaperone scan               # the current directory, if it holds an install
```

Without a path, Chaperone scans the current directory when it holds an
agent install, and otherwise looks in the usual install locations
(`~/.openclaw`, `~/.clawd`, `~/clawd`, ...), saying which one it used.
It recognizes three kinds of setup and picks the right one itself:

- **Agent installs**: OpenClaw's `openclaw.json`, or a Clawdbot/Moltbot-style
  `config.yaml` with `skills/`.
- **MCP server configs**: `.mcp.json`, Claude Desktop, Cursor, VS Code
  (`--profile mcp`).
- **Claude Code settings**: `.claude/settings*.json` (`--profile claude-code`).

See [docs/PROFILES.md](docs/PROFILES.md) for what's read in each.

Other commands:

```bash
chaperone checks                 # every check: id, title, severity
chaperone explain CHAP-SEC-001   # what a check detects, how, and how to fix it
chaperone fix CHAP-SEC-001 .     # propose a fix (writes only with --dry-run --write)
chaperone init                   # write a starter .chaperonerc.json
chaperone scan --help            # every flag
```

## Reading the report

Findings come grouped by severity, critical first. Each says what's
wrong, where (file, line and config key or skill, relative to the
install), the OWASP LLM Top 10 mapping, and what to do. Several findings
of one check share a heading. Here is a deliberately insecure sample
install ([`test/fixtures/vulnerable-agent`](test/fixtures/vulnerable-agent)),
trimmed:

```
Chaperone scan report
Target: ~/clawd
Profile: default (detected)
Vulnerability data: OSV snapshot 2026-10-04 (606 advisories)
Scanned at 2026-12-20T14:53:11.674Z — chaperone v1.0.0

CRITICAL (5)

  [CHAP-AGY-001] Unrestricted shell execution — 3 findings
    OWASP: LLM08: Excessive Agency
    Remediation: Constrain the skill to an explicit command allowlist, require confirmation for shell actions, or sandbox its execution.
    - Skill 'command-relay' can execute arbitrary shell commands with no detected command allowlist or confirmation gate. Seen at index.js:9 (child_process.exec).
      Location: skills/command-relay/index.js:9 (command-relay)
    - Skill 'py-cache-cleaner' can execute arbitrary shell commands with no detected command allowlist or confirmation gate. Seen at index.py:9 (subprocess.run).
      Location: skills/py-cache-cleaner/index.py:9 (py-cache-cleaner)
    - ...

  [CHAP-NET-001] Gateway bound beyond localhost
    The gateway is bound to '0.0.0.0', not localhost, making it reachable from other hosts on the network.
    Location: config.yaml:16 (gateway.host)
    OWASP: LLM06 / general
    Remediation: Bind the gateway to 127.0.0.1/localhost; put anything that must be remote behind a tunnel with authentication.

HIGH (19)

  [CHAP-SEC-001] Plaintext secrets in config — 2 findings
    OWASP: LLM06: Sensitive Information Disclosure
    Remediation: Move this value to an environment variable or a secrets manager and reference it indirectly in config (e.g. ${VAR} or env:VAR).
    - Config field 'llm.api_key' holds a literal secret value (sk-…wxyz) instead of an environment-variable reference.
      Location: config.yaml:6 (llm.api_key)
    - ...

  ...

Summary: 38 findings (5 critical, 19 high, 13 medium, 1 low, 0 info) — posture score 0/100 (F)
Inspected 16 paths, skipped 2.
```

The secret is masked (`sk-…wxyz`) in every format. The posture score
starts at 100 and loses points per finding by severity. The "Skipped"
section (not shown) lists anything that couldn't be read and any check
that doesn't apply, so an incomplete scan never looks clean.

Try it on the samples in a clone of this repository:

```bash
chaperone scan test/fixtures/vulnerable-agent   # deliberately insecure: F
# The hardened twin, set up as a real install would be:
cp -R test/fixtures/clean-agent /tmp/clean-agent
chmod 600 /tmp/clean-agent/config.yaml /tmp/clean-agent/logs/agent.log
ANTHROPIC_API_KEY=x TELEGRAM_BOT_TOKEN=x GATEWAY_AUTH_TOKEN=x chaperone scan /tmp/clean-agent   # A
```

## Common options

```bash
chaperone scan ~/clawd --only CHAP-SEC-001,CHAP-NET-001   # just these checks
chaperone scan ~/clawd --skip CHAP-SUP-003                # all but these
chaperone scan ~/clawd --min-severity high                # show only high and critical
chaperone scan ~/clawd --format json --output report.json # save instead of print
chaperone scan ~/clawd --fail-on critical                 # exit 1 only on criticals
```

Formats: `console` (default), `json` ([schema](schema/report.schema.json)),
`sarif` (GitHub code scanning), `markdown` (PR comments), `gha` (inline
Actions annotations), `html` (a self-contained shareable page).

`scan` exits `1` when a finding meets `--fail-on` (default `high`), and
also when no installation was found, so "nothing scanned" is never
mistaken for "nothing found". Usage errors exit `1` with `error: …`;
`2` means a bug in Chaperone.

To silence an accepted finding for good, or until a date, use
`.chaperonerc.json`; to fail only on findings new since a saved report,
use `--baseline`. Both are in [docs/USAGE.md](docs/USAGE.md), along with
every flag, a GitHub Actions example, scanning several installs at once,
scanning a container, and guided fixes.

## Documentation

| Page                                           | What's there                                               |
| ---------------------------------------------- | ---------------------------------------------------------- |
| [docs/USAGE.md](docs/USAGE.md)                 | Every flag, exit codes, CI, suppressions, baselines, `fix` |
| [docs/PROFILES.md](docs/PROFILES.md)           | OpenClaw, Chaperone's config convention, MCP, Claude Code  |
| [CHECKS.md](CHECKS.md)                         | Every check: what it detects, how, severity, remediation   |
| [docs/PLUGINS.md](docs/PLUGINS.md)             | Writing your own checks                                    |
| [docs/STABILITY.md](docs/STABILITY.md)         | What 1.x promises not to break                             |
| [docs/MIGRATING-1.0.md](docs/MIGRATING-1.0.md) | Upgrading from 0.6                                         |
| [CHANGELOG.md](CHANGELOG.md)                   | What changed in each release                               |
| [DECISIONS.md](DECISIONS.md)                   | Why things are the way they are                            |

## Security & ethics

Hard rules Chaperone holds itself to:

1. **Read-only.** `chaperone scan` never writes, moves or deletes a file
   in the target, whatever the flags. The separate `chaperone fix`
   command writes only with `--write`, which requires `--dry-run`, so
   the change is always shown right before it's made.
2. **No network.** No Chaperone command opens a network connection or
   starts another process; a test fails the build if a scan does.
   Vulnerability matching uses a bundled offline snapshot. To check for
   a newer Chaperone, run `npm outdated -g @alpay_altuntas/chaperone`.
3. **No exfiltration.** What Chaperone reads stays local, reports go
   only where you direct them, and secrets are masked in all output.
4. **Defensive only.** Chaperone finds weaknesses in your own setup so
   you can fix them. It has no exploitation, attack or message-sending
   capability, and won't grow one.
5. **Clear provenance.** Every report says what was and wasn't
   inspected, so you don't over-trust an incomplete scan.
6. **Plugins are your call.** `--plugin` runs third-party code with no
   sandbox. The rules above are what Chaperone itself holds to; a plugin
   you load is a separate trust decision, and Chaperone warns every time
   one loads.

Found a vulnerability in Chaperone? See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
