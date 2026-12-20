# Discovery profiles

A profile decides which files Chaperone reads and which checks apply.
Without `--profile` (or `CHAPERONE_PROFILE`) it's
[detected](#auto-detection) from the files in the target.

- **`default`**: a self-hosted agent install (config, `skills/`, logs,
  gateway, memory, sidecar secret files), in either of two config
  formats: [OpenClaw](#openclaw-openclawjson)'s `openclaw.json`, or
  [Chaperone's convention](#chaperones-config-convention) (`config.yaml`).
- **`mcp`**: [MCP server configs](#mcp---profile-mcp) (Claude Desktop,
  Claude Code, Cursor, VS Code, ...).
- **`claude-code`**: [Claude Code's settings](#claude-code---profile-claude-code)
  and its `.mcp.json`.

A check that doesn't apply to the profile, or to the config format, is
listed in the report's "Skipped" section rather than silently missing.

## OpenClaw (`openclaw.json`)

OpenClaw's config is `~/.openclaw/openclaw.json`, in JSON5 (comments and
trailing commas are fine). Chaperone reads its documented keys, checked
against docs.openclaw.ai on 2026-12-20:

| Keys                                                                         | Checks                                                              |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `gateway.bind`, `gateway.customBindHost`                                     | `CHAP-NET-001` gateway reachable beyond localhost (`lan`, `custom`) |
| `gateway.auth.mode`, `gateway.auth.token` / `password`                       | `CHAP-NET-002` auth off or weak; `CHAP-SEC-001` a literal secret    |
| `gateway.tls.enabled`                                                        | `CHAP-NET-003` TLS explicitly turned off                            |
| `channels.<provider>.dmPolicy` / `groupPolicy` (and `accounts`, `defaults`)  | `CHAP-INJ-006` a channel open to anyone                             |
| `tools.exec.mode` (or legacy `security` / `ask`), `tools.exec.host`, sandbox | `CHAP-AGY-009` host commands with no approval                       |
| `tools.elevated.enabled`, `tools.elevated.allowFrom.<provider>`              | `CHAP-AGY-010` elevated mode for any sender                         |

`CHAP-AGY-009` also flags OpenClaw's **default**: with no `tools.exec`
settings and no sandbox, OpenClaw runs host commands with no approval
(`security: "full"`, `ask: "off"`). It's Medium when left to the
default, High when set explicitly, and Critical when a channel is also
open to anyone, the same combination OpenClaw's own `openclaw security
audit` rates critical.

Not read yet: per-agent overrides (`agents.entries.<id>.tools.exec`) and
the exec approval allowlist, which OpenClaw keeps in its state database
rather than in `openclaw.json`. Running `openclaw security audit`
alongside Chaperone covers those.

The checks that read Chaperone's own convention keys (`trust.*`,
`logging.*`, the kill-switch file) don't run on an `openclaw.json`,
because it has no such keys; the report lists them as not applicable.
File permissions, git exposure, skills and logs are checked the same way
for both formats.

## Chaperone's config convention

There is no shared config schema across Clawdbot/Moltbot-style agents,
so for those Chaperone reads a documented convention of its own
(`config.yaml`, `.yml` or `.json`). Keys like `gateway.host`,
`channels.<name>.enabled`, `logging.level`, `logging.redact_secrets`,
`logging.audit.enabled`, `trust.mark_untrusted_input`,
`trust.auto_execute_links`, `trust.tool_allowlist` and `memory_dir` are
described per check in [CHECKS.md](../CHECKS.md), and `chaperone
explain <id>` shows the heuristic. Each check's "Config formats" line
says whether it applies to this convention, to OpenClaw, or to both.

## MCP (`--profile mcp`)

The [Model Context Protocol](https://modelcontextprotocol.io) server
config used by Claude Desktop, Claude Code, Cursor, VS Code and other
MCP clients:

```bash
chaperone scan --profile mcp .                # .mcp.json, mcp.json, claude_desktop_config.json, .vscode/mcp.json, .cursor/mcp.json
chaperone scan --profile mcp ~/.claude.json   # or any MCP config file directly
chaperone scan --profile mcp                  # current directory, else the first user-level config with servers
```

Without a path, the current directory's config is used; if it has none,
the first user-level config (Claude Desktop, then Cursor, then Claude
Code's `~/.claude.json`) that defines at least one server. Both the
`mcpServers` key and VS Code's `servers` key are read, along with the
per-project servers in `~/.claude.json`. Each
server's capabilities come from how it's launched:

- A shell run with `-c` (`bash -c "…"`, `cmd /c`, `pwsh -Command`) is
  shell execution (`CHAP-AGY-001`), and its command is checked for
  `curl … | sh` and friends (`CHAP-SUP-004`).
- The filesystem server rooted at `/`, `~`, `$HOME` or a drive root is
  unscoped filesystem access (`CHAP-AGY-002`).
- `docker run`/`podman run` with `--privileged`, `--cap-add=ALL`, a host
  namespace, or a bind mount of `/`, the Docker socket or `$HOME` is
  `CHAP-AGY-005`.
- A remote server on plaintext `http://` (not loopback) is
  `CHAP-NET-003`.
- A literal token in `env`, `headers` or `args` is `CHAP-SEC-001`.
- An unpinned package (`npx -y <pkg>` with no `@<version>`) is
  `CHAP-SUP-001`.

Checks with no MCP equivalent (gateway, channel and trust config) don't
run. A config that defines no servers counts as nothing scanned.

## Claude Code (`--profile claude-code`)

Reads `.claude/settings.json` (shared project), `.claude/settings.local.json`
(local) and, when no path is given, `~/.claude/settings.json` (user). The
project's `.mcp.json` is analyzed as in the `mcp` profile.

| Check          | Fires on                                                                                                                               |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `CHAP-AGY-006` | `permissions.defaultMode: "bypassPermissions"` (critical in user settings; low in project/local, where current Claude Code ignores it) |
| `CHAP-AGY-007` | an allow rule for every shell command (`Bash`, `Bash(*)`), or for an interpreter, downloader, or `rm`/`sudo` prefix (`Bash(python:*)`) |
| `CHAP-AGY-008` | an allow rule for every web fetch (`WebFetch`, `WebFetch(domain:*)`)                                                                   |
| `CHAP-SEC-009` | no `Read` deny rule for `.env` files or `~/.ssh`                                                                                       |
| `CHAP-SUP-008` | `enableAllProjectMcpServers: true`                                                                                                     |
| `CHAP-SUP-009` | a hook, `statusLine`, `fileSuggestion` or `apiKeyHelper` command that pipes a download into a shell or uses `sudo`                     |

A literal secret in an `env` block is `CHAP-SEC-001`. The settings keys
were checked against the Claude Code documentation on 2026-10-03; the
schema evolves, so please report anything that has drifted.

## Auto-detection

Without `--profile`, the files in the target decide: a config file
(`config.yaml`/`.yml`/`.json`, `openclaw.json`) or a `skills/` directory
means `default`, `.claude/settings*.json` means `claude-code`, and an
MCP config (`.mcp.json`, `.vscode/mcp.json`, ...) means `mcp`. The
report header says `Profile: mcp (detected)`. If the `default` format
and another profile both match, the scan stops and asks for `--profile`.
If nothing matches, the `default` profile runs.

## Windows

Chaperone runs on Windows, but Windows has no POSIX file modes, so the
checks about who can read or write a file (`CHAP-SEC-003`, `CHAP-SEC-004`,
`CHAP-SEC-006`, `CHAP-SEC-008`, `CHAP-OBS-004`) can't see that part
there. The report says so in its "Skipped" section rather than looking
clean. Their other grounds (git exposure, log level, literal secrets)
are still checked.
