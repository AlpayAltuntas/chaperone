# Chaperone check catalog

This catalog lists every check Chaperone implements — the original set
from the original build specification (v1 Phase 3), plus checks added
since (see `docs/history/` and `DECISIONS.md`). **Generated from the
`ALL_CHECKS` registry** (`src/checks/index.ts`) by `npm run
docs:checks` — do not hand-edit; CI (`npm run docs:checks:check`) fails
the build if this file is stale relative to the registry.

Run `chaperone scan <path>` to run every check below against an install.
`chaperone explain <check-id>` prints one check's full detail from the
same source this file is generated from.

Config keys are written in snake_case below (`trust.auto_execute_links`),
but the camelCase and kebab-case spellings of the same key
(`autoExecuteLinks`, `auto-execute-links`) are read identically. If a
section holds more than one spelling, the snake_case one wins.

## Posture score

Start at 100 and subtract a weight per finding, by severity, then round
and floor at 0. Repeats of the same check diminish: within one check, the
most severe finding costs its full weight, each further one half the
previous (w, w/2, w/4, ...), and the check's total is capped at twice its
largest weight. So one problem repeated across ten skills costs at most
2× its weight, and the score keeps moving as you fix things. This is
scoring version 2 (`summary.scoreVersion` in the JSON report); version
1 subtracted the full weight for every finding.

| Severity | Weight |
| -------- | -----: |
| Critical |     25 |
| High     |     15 |
| Medium   |      7 |
| Low      |      3 |
| Info     |      0 |

`info`-severity findings (currently only ever an internal check-error
record — see `engine/index.ts`) never affect the score. The score maps to
a letter band:

| Score  | Band |
| ------ | :--: |
| 90–100 |  A   |
| 75–89  |  B   |
| 60–74  |  C   |
| 40–59  |  D   |
| 0–39   |  F   |

Available in the JSON reporter's `summary.score`/`summary.band` (`--format
json`), and in the console reporter's summary line (`— posture score
X/100 (band)`, added in Phase 7 alongside `--quiet`/`--summary-only`).

**A note on CHAP-SUP-003:** its deliberately weak v1 heuristic (see below)
fires on essentially any skill with a `package.json`. It's `Info`
severity, not `High` — demoted so a signal this weak can't drag down a
genuinely hardened install's score or trip `--fail-on high` on its own
(see `test/scan/fullCatalog.test.ts`, and `improvement_plan.md` 1.15).

---

## Category A — Secrets & credential hygiene

### CHAP-SEC-001 — Plaintext secrets in config

- **Severity:** High
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** API keys, tokens, passwords, and similar credentials stored directly in the config file as literal values, whether under a secret-named key or recognizable from the value itself.
- **Heuristic:** A config key whose name looks secret-bearing (`api_key`, `token`, `secret`, `password`, `credential`, case-insensitive) holds a literal string value rather than an indirect reference (`${VAR}`, `$VAR`, `env:VAR`). Keys ending in `auth`, `authorization`, `bearer`, `cookie`, or `session` count only when the value looks like a credential rather than a word. Independently of the key name, a value is flagged when it matches a high-precision pattern: a provider-prefixed token (`sk-ant-`, `sk-proj-`, `ghp_`, `github_pat_`, `xoxb-`, `AKIA`, `AIza`, `glpat-`, `npm_`, `hf_`, `sk_live_`), a `Bearer`/`Basic` credential, a PEM private key, or a password in a URL (`https://user:pass@host`). No entropy guessing. The literal value is masked (e.g. `sk-…wxyz`) before it ever reaches this check or any report — the real value is never printed. Findings include the source line, for YAML and JSON configs alike (JSON is parsed for positions with `YAML.parseDocument`).
- **Remediation:** Move the value to an environment variable or a secrets manager and reference it indirectly in config.

### CHAP-SEC-002 — Secrets in a git-tracked path

- **Severity:** High
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** A config file holding a literal secret that sits inside a git repository without being covered by that repo's `.gitignore`.
- **Heuristic:** An ancestor `.git` directory exists above the config file (discovery-detected), the config holds at least one literal secret (see CHAP-SEC-001), and the config's path relative to the repo root doesn't match any pattern in the repo-root or a nested `.gitignore` between the git root and the scanned target. Matching uses the `ignore` npm package (real gitignore semantics, including `**` and nested `.gitignore` files); see `checks/shared/gitignoreMatch.ts`. Known gap, not solved: `.git/info/exclude` and a user's global `core.excludesFile` aren't read, and "not gitignored" isn't the same as "actually tracked" (see DECISIONS.md).
- **Remediation:** Add the config/secret file to .gitignore, and rotate any key that may already have been committed.

### CHAP-SEC-003 — Overly permissive file permissions

- **Severity:** Medium
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** The config file being readable by group or other.
- **Heuristic:** POSIX file mode broader than `0600` (i.e. any group/other read bit set). Meaningful on macOS/Linux; not a reliable signal on platforms without POSIX permission bits.
- **Remediation:** `chmod 600` the config file (and `chmod 700` its directory).

### CHAP-SEC-004 — Secrets likely to reach logs

- **Severity:** Medium
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** Verbose logging that's likely to capture secrets, or a log file itself exposed to other local users.
- **Heuristic:** Fires when either: the log level is `debug`/`trace`/`verbose` while the config holds a literal secret, or the log file is readable by group/other. Either reason alone is enough; both are reported together when both hold.
- **Remediation:** Raise the log level away from debug/trace, redact secrets before logging, and restrict the log file to owner-only access.

### CHAP-SEC-005 — Secret already present in existing log content

- **Severity:** High
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** A secret-shaped value already written into the log file's existing content — distinct from CHAP-SEC-004/CHAP-OBS-002, which only reason about whether logging config is likely to leak going forward, not whether it already has.
- **Heuristic:** (Deliberately simple, v1.) Scans up to the last 256 KiB of the log file (bounded — see `discovery/logContentScanner.ts`) for `key=value`/`"key": "value"`-shaped substrings where the key looks secret-bearing (the same `looksLikeSecretKeyName` heuristic CHAP-SEC-001 uses) and the value is at least 8 characters. Independently, it flags secret-shaped values anywhere in a line using the same high-precision value patterns as CHAP-SEC-001 (provider-prefixed tokens, a logged `Authorization: Bearer …` header, a password in a URL); a value already matched by the key=value pass is not reported twice. A generic high-entropy-string scanner was the documented alternative (`improvement_plan.md` 2.1); this reuses existing, tested logic instead. Matched values are masked before ever reaching the model — the real value is never retained or printed, same guarantee as config secrets.
- **Remediation:** Rotate the leaked credential, purge or redact the log file, and fix the logging behavior that caused it to be written.

### CHAP-SEC-006 — Sidecar secret file exposed

- **Severity:** High
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** A sidecar secret file discovered alongside the main config (`.env`, `.env.*` except example/sample/template files, `.envrc`, `secrets.yaml/.yml/.json`, `credentials.json`, `service-account*.json`, `.npmrc`, `.pypirc`, `.netrc`, or a private key: `id_rsa`/`id_ecdsa`/`id_ed25519`, `*.pem`/`*.key` holding a PEM private key), holding a literal secret that's either git-tracked and not gitignored, or readable by group/other.
- **Heuristic:** Applies the exact same two checks CHAP-SEC-002/CHAP-SEC-003 apply to the main config file, to each discovered sidecar file instead: the file holds at least one literal (non-env-reference) secret field, recognized by key name or by value pattern exactly as in CHAP-SEC-001 (masked the same way `config.yaml` is — see `discovery/configParser.ts`/`discovery/sidecarSecrets.ts`), and either its path relative to an ancestor git root isn't covered by the repo's `.gitignore`, or its POSIX mode is broader than `0600`. Both reasons are reported together in one finding when both hold.
- **Remediation:** Add the file to .gitignore, rotate any key that may already have been committed, and restrict it to owner-only access (chmod 600).

### CHAP-SEC-007 — Config references an environment variable that isn't set

- **Severity:** Low
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** A config field using a bare `${VAR}`/`$VAR`/`env:VAR` reference where `VAR` isn't set (or is empty) in Chaperone's own process environment at scan time.
- **Heuristic:** (Explicitly advisory/low-confidence.) Chaperone runs as a separate process from the agent and may not share its real environment — e.g. the agent could be launched via `systemd`/`launchd` with its own `EnvironmentFile` Chaperone never sees. The finding message states this caveat directly, not just here. Only bare references are checked; a reference with a `:-`/`:=`/`:?`/`:+` fallback/default resolves to something even when the variable itself is unset, so it's silently skipped rather than risk a false positive. Reports the source line number for YAML and JSON configs (see CHAP-SEC-001).
- **Remediation:** Confirm the variable is actually set in the environment the agent runs under; an unresolved reference can mean the agent starts with an empty or broken credential.

### CHAP-SEC-008 — Agent files writable by other users

- **Severity:** High
- **OWASP:** LLM05 — Supply Chain
- **Detects:** The config file, install directory, skills directory, any skill directory, or the memory directory being writable by users other than the owner.
- **Heuristic:** POSIX mode with a group or other write bit (`0o022`) set on any of those paths. A writable skills directory lets any local user or process plant code that the agent runs with its own privileges (a local privilege escalation); writable memory lets them inject persistent instructions. Meaningful on macOS/Linux only: on Windows, Node's reported mode doesn't reflect other users' access, so no finding is reported there.
- **Remediation:** Remove group/other write access, e.g. `chmod go-w <path>` (`chmod -R go-w` for a skills directory), and make sure the agent runs as a dedicated user that owns its files.

### CHAP-SEC-009 — Secret files readable by Claude Code

- **Severity:** Medium
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Profiles:** `claude-code` only
- **Detects:** Claude Code settings with no deny rule keeping its file tools away from common secret files: `.env` files in the project and SSH keys in `~/.ssh`.
- **Heuristic:** Across every settings file read, no `permissions.deny` rule for `Read` (bare, or with a path containing `.env`, or a recursive `**` pattern) covers `.env` files, or none (containing `.ssh`, or `~/**`/`//**`) covers `~/.ssh`. Only reported when at least one settings file exists. Path coverage is approximate: it checks for the file name in the rule, not full glob matching.
- **Remediation:** Add `Read` deny rules for secret files, e.g. `"deny": ["Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)"]`. Claude Code reads files in the working directory without asking, and a `.claudeignore` file has no effect.

## Category B — Excessive agency & permissions

### CHAP-AGY-001 — Unrestricted shell execution

- **Severity:** Critical (High when the skill declares `confirmationRequired: true`)
- **OWASP:** LLM08 — Excessive Agency
- **Detects:** Skills/plugins that can run arbitrary shell commands.
- **Heuristic:** A skill's source contains a shell/exec/spawn capability: `child_process` (`exec`/`execFile`/`spawn`/`fork` and their sync forms), `execa`, `shelljs.exec`, `zx` `$`, `cross-spawn`, `node-pty`, `Bun.spawn`, or `new Deno.Command`. One level of aliasing (`const run = cp['exec']`), nested and template-literal member access, and inline `require(...)` are resolved. A command allowlist isn't detected, so any detected shell capability is treated as unrestricted. If the skill's manifest declares `confirmationRequired: true`, the finding is downgraded to High: the gate is self-declared and can't be verified statically.
- **Remediation:** Constrain the skill to an explicit command allowlist, require confirmation for shell actions, or sandbox its execution.

### CHAP-AGY-002 — Unrestricted filesystem access

- **Severity:** High
- **OWASP:** LLM08 — Excessive Agency
- **Detects:** Skills that write/delete files with no scoping to a fixed workspace directory.
- **Heuristic:** The skill writes files (`fs`/`fs/promises`/`fs-extra` writes, renames, copies, deletes, `mkdir`/`chmod`/`createWriteStream`, including `fs.promises.*`; or any call into `rimraf`/`del`) and at least one write's path isn't scoped. Scoping is decided per write call: a path is scoped when it is the skill's own directory (`__dirname`, `import.meta.dirname`/`url`, or a variable derived from them), a fixed literal path other than a filesystem root, a variable holding one of those, or `path.join`/`path.resolve` whose first argument is one of those. A caller-supplied path is unscoped, and one unscoped write anywhere in the skill is enough. Path traversal through a joined segment (`../`) isn't modeled. Python skills still use a file-level pattern (`os.path.dirname(__file__)`, a `WORKSPACE`/`SANDBOX`-named variable).
- **Remediation:** Scope the skill's file access to a dedicated workspace directory and deny path traversal outside it.

### CHAP-AGY-003 — Destructive action without confirmation

- **Severity:** High
- **OWASP:** LLM08 — Excessive Agency
- **Detects:** Skills that can delete data, send messages, spend money, or otherwise act irreversibly with no human-in-the-loop gate.
- **Heuristic:** The skill's code names a destructive action (`delete`, `send`, `transfer`, `purchase`, `deploy`, `remove`, `pay` as a whole word segment, so `deleteFile` and `delete_file` count): a JS/TS function or method name, or a call to one (bare `.send()`/`.delete()`/`.remove()` member calls on objects are ignored), or a module-level Python `def` name. Comments and strings never count, and its manifest does not declare `confirmationRequired: true` (checked at the manifest's top level or nested under `capabilities`) — an invented-but-documented convention, no real manifest schema exists for these example agents (see DECISIONS.md).
- **Remediation:** Require explicit confirmation before this action runs (or add a dry-run mode).

### CHAP-AGY-004 — Broad network egress from a skill

- **Severity:** Medium
- **OWASP:** LLM08 — Excessive Agency / LLM06
- **Detects:** Skills permitted to call arbitrary external endpoints.
- **Heuristic:** The skill's source shows network capability (global `fetch`/`WebSocket`/`XMLHttpRequest`/`EventSource`, or any call into `http`/`https`/`http2`/`net`/`tls`/`dgram`, `axios`, `node-fetch`, `undici`, `got`, `ky`, `superagent`, `ws`) and its manifest declares no non-empty `domainAllowlist` array (same manifest-convention caveat as CHAP-AGY-003).
- **Remediation:** Allowlist the specific destination domain(s) the skill needs and log outbound calls.

### CHAP-AGY-005 — Container launched with host-level privileges

- **Severity:** Critical
- **OWASP:** LLM08 — Excessive Agency
- **Detects:** A container the agent or one of its tools runs in, configured so code inside it can act on the host: an MCP server launched with `docker run`/`podman run`, or a `docker-compose.yml`/`compose.yaml` service in the install directory.
- **Heuristic:** `--privileged` / `privileged: true`; `--cap-add` of `ALL` or `SYS_ADMIN`; host PID, network, IPC, or user namespace (`--pid=host`, `network_mode: host`, ...); or a bind mount whose source is `/`, `/var/run/docker.sock`, `~`, or `$HOME`. Any one of these makes the container no sandbox: the Docker socket alone is root on the host.
- **Remediation:** Drop the host-level options: no --privileged, no --cap-add=ALL/SYS_ADMIN, no host PID/network/IPC namespaces, and no bind mounts of /, the Docker socket, or the home directory. Mount only the specific directories the tool needs, read-only where possible.

### CHAP-AGY-006 — Claude Code runs every tool without asking

- **Severity:** Critical
- **OWASP:** LLM08 — Excessive Agency
- **Profiles:** `claude-code` only
- **Detects:** Claude Code settings that start every session in `bypassPermissions` mode, where every tool call, including any shell command, runs without a permission prompt.
- **Heuristic:** `permissions.defaultMode` is `"bypassPermissions"`. In user settings this applies to every project: critical. Current Claude Code (v2.1.257+) ignores the value in project and local settings, so there it is reported as low (it still applied on older versions, and it signals intent). `skipDangerousModePermissionPrompt: true` is mentioned when set.
- **Remediation:** Remove `permissions.defaultMode: "bypassPermissions"` and pre-approve only the specific commands the project needs with `permissions.allow` rules. To stop anyone entering the mode, set `permissions.disableBypassPermissionsMode`.

### CHAP-AGY-007 — Shell commands pre-approved too broadly

- **Severity:** Critical
- **OWASP:** LLM08 — Excessive Agency
- **Profiles:** `claude-code` only
- **Detects:** Claude Code `permissions.allow` rules that let it run any shell command, or any invocation of an interpreter, downloader, or destructive command, without asking.
- **Heuristic:** A bare `Bash`/`PowerShell` rule, or one whose pattern is only a wildcard (`Bash(*)`, `Bash(:*)`), is critical. A rule whose command is an interpreter or one that runs, fetches, deletes, or escalates (`sh`, `python`, `node`, `npx`, `curl`, `wget`, `rm`, `sudo`, `xargs`, ...), with a trailing wildcard, is high: `Bash(python:*)` approves `python -c "<anything>"`.
- **Remediation:** Replace the rule with the specific commands the project needs (e.g. `Bash(npm run test *)`), and leave interpreters, downloads, deletes, and privilege escalation to a prompt.

### CHAP-AGY-008 — Web fetches pre-approved for every domain

- **Severity:** Medium
- **OWASP:** LLM08 — Excessive Agency
- **Profiles:** `claude-code` only
- **Detects:** A Claude Code `permissions.allow` rule that lets it fetch any URL without asking: a channel for both data exfiltration and prompt injection from attacker-controlled pages.
- **Heuristic:** A bare `WebFetch` allow rule, or `WebFetch(domain:*)`. A domain-scoped rule (`WebFetch(domain:example.com)`, `WebFetch(domain:*.example.com)`) is fine.
- **Remediation:** Allow only the domains the project needs, e.g. `WebFetch(domain:docs.example.com)`. Fetched pages are untrusted input, so each new domain is a new prompt-injection source.

### CHAP-AGY-009 — Host commands run without approval

- **Severity:** High when set explicitly, Medium when left to the default, Critical when a channel is also open to anyone
- **OWASP:** LLM08 — Excessive Agency
- **Profiles:** `default` only
- **Config formats:** OpenClaw `openclaw.json` only
- **Detects:** OpenClaw's exec tool running host commands with no allowlist and no approval prompt.
- **Heuristic:** In `openclaw.json`: `tools.exec.mode: "full"`, or `tools.exec.security: "full"` with `ask` other than "always" (High); or no mode/security set while exec runs on the gateway or a node (no `tools.exec.host: "sandbox"` and no `agents.defaults.sandbox.mode`), where the default is full with no prompts (Medium). Critical when CHAP-INJ-006 also finds a channel open to anyone. `tools.deny: ["exec"]` clears it. Per-agent overrides (`agents.entries.<id>.tools.exec`) and the approval allowlist in OpenClaw's state database aren't read.
- **Remediation:** Set tools.exec.mode to "ask" (allowlisted commands run, anything else needs a person) or "allowlist", enable a sandbox (agents.defaults.sandbox.mode), or deny the tool with tools.deny: ["exec"].

### CHAP-AGY-010 — Elevated mode open to any sender

- **Severity:** Critical
- **OWASP:** LLM08 — Excessive Agency
- **Profiles:** `default` only
- **Config formats:** OpenClaw `openclaw.json` only
- **Detects:** OpenClaw elevated mode (host execution from a sandboxed agent) available to any sender.
- **Heuristic:** In `openclaw.json`, `tools.elevated.enabled: true` and `"*"` in `tools.elevated.allowFrom.<provider>` or in an agent's `agents.entries.<id>.tools.elevated.allowFrom.<provider>` (unless that agent sets `enabled: false`).
- **Remediation:** Replace "*" in tools.elevated.allowFrom with the specific sender IDs that may use elevated mode, or set tools.elevated.enabled to false.

## Category C — Supply chain & skill provenance

### CHAP-SUP-001 — Skill from an unverified source

- **Severity:** High
- **OWASP:** LLM05 — Supply Chain
- **Detects:** Skills installed from an unpinned ref or with no verifiable provenance.
- **Heuristic:** The skill's manifest doesn't confirm a pinned version/ref (`pinnedRef !== true` — covers both an explicitly unpinned version like `"latest"` and a manifest with no version/ref info at all).
- **Remediation:** Pin the skill to an explicit version or commit, prefer reviewed sources, and verify the author.

### CHAP-SUP-002 — No integrity verification for skill dependencies

- **Severity:** Medium
- **OWASP:** LLM05 — Supply Chain
- **Detects:** Skill dependencies installed with no lockfile.
- **Heuristic:** The skill declares at least one runtime dependency with no lockfile alongside it. npm: a `package.json` `dependencies` entry and no `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`. Python (when there is no `package.json`): a `requirements.txt` or `pyproject.toml` dependency and no `poetry.lock`/`uv.lock`/`Pipfile.lock`/`pdm.lock`; a `requirements.txt` whose every entry has a `--hash=` counts as its own lockfile. A manifest with no dependencies has nothing to install, so it is not flagged.
- **Remediation:** Commit a lockfile alongside the manifest and enable integrity checks.

### CHAP-SUP-003 — Known-vulnerable dependency

- **Severity:** High
- **OWASP:** LLM05 — Supply Chain
- **Detects:** A skill dependency, direct or transitive, whose version matches a known vulnerability in a bundled, offline OSV snapshot (or an OSV export passed with `--vuln-db`).
- **Heuristic:** When the skill has a `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, or `pnpm-lock.yaml`, every resolved package version in it, direct and transitive, is matched exactly. Without a lockfile, each `package.json` specifier's first X.Y.Z token stands in for the version, and the message says so; a specifier with no such token (`"latest"`, `"*"`, a git URL) is skipped. The bundled snapshot (`shared/vulnDb.ts`) covers about 80 packages agent skills commonly use and is refreshed out-of-band with `npm run refresh:vulndb`, never during a scan. Its date is shown in the report header. npm dependencies only.
- **Remediation:** Upgrade the dependency to a patched version (or remove it if unused). Run `npm audit` for a live check beyond the offline snapshot, or pass a full OSV export with `--vuln-db`.

### CHAP-SUP-004 — Dangerous install pattern

- **Severity:** Medium
- **OWASP:** LLM05 — Supply Chain
- **Detects:** Skill install scripts/docs that pipe a remote script into a shell, use `sudo`, or bootstrap a system package manager.
- **Heuristic:** A download executed by a shell: `curl`/`wget` piped into `sh`/`bash`/`zsh` (including `| sudo bash` and `| bash -s`), `bash <(curl …)`, PowerShell `iwr`/`irm … | iex`, or `base64 -d … | sh`; plus `sudo`. Searched in `package.json`'s `preinstall`/`install`/`postinstall`/`prepare` scripts (`prepare` runs on a git install), every `*.sh` file anywhere in the skill, and any top-level `README*`. `apt-get install`/`brew install` count only in install scripts and `*.sh` files, since a README recommending a package manager is normal.
- **Remediation:** Review the install script by hand; prefer a vetted, minimal setup with no piped-shell or sudo steps.

### CHAP-SUP-005 — Obfuscated or dynamically-evaluated code

- **Severity:** Critical
- **OWASP:** LLM05 — Supply Chain
- **Detects:** A skill using eval(), the Function constructor, or a decode-then-execute chain (e.g. eval(atob(payload))) to run dynamically-constructed code.
- **Heuristic:** Any call to the `eval`/`Function` globals in a skill's source: bare, `new Function(...)`, indirect (`(0, eval)(...)`), through a global object (`globalThis.eval`, `window.eval`, `self['eval']`), or through a local alias. Also `vm` code execution (`runInNewContext`, `runInThisContext`, `new vm.Script`, `compileFunction`), `require`/`import()` of a non-literal module name, `setTimeout`/`setInterval` with a string, and `module._compile`. Files over 256 KB (typically minified bundles) aren't parsed; a pattern pre-pass looks for `eval(`, `Function(`, `atob(`, or `child_process` instead, and the report's Skipped section says which matched. Flagged unconditionally regardless of what's being evaluated — a real backdoor and a benign use are equally invisible to static review once code is constructed/evaluated at runtime, so there's no confident way to distinguish them from source alone.
- **Remediation:** Avoid dynamic code evaluation entirely. If genuinely needed, review the exact string being evaluated by hand and vendor/pin it rather than constructing or fetching it at runtime.

### CHAP-SUP-006 — Typosquat-risk dependency name

- **Severity:** Medium
- **OWASP:** LLM05 — Supply Chain
- **Detects:** A skill dependency whose name is suspiciously close (small edit distance) to a well-known popular package name (e.g. 'reqeust' vs 'request') — a common typosquatting technique.
- **Heuristic:** The dependency name isn't itself a well-known package, is at least 4 characters, and has a Levenshtein (edit) distance of 1-2 from a well-known package name in a small bundled reference list (no live registry lookup — Chaperone makes no outbound network calls). Not exhaustive: a name not close to anything on that list is never flagged.
- **Remediation:** Double check the exact spelling against the real package on the registry before installing, and remove the dependency if it was added by mistake.

### CHAP-SUP-007 — Known-malicious package version

- **Severity:** Critical
- **OWASP:** LLM05 — Supply Chain
- **Detects:** A skill dependency, direct or transitive, at a version OSV lists as malicious: a compromised maintainer account, protestware, or a package that was malware from the start.
- **Heuristic:** Lockfile-resolved versions (or exact `package.json` pins when there is no lockfile) are matched against `shared/maliciousDb.ts`: advisories OSV classifies as malware (MAL- ids, CWE-506, or a summary naming malware or malicious code) for packages with a history of compromise, plus any loaded with `--vuln-db`. A range specifier without a lockfile only matches a package that is malicious in every version. npm dependencies only.
- **Remediation:** Remove the package or move to a version published before or after the compromise, delete node_modules and reinstall from a clean lockfile, and rotate any credentials available to the machine that ran it: malicious install scripts typically steal tokens and keys.

### CHAP-SUP-008 — Project MCP servers approved without review

- **Severity:** High
- **OWASP:** LLM05 — Supply Chain
- **Profiles:** `claude-code` only
- **Detects:** Claude Code configured to start every server in a project's `.mcp.json` without asking: any repository it's opened in can launch its own processes.
- **Heuristic:** `enableAllProjectMcpServers` is `true` in any settings file. In user settings it applies to every repository you open, including ones you just cloned.
- **Remediation:** Remove `enableAllProjectMcpServers` and approve servers by name with `enabledMcpjsonServers`, after reviewing each one.

### CHAP-SUP-009 — Claude Code hook runs downloaded code

- **Severity:** High
- **OWASP:** LLM05 — Supply Chain
- **Profiles:** `claude-code` only
- **Detects:** A command Claude Code runs on its own (a hook, `statusLine`, `fileSuggestion`, or `apiKeyHelper`) that executes code fetched at run time, so whoever controls that URL controls your machine on every trigger.
- **Heuristic:** The same patterns as CHAP-SUP-004: `curl`/`wget` piped into a shell, `bash <(curl …)`, `iwr … | iex`, `base64 -d … | sh`, `sudo`, and package installs.
- **Remediation:** Vendor the script into the repository (and review it) instead of piping a download into a shell, and avoid `sudo` in commands Claude Code runs automatically.

## Category D — Prompt-injection surface

### CHAP-INJ-001 — Untrusted input flows straight to the model

- **Severity:** High
- **OWASP:** LLM01 — Prompt Injection
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** An active inbound message channel with no trust boundary separating untrusted content before it reaches the model.
- **Heuristic:** At least one `channels.*.enabled` is `true` in config, and `trust.mark_untrusted_input` is not `true`.
- **Remediation:** Mark untrusted inbound content explicitly, keep it separated from system instructions in the prompt, and filter it before forwarding to the model.

### CHAP-INJ-002 — Tool output treated as trusted

- **Severity:** Medium
- **OWASP:** LLM02 — Insecure Output Handling
- **Detects:** A skill whose output could drive another tool with no validation step — either a confirmed data-flow chain (a network/filesystem result traced into a shell-exec call's argument) or, more weakly, just both capabilities being present in the same file.
- **Heuristic:** A skill that can execute shell commands and also has network or filesystem-read capability. When a bounded intra-file taint trace confirms the network/fs result actually reaches the shell-exec call's argument, this is reported at `high` severity as a confirmed chain; otherwise it's the weaker `medium`-severity shape-match (both capabilities merely present, not traced) — Chaperone still has no cross-function/file data-flow analysis.
- **Remediation:** Validate/escape a tool's output before it can drive another tool; never auto-execute model or tool output.

### CHAP-INJ-003 — Actions triggerable by inbound messages without an allowlist

- **Severity:** High
- **OWASP:** LLM01 — Prompt Injection / LLM08 — Excessive Agency
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** Any inbound message being able to invoke any tool.
- **Heuristic:** At least one channel is active and `trust.tool_allowlist` is empty or absent (same manifest-convention caveat as CHAP-AGY-003/004).
- **Remediation:** Restrict which tools each channel/sender can invoke with an explicit allowlist.

### CHAP-INJ-004 — Auto-execution of links/commands from messages

- **Severity:** High
- **OWASP:** LLM01 — Prompt Injection
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** Config that auto-opens links or auto-runs commands found in inbound messages.
- **Heuristic:** `trust.auto_execute_links` is `true`.
- **Remediation:** Disable auto-execution of links/commands found in messages; require explicit confirmation instead.

### CHAP-INJ-005 — Inbound channels do not distinguish trust level

- **Severity:** Medium
- **OWASP:** LLM01 — Prompt Injection
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** A non-empty global tool allowlist applied uniformly to a mix of public and private inbound channels, with no channel-specific restriction narrowing what a public (untrusted) channel can invoke.
- **Heuristic:** At least two channels are enabled, the global `trust.tool_allowlist` is non-empty, at least one enabled channel is public (`channels.<name>.public` — missing defaults to `true`/untrusted, same conservative-default posture as CHAP-INJ-001) with no channel-specific `channels.<name>.tool_allowlist` override, and at least one enabled channel is private (`public: false`). Same manifest-convention caveat as CHAP-AGY-003/004 — no real schema exists for these example agents.
- **Remediation:** Declare a channel-specific tool_allowlist for each public/untrusted channel, narrower than what private/admin-only channels are permitted to invoke.

### CHAP-INJ-006 — Channel accepts messages from anyone

- **Severity:** High for an open DM policy, Medium for an open group policy
- **OWASP:** LLM01 — Prompt Injection
- **Profiles:** `default` only
- **Config formats:** OpenClaw `openclaw.json` only
- **Detects:** An OpenClaw channel whose DMs or groups accept messages from any sender, so anyone can put text in front of the agent.
- **Heuristic:** In `openclaw.json`, an enabled `channels.<provider>` (or one of its `accounts`) with `dmPolicy: "open"` (High), or an effective `groupPolicy: "open"`, including one inherited from `channels.defaults.groupPolicy` (Medium). Values per docs.openclaw.ai, checked 2026-12-20.
- **Remediation:** Use dmPolicy "pairing" (the default) or "allowlist" with an explicit allowFrom, and groupPolicy "allowlist"; reserve "open" for channels whose every possible sender you trust.

## Category E — Exposure & network posture

### CHAP-NET-001 — Gateway bound beyond localhost

- **Severity:** Critical
- **OWASP:** LLM06 / general
- **Detects:** The gateway daemon listening on an interface other than localhost (e.g. `0.0.0.0`), making it reachable from other hosts.
- **Heuristic:** `gateway.host` in config is present and is not a loopback address (`localhost`, anything in `127.0.0.0/8`, `::1`, or IPv4-mapped `::ffff:127.x.x.x`). A trailing `:port` and `[...]` IPv6 brackets are stripped before classifying.
- **Remediation:** Bind the gateway to `127.0.0.1`/`localhost`; put anything that must be reachable remotely behind a tunnel with authentication.

### CHAP-NET-002 — Missing or weak auth on the gateway control API

- **Severity:** High (Medium when the gateway is bound to loopback)
- **OWASP:** General
- **Detects:** The gateway control API with no auth configured, or a weak credential.
- **Heuristic:** `gateway.auth` is absent, or its literal `token` is empty, a common default (`changeme`, `admin`, `password`, `default`, `token`, case-insensitive), shorter than 16 characters, or identical to another secret value in the config. An env-var reference (`${GW_TOKEN}`) isn't judged. When `gateway.host` is a loopback address, the finding is medium instead of high: there's no network exposure, but local processes and web pages using browser-to-localhost or DNS rebinding can still reach it.
- **Remediation:** Require a strong, randomly generated token (at least 16 characters, used nowhere else) for the gateway control API, and rotate any default or reused value.

### CHAP-NET-003 — Plaintext transport on the gateway

- **Severity:** Medium
- **OWASP:** General
- **Detects:** The gateway explicitly configured without TLS, or a remote MCP server configured with a plaintext `http://` URL.
- **Heuristic:** `gateway.tls` is explicitly `false` (silent when TLS isn't mentioned in config at all: there's no confident signal either way), or a remote MCP server's `url` uses `http://`/`ws://` with a host that isn't loopback (`localhost`, `127.0.0.0/8`, `::1`).
- **Remediation:** Enable TLS on the gateway and disable any plaintext fallback.

## Category F — Observability & recoverability

### CHAP-OBS-001 — No audit log of agent actions

- **Severity:** Medium
- **OWASP:** LLM08-adjacent
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** Tool invocations/actions that aren't logged.
- **Heuristic:** `logging.audit.enabled` is not `true` (covers both an explicitly disabled audit log and no logging config at all).
- **Remediation:** Enable an append-only audit log of every tool invocation/action the agent takes.

### CHAP-OBS-002 — Sensitive data in plaintext logs

- **Severity:** Medium
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** Log config that doesn't confirm secrets/message bodies are redacted.
- **Heuristic:** Logging is configured and `logging.redact_secrets` is not `true`.
- **Remediation:** Redact secrets and sensitive message content before logging, and restrict access to the log file.

### CHAP-OBS-003 — No documented kill switch / revocation path

- **Severity:** Low
- **OWASP:** General
- **Profiles:** `default` only
- **Config formats:** Chaperone's convention only
- **Detects:** No documented quick way to stop the agent and revoke its access.
- **Heuristic:** None of `KILL_SWITCH.md`, `STOP.md`, `kill-switch.sh`, or `revoke.sh` exists at the install root — a documented, invented naming convention (no real spec exists for this); an install documenting a kill switch any other way won't be detected in v1.
- **Remediation:** Document a kill switch (how to stop the agent) and a script or checklist to revoke/rotate its credentials.

### CHAP-OBS-004 — Persistent memory/state store exposed

- **Severity:** Medium
- **OWASP:** LLM06 — Sensitive Information Disclosure
- **Detects:** A configured persistent memory/state directory (one of `instruction.md` §2's five discoverable artifacts) that's readable by group/other, or git-tracked and not gitignored.
- **Heuristic:** Mirrors CHAP-SEC-002/CHAP-SEC-003, applied to a `memory_dir`/`state_dir` config field (mirroring `skills_dir`'s existing pattern — see `discovery/memory.ts`) instead of the config file. No content inside the directory is ever read; only its existence, permission mode, and git-tracking status. Silent when the directory is configured but doesn't exist on disk.
- **Remediation:** Restrict the memory/state directory to owner-only access (chmod 700) and add it to .gitignore — it can accumulate sensitive conversational content over time.
