# Using Chaperone

The full reference for `chaperone scan` and the commands around it. The
[README](../README.md) has the short version.

- [Flags](#flags)
- [Exit codes](#exit-codes)
- [Running in CI](#running-in-ci)
- [Suppressions and overrides (`.chaperonerc.json`)](#suppressions-and-overrides-chaperonercjson)
- [Baselines (`--baseline`)](#baselines---baseline)
- [Several installs at once (`--all`)](#several-installs-at-once---all)
- [Scanning a container](#scanning-a-container)
- [Guided fixes (`chaperone fix`)](#guided-fixes-chaperone-fix)
- [Starter config (`chaperone init`)](#starter-config-chaperone-init)

Discovery profiles (OpenClaw, MCP, Claude Code) are in
[PROFILES.md](PROFILES.md), plugins in [PLUGINS.md](PLUGINS.md).

## Flags

`chaperone scan [path]`. Without a path, Chaperone scans the current
directory when it holds an agent install (a `config.yaml`/`.yml`/`.json`,
an `openclaw.json`, or a `skills/` directory); otherwise it probes a
short list of usual install locations (`~/.clawd`, `~/clawd`,
`~/.config/clawdbot`, `~/.moltbot`, `~/.openclaw` and their
`~/.config/` forms) and says which one it used,
or that none was found. The `mcp` and `claude-code` profiles have their
own no-path behavior, described in [PROFILES.md](PROFILES.md).

| Flag                        | Effect                                                                           | Env var                   |
| --------------------------- | -------------------------------------------------------------------------------- | ------------------------- |
| `--format <format>`         | `console` (default, colored), `json`, `sarif`, `markdown`, `gha`, or `html`      | `CHAPERONE_FORMAT`        |
| `--fail-on <severity>`      | Minimum severity for a non-zero exit code (default: `high`)                      | `CHAPERONE_FAIL_ON`       |
| `--output <file>`           | Write the report to a file instead of stdout                                     | `CHAPERONE_OUTPUT`        |
| `--only <ids>`              | Run only the listed check IDs (comma-separated)                                  |                           |
| `--skip <ids>`              | Skip the listed check IDs (comma-separated)                                      |                           |
| `--only-category <cats>`    | Display filter: only show findings in these categories (comma-separated)         | `CHAPERONE_ONLY_CATEGORY` |
| `--skip-category <cats>`    | Display filter: hide findings in these categories (comma-separated)              | `CHAPERONE_SKIP_CATEGORY` |
| `--min-severity <severity>` | Display filter: only show findings at or above this severity                     | `CHAPERONE_MIN_SEVERITY`  |
| `--quiet`                   | One compact line per finding (id + severity) instead of full detail              |                           |
| `--summary-only`            | Print only the summary line and posture score, no per-finding detail             |                           |
| `--no-color`                | Disable colored console output (`NO_COLOR` works too)                            |                           |
| `--config <file>`           | Suppression/override config file (default: `./.chaperonerc.json` if present)     | `CHAPERONE_CONFIG`        |
| `--vuln-db <file>`          | An OSV JSON export to match dependencies against, alongside the bundled snapshot | `CHAPERONE_VULN_DB`       |
| `--baseline <file>`         | A prior saved JSON report: report (and fail on) only findings new since it       | `CHAPERONE_BASELINE`      |
| `--profile <profile>`       | Discovery profile: `default`, `mcp`, or `claude-code` (auto-detected if unset)   | `CHAPERONE_PROFILE`       |
| `--all <pattern>`           | Scan every immediate subdirectory of a parent, one aggregate report              | `CHAPERONE_ALL`           |
| `--plugin <path>`           | Load a third-party check module (repeatable); no sandboxing, trust it fully      |                           |

A flag given on the command line wins over its environment variable,
which wins over the default. An environment variable's value is checked
the same way as the flag's, so `CHAPERONE_FORMAT=xml` is an error, not
something silently ignored.

`--only-category`, `--skip-category` and `--min-severity` are **display
filters only**: they change what's printed, never what's checked or
whether the build fails. `--fail-on` always evaluates every finding that
ran, so a filtered report can't hide a real failure from CI. `--quiet`
and `--summary-only` are console-only and can't be combined.

`--output` strips color from a console report automatically, so a saved
file never ends up full of ANSI codes.

The console report groups several findings of one check under a single
heading, and shows paths relative to the scanned install (`./` is the
install root itself).

## Exit codes

| Code | Meaning                                                                                           |
| ---- | ------------------------------------------------------------------------------------------------- |
| `0`  | No finding met `--fail-on`, and an installation was found.                                        |
| `1`  | A finding met `--fail-on`; or no installation was found; or a usage error (`error: …` on stderr). |
| `2`  | An internal error in Chaperone itself. Please report it.                                          |

"No installation found" fails on purpose, so a CI pipeline never
mistakes "nothing was scanned" for "nothing was found". An explicit path
counts as nothing scanned when it doesn't exist, is a file other than
the config file, or is a directory with neither a config file nor a
`skills/` directory (for `--profile mcp`: no parseable MCP config). Such
a report shows no posture score. Passing the config file itself
(`chaperone scan ~/clawd/config.yaml`) scans its directory.

## Running in CI

GitHub Actions, uploading the results to code scanning:

```yaml
jobs:
  chaperone:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npx --yes @alpay_altuntas/chaperone@1 scan ./agent --format sarif --output chaperone.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always() # upload even when the scan failed the build
        with:
          sarif_file: chaperone.sarif
```

Other formats for CI:

- `--format gha` prints findings as inline GitHub Actions annotations.
- `--format markdown` is ready for a pull request comment
  (`gh pr comment --body-file report.md`).
- `--format json` follows the published
  [JSON Schema](../schema/report.schema.json), also importable as
  `@alpay_altuntas/chaperone/report.schema.json`.

When the `CI` environment variable is set, `CHAP-SEC-007` (a referenced
environment variable isn't set) is skipped: Chaperone would be checking
the runner's environment, not the agent's. The report says so; pass
`--only CHAP-SEC-007` to run it anyway.

To keep a CI result fixed across Chaperone upgrades, pin the exact
version and use a [baseline](#baselines---baseline). See
[STABILITY.md](STABILITY.md) for what a minor release may change.

## Suppressions and overrides (`.chaperonerc.json`)

Put a `.chaperonerc.json` in the current directory (or pass `--config
<file>`, or set `CHAPERONE_CONFIG`) to reclassify or suppress specific
findings for good, instead of repeating flags. `chaperone init` writes
a starter file with every option explained.

```json
{
  "severityOverrides": { "CHAP-SUP-003": "low" },
  "ignore": [
    { "checkId": "CHAP-NET-002", "reason": "internal-only gateway", "expires": "2027-06-30" }
  ],
  "disabledChecks": ["CHAP-OBS-003"],
  "scoreWeights": { "medium": 10 },
  "plugins": ["./my-checks.cjs"]
}
```

- `severityOverrides` reclassifies a check's severity. Unlike the
  display filters, this is a real reclassification: it feeds `--fail-on`
  and the posture score.
- `ignore` suppresses a check's findings. An optional `expires` (ISO
  date) makes it temporary: once past, the finding comes back with a
  warning, so a suppression can't outlive its reason.
- `disabledChecks` skips the listed checks entirely, like `--skip`
  (and merged with it).
- `scoreWeights` changes the per-severity posture-score deductions
  (defaults: critical 25, high 15, medium 7, low 3, info 0).
- `plugins` loads plugin modules, before any `--plugin` flags. See
  [PLUGINS.md](PLUGINS.md).

An unknown check ID in `severityOverrides` or `ignore` prints a warning
(most likely a stale entry after an upgrade). An unknown ID in
`disabledChecks` is an error, like an unknown `--skip` ID, since it's
more likely a typo.

## Baselines (`--baseline`)

Adopting Chaperone on an existing install usually means findings you
already know about and aren't fixing today. `--baseline` reports (and
fails the build on) only what's new since an earlier scan:

```bash
# Capture a baseline once...
chaperone scan ~/clawd --format json --output baseline.json

# ...then later scans report and fail only on new findings.
chaperone scan ~/clawd --baseline baseline.json
```

A baseline is a saved JSON report; there's no separate format. "Same
finding" means the same check ID, file path relative to the scanned
install, and location detail. The line number, the message text and the
absolute path are left out on purpose, so an unrelated edit, a reworded
message in a later release, or a different checkout location doesn't
make an old finding look new. Re-capture the baseline as findings get
fixed.

## Several installs at once (`--all`)

```bash
chaperone scan --all '~/agents/*' --format json   # quote it, or your shell expands the glob first
```

A pattern ending in `/*` (or `\*` on Windows) scans every immediate
subdirectory of the parent (no `**` or character classes); a pattern without it is a single
directory. `--fail-on` fails if **any** install trips it. `json` and
`sarif` produce one JSON array or one multi-run SARIF document; other
formats print one section per install, separated by
`===== Target N/M: <path> =====`. `--output` writes one combined file.

## Scanning a container

Copy the agent's files out with `docker cp` (read-only, and it works on
a stopped container), then scan the copy:

```bash
docker cp my-agent-container:/agent-root ./agent-copy
chaperone scan ./agent-copy
```

Chaperone itself never starts another process, which is why 0.6's
`--docker` option was removed. Secrets injected at run time
(`docker-compose.yml`'s `environment:` or `env_file:`) aren't in the
copied files.

## Guided fixes (`chaperone fix`)

**A separate command, never run by `scan`.** `scan` is read-only;
`fix` can change files, so the two are kept apart and "Chaperone found
this" is never confused with "Chaperone changed this".

```bash
chaperone fix CHAP-SEC-001 ~/clawd                    # prints the proposed change; writes nothing
chaperone fix CHAP-SEC-001 ~/clawd --dry-run --write  # shows it again, then applies it
chaperone fix --all ~/clawd --dry-run                 # previews every available fix
```

`--write` **requires** `--dry-run`, so the change is always shown right
before anything is written. Every fix is local and reversible:

| Check          | Fix                                                                                                                                     |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `CHAP-SEC-001` | replace each literal secret with a `${SUGGESTED_NAME}` reference (`--write-env` also moves the values into a `0600` `.env`, gitignored) |
| `CHAP-SEC-002` | add the config file to the repository's `.gitignore`                                                                                    |
| `CHAP-SEC-003` | `chmod 600` the config file                                                                                                             |
| `CHAP-SEC-006` | gitignore and/or `chmod 600` each exposed sidecar file                                                                                  |
| `CHAP-SEC-008` | remove group/other write from each flagged file or directory                                                                            |
| `CHAP-OBS-004` | `chmod 700` the memory directory and gitignore it                                                                                       |
| `CHAP-NET-001` | set `gateway.host` to `127.0.0.1`                                                                                                       |
| `CHAP-INJ-004` | set `trust.auto_execute_links` to `false`                                                                                               |

Config edits keep the file's formatting: YAML comments and layout
survive, and JSON (including OpenClaw's JSON5 with comments) is edited
in place. The proposed change is a masked, field-level summary
(`llm.api_key: sk-…wxyz -> ${LLM_API_KEY}`), never a raw diff, so a
secret is never printed. Without `--write-env`, `CHAP-SEC-001` never
reads the real values; store them where the agent can read them before
applying it. When the config is in a git repository, the plan also
reminds you to rotate the credentials, since removing a value doesn't
remove it from history.

## Starter config (`chaperone init`)

```bash
chaperone init   # writes ./.chaperonerc.json with every option explained; never overwrites
```
