# Upgrading from 0.6 to 0.7 and 1.0

Everything here shipped in 0.7.0; 1.0.0 declares the same behavior
stable, so the steps are the same for either.

Most setups need no changes: `chaperone scan <path>` with the same flags
works as before. This page lists what can affect you, most likely first.

## Removed

| Removed                  | Instead                                                                                                               |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| `chaperone check-update` | `npm outdated -g @alpay_altuntas/chaperone`                                                                           |
| `scan --docker <name>`   | `docker cp <name>:/agent-root ./agent-copy && chaperone scan ./agent-copy` ([details](USAGE.md#scanning-a-container)) |

Both were the only places Chaperone made a network call or started
another process. Using either now exits `1` with a message pointing to
the replacement.

## Results that may change in CI

Compare a 1.0 report with your 0.6 one before raising `--fail-on` or
re-capturing a baseline.

- **OpenClaw configs (`openclaw.json`)**: three new checks read
  OpenClaw's own keys. `CHAP-INJ-006` flags a channel open to anyone
  (`dmPolicy`/`groupPolicy: "open"`). `CHAP-AGY-009` flags host commands
  that run without approval, **including OpenClaw's default** (no
  `tools.exec` settings and no sandbox): Medium when left to the default,
  High when set, Critical alongside an open channel. `CHAP-AGY-010`
  flags elevated mode for any sender. Meanwhile seven checks that read
  Chaperone's own convention keys (`CHAP-INJ-001/003/004/005`,
  `CHAP-OBS-001/002/003`) no longer run on an `openclaw.json`, because it
  has none of those keys; they used to report false positives there. See
  [PROFILES.md](PROFILES.md#openclaw-openclawjson).
- **Skill analysis** now uses a smaller JavaScript/TypeScript parser. A
  skill file it can't parse is listed under "Skipped" instead of being
  analyzed as best it could. On every sample install in the test suite,
  including the one built to evade detection, the findings are identical
  to 0.6's.
- **Windows**: the report now says the file-permission checks couldn't
  read file modes there, instead of looking clean.

A suppression in `.chaperonerc.json` for one of the seven OpenClaw
checks above becomes unused; it does no harm.

## Output

- **Console report**: several findings of one check share one heading,
  and paths are shown relative to the scanned install (`./` for the
  install root). The console format is for people; scripts should use
  `--format json`.
- **JSON report**: a new top-level `"schemaVersion": 1`, and a published
  [JSON Schema](../schema/report.schema.json). Everything else is
  unchanged, and a 0.6 JSON report still loads as a `--baseline`.
- **Help text** (`--help`) is laid out slightly differently. Error
  messages keep the `error: …` form and exit code `1`.

## Running with no path

`chaperone scan` without a path now scans the **current directory** when
it holds an agent install (a config file, `openclaw.json` or `skills/`).
Otherwise it probes the usual install locations as before. Pass a path
to be explicit.

## Plugins and programmatic use

- The package no longer exposes its internals. `import ... from
'@alpay_altuntas/chaperone'` fails with `ERR_PACKAGE_PATH_NOT_EXPORTED`.
  Plugin authors import types and `defineCheck` from
  `@alpay_altuntas/chaperone/plugin`; the JSON Schema is at
  `@alpay_altuntas/chaperone/report.schema.json`. See
  [PLUGINS.md](PLUGINS.md).
- A plugin check may declare `apiVersion: 1`. Omitting it still works.
- `appliesToProfiles` and `appliesToConfig` are validated now: a wrong
  value is a load error naming the field, where 0.6 silently misbehaved.
- Source maps are no longer published.

## Requirements

Node.js ≥ 22.12, as in 0.6. The install is about a third of the size:
`commander`, `picocolors` and the TypeScript compiler are no longer
runtime dependencies.

## What 1.x promises

From 1.0, a breaking change to commands, flags, exit codes, the JSON
report, `.chaperonerc.json` or the plugin API only comes in a new major
version. New checks and detection improvements come in minor releases,
marked in the changelog. The details are in [STABILITY.md](STABILITY.md).
