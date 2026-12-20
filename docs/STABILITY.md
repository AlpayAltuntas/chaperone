# Stability: what 1.x promises

From 1.0.0, Chaperone follows [semantic versioning](https://semver.org).
This page says exactly what that covers, so you know what an upgrade can
change and what it can't.

## Covered by semver

A breaking change to anything here only happens in a new major version.

| Surface                 | Stable in 1.x                                                                                                      | May change in a minor release            |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------- |
| **Commands**            | `scan`, `fix`, `checks`, `explain`, `init`, `version`, `help` and their arguments                                  | New commands                             |
| **Flags and env vars**  | Every flag in `chaperone <command> --help`, its `CHAPERONE_*` variable, and its default                            | New flags                                |
| **Exit codes**          | `0` nothing met `--fail-on`; `1` something did, no installation was found, or a usage error; `2` an internal error | —                                        |
| **JSON report**         | Its shape, as published in [`schema/report.schema.json`](../schema/report.schema.json) (`schemaVersion: 1`)        | New optional fields                      |
| **SARIF report**        | SARIF 2.1.0; rule IDs are check IDs; `partialFingerprints` stay stable for an unchanged finding                    | New properties                           |
| **Check IDs**           | An ID never changes meaning and is never reused, even after its check is removed                                   | New checks                               |
| **`.chaperonerc.json`** | Every documented key and what it means                                                                             | New optional keys                        |
| **Plugin API**          | The `Check` interface and the exports of `@alpay_altuntas/chaperone/plugin` (`apiVersion: 1`)                      | New optional `Check` fields; new exports |
| **Baselines**           | A JSON report saved by any 1.x release loads as a `--baseline` in any later 1.x release                            | —                                        |

## Changes that are not breaking, but can change your CI result

These follow the policy already in `CHANGELOG.md`: they ship in a
**minor** release, never a patch, and the changelog lists them under
**May change CI results**.

- A new check.
- A check's severity changing.
- A detection improvement that finds something it used to miss.
- New bundled advisory data (also refreshed monthly; see
  `.github/workflows/refresh-vulndb.yml`).

To keep a CI result fixed across upgrades, pin the version
(`npm install -g @alpay_altuntas/chaperone@1.2.3`) and use `--baseline`.

The posture score's formula has its own version (`summary.scoreVersion`
in the JSON report). A new formula is a minor release, and the version
number changes with it, so a score is only compared with scores of the
same `scoreVersion`.

## Not covered

- **Console, Markdown, HTML and GitHub Actions output text.** It's
  written for people and gets reworded. Parse `--format json` or
  `--format sarif` instead.
- **Finding messages and remediation text**, in any format, including
  the JSON report's `message` and `remediation` fields.
- **Anything imported from the package other than `./plugin` and
  `./report.schema.json`.** Internals aren't exported, and their file
  layout changes freely.
- **The `AgentModel` fields a plugin reads**, beyond the guarantee that
  1.x only adds fields. A field a built-in check stops needing may keep
  its name but lose precision; check the changelog when writing plugins.

## Deprecation

A stable surface is removed only in a major version. In 1.x it is first
marked deprecated: it keeps working, prints a warning naming its
replacement, and the changelog says so under **Deprecated**.

## Versions of the contracts

| Contract      | Current version | Where it's declared                                                   |
| ------------- | --------------- | --------------------------------------------------------------------- |
| JSON report   | `1`             | `schemaVersion` in each report; `REPORT_SCHEMA_VERSION` in `./plugin` |
| Plugin API    | `1`             | `apiVersion` on a `Check`; `PLUGIN_API_VERSION` in `./plugin`         |
| Posture score | `2`             | `summary.scoreVersion` in each report                                 |

A plugin that declares an `apiVersion` this Chaperone doesn't support is
refused at load time, with a message naming both versions.

## Node.js

1.x supports the Node.js versions that are in active or maintenance LTS
when it is released, starting at Node 22.12. Raising the minimum Node
version is a major change, unless that Node version has reached end of
life.
