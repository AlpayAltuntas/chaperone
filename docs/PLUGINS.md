# Writing plugins

A plugin adds your own checks to `chaperone scan`: an organization
policy, a check for an in-house agent, anything the built-in catalog
doesn't cover.

> **A plugin is arbitrary code, run with no sandbox.** Loading one means
> trusting it exactly as much as any dependency you `npm install` and
> run. Only load plugins you've read. Nothing is loaded unless you name
> it, and Chaperone prints a warning to stderr every time one is.

## Loading a plugin

```bash
chaperone scan ~/clawd --plugin ./my-checks.cjs   # repeatable
```

Or in `.chaperonerc.json` (loaded before any `--plugin` flags):

```json
{ "plugins": ["./my-checks.cjs"] }
```

A plugin check runs alongside the built-in ones: it feeds `--fail-on`
and the posture score the same way, and appears in every report format.
A check ID that collides with a built-in or another plugin's check is an
error, never a silent override.

## A plugin module

The module's default export is one check or an array of checks. Plain
CommonJS works, and so does ESM (`.mjs`, or `.js` in a
`"type": "module"` package), except a module with top-level `await`:
plugins load synchronously, so move the `await` into `run()` or a
function it calls.

```js
// my-checks.mjs
import { defineCheck } from '@alpay_altuntas/chaperone/plugin';

export default defineCheck({
  apiVersion: 1,
  id: 'ACME-001',
  title: 'Skill name flagged by organization policy',
  severity: 'medium',
  category: 'supply-chain',
  owasp: 'LLM05: Supply Chain',
  detects: "A skill whose name contains 'experimental'.",
  heuristic: "Skill name (case-insensitive) contains 'experimental'.",
  remediation: 'Rename the skill or get security sign-off.',
  run(model) {
    return model.skills
      .filter((skill) => skill.name.toLowerCase().includes('experimental'))
      .map((skill) => ({
        checkId: 'ACME-001',
        title: 'Skill name flagged by organization policy',
        severity: 'medium',
        category: 'supply-chain',
        owasp: 'LLM05: Supply Chain',
        message: `Skill '${skill.name}' matches the 'experimental' naming policy.`,
        location: { filePath: skill.manifestPath, line: null, detail: skill.name },
        remediation: 'Rename the skill or get security sign-off.',
      }));
  },
});
```

`defineCheck` returns its argument unchanged; it's there so your editor
type-checks the check. The import is optional: a plain object works the
same, as in [`samplePlugin.cjs`](../test/fixtures/plugins/samplePlugin.cjs).
To use it, install Chaperone as a dev dependency of the plugin's
package.

## The `Check` interface

| Field                                 | Required | Meaning                                                                                                        |
| ------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------- |
| `id`                                  | yes      | Unique ID. Use your own prefix, not `CHAP-`.                                                                   |
| `title`                               | yes      | Short name, shown in reports.                                                                                  |
| `severity`                            | yes      | `critical`, `high`, `medium`, `low` or `info`. A finding may set its own severity.                             |
| `category`                            | yes      | `secrets`, `agency`, `supply-chain`, `injection`, `network` or `observability`.                                |
| `owasp`                               | yes      | The OWASP LLM Top 10 mapping, as text.                                                                         |
| `detects`, `heuristic`, `remediation` | yes      | What `chaperone explain` and the SARIF rule help show.                                                         |
| `run(model)`                          | yes      | Returns an array of findings. Gets a frozen copy of the model; it can't change what other checks see.          |
| `apiVersion`                          | no       | The plugin API version the check was written for. Omitted means 1; a version this Chaperone lacks is an error. |
| `severityNote`                        | no       | When the severity varies, how (shown by `explain`).                                                            |
| `appliesToProfiles`                   | no       | Profiles the check runs under (`default`, `mcp`, `claude-code`). Omitted means all.                            |
| `appliesToConfig`                     | no       | Config formats it reads (`chaperone`, `openclaw`). Omitted means all. See [PROFILES.md](PROFILES.md).          |

A check that doesn't apply is listed as not applicable in the report,
rather than silently missing.

Each finding has `checkId`, `title`, `severity`, `category`, `owasp`,
`message`, `remediation` and a `location` (`filePath`, `line` or `null`,
and a `detail` such as a config key or skill name). Never put a raw
secret in a message: the model's secret values are already masked, so
quote those.

## What you can rely on

`@alpay_altuntas/chaperone/plugin` exports the `Check` type, the model
types (`AgentModel`, `Skill`, `ConfigModel`, `Finding`,
`FindingLocation`, `Severity`, `CheckCategory`, `ConfigDialect`,
`CapabilityEvidence`, `DiscoveryProfile`), `PLUGIN_API_VERSION`,
`REPORT_SCHEMA_VERSION` and `defineCheck`. These are covered by semver
([STABILITY.md](STABILITY.md)): a 1.x release may add optional fields
and exports, but won't remove or change one. Nothing else in the
package is importable.

A check that throws doesn't stop the scan: it shows up as an `info`
finding, "Internal error running <id>", with the error message, and the
other checks still run.
