# Chaperone — Roadmap to 1.0.0

Written 2026-12-19, from 0.6.0. The aim of 1.0.0: a stable, small,
pleasant-to-use scanner whose own supply chain is as clean as the ones
it audits. The earlier plans (`improvement_plan.md`, `PROPOSED_FIXES.md`)
are finished history in `docs/history/`; this is the current plan. Decisions get their reasoning in
`DECISIONS.md` as usual.

## Starting point (0.6.0)

- Healthy core: 1,109 tests in 106 files pass; a scan of the vulnerable
  fixture takes about 0.7 s.
- Socket flags the published package. The causes:
  - **Vulnerability:** `zod@4.6.5` had a high CVE. Socket caps the
    Vulnerability score at 50 while any dependency has a known
    vulnerability.
  - **License:** every runtime dependency is MIT, ISC or Apache-2.0. The
    "non-permissive license" alert most likely comes from the third-party
    notices bundled inside `typescript` (unconfirmed: Socket's alert
    doesn't name the file).
  - **Supply chain:** dependency alerts (`commander`: shell, env vars) and
    our own (network in `check-update`, shell in `--docker`, dynamic
    require in `--plugin`, env vars, filesystem, and "debug access", which
    is our detector's own strings for `eval`/`vm`).
- No stability contract: nothing says what 1.0 promises to keep.

### What "100 on Socket" can and can't mean

Socket's scores (docs.socket.dev, "Package scores") mix code-controlled
factors with ones only time and adoption move:

| Score         | Code can fix                                   | Not fixable in code                                            |
| ------------- | ---------------------------------------------- | -------------------------------------------------------------- |
| Vulnerability | Dependency CVEs (0.6.1)                        | —                                                              |
| License       | Dropping `typescript` at runtime (0.7.0 spike) | —                                                              |
| Supply chain  | Fewer dependencies, fewer capability alerts    | Download count; filesystem access (a file scanner reads files) |
| Quality       | Package size, README                           | "Unpopular package" (downloads)                                |
| Maintenance   | Regular releases                               | Number of npm maintainers (add one)                            |

We will not rename or split detector strings to dodge alerts: that is
the obfuscation `CHAP-SUP-005` exists to flag.

## Decisions taken

1. **`chaperone check-update` is removed** in 0.8.0 (deprecated in
   0.7.0). It is the only network access in the package; `npm outdated
-g @alpay_altuntas/chaperone` does the same job.
2. **`--docker` is replaced** by a documented two-step flow (`docker cp
<container>:<path> ./dir && chaperone scan ./dir`), deprecated in
   0.7.0 and removed in 0.8.0. It is the only place Chaperone spawns a
   process.
3. **`--plugin` stays.** Extensibility is worth a low-severity
   dynamic-require alert.
4. **Second npm maintainer:** an owner action, outside the code.

## Releases

The 0.7.0, 0.8.0 and 0.9.0 stages below all shipped together in release
**0.7.0** (2026-12-20). 1.0.0 follows once it has been in use, with no
further changes planned.

### 0.6.1 — Security patch

- [x] zod 4.6.6 (CVE-2023-54404); `npm audit --omit=dev` is clean.
- [x] CI fails on any runtime-dependency advisory; a daily scheduled
      audit catches advisories published between pushes.
- [x] Dev tooling on patched releases (two critical `vite` advisories
      cleared).

### 0.7.0 — Fewer dependencies

- [x] Replace `commander` with Node's built-in `util.parseArgs`, keeping
      every flag, env var, and help text.
- [x] Replace `picocolors` with built-in styling. Done with plain ANSI
      codes rather than `util.styleText`, to keep picocolors' exact color
      detection (DECISIONS.md, "0.7.0 work").
- [x] Parser spike: replace the `typescript` runtime dependency (24 MB)
      with a small, permissively licensed, dependency-free parser that
      handles `.ts` skills. Accept only if the AST test suite passes
      unchanged; otherwise keep TypeScript and record why. Accepted:
      `acorn` with `@sveltejs/acorn-typescript` (MIT, no dependencies of
      their own), and findings on every sample install match 0.6.0.
- [x] Stop publishing source maps; add a package-size budget to CI.
- [x] Remove `legacy-peer-deps=true` from `.npmrc` if nothing needs it.
      Kept: a fresh resolve still crashes npm 10.9 without it (DECISIONS.md).
- [x] Deprecation warnings for `check-update` and `--docker`. Superseded:
      the 0.7, 0.8 and 0.9 stages shipped together as release 0.7.0, so
      both were removed outright, and using them prints the replacement.

Target runtime dependencies: `yaml`, `ignore`, `zod` (+ the parser, if
the spike succeeds). Reached: those three plus `acorn` and its
TypeScript plugin.

### 0.8.0 — Stability contract

- [x] Write down what semver covers: CLI flags and env vars, exit codes,
      the JSON report (published, versioned JSON Schema), SARIF shape,
      check IDs (never reused), the `.chaperonerc.json` schema, and the
      plugin `Check` interface (with an `apiVersion`).
- [x] CLI-only package: stop exporting internals through `main`; export
      only the types plugin authors need.
- [x] Remove `check-update` and `--docker`.

### 0.9.0 — Polish and coverage

- [x] Shorter reports: group repeated findings of one check, show paths
      relative to the target.
- [x] `chaperone scan` with no path detects the current directory first
      (`.mcp.json`, `.claude/`) before the Clawdbot-style defaults.
- [x] The hardened `clean-agent` fixture scores A (today 81/B, because
      git doesn't keep file modes). Set up as a real install (owner-only
      modes, its env vars set) it scores 100/A, as the README's "try it"
      shows; the fixture itself stays as committed.
- [x] OpenClaw: model channel policies and `tools.exec`, or label
      clearly which default-profile keys are Chaperone's own convention.
      Both: `CHAP-INJ-006`, `CHAP-AGY-009`, `CHAP-AGY-010`, and
      convention-only checks are scoped by config format.
- [x] Windows CI job becomes blocking.
- [x] Docs: move `instruction.md`, `improvement_plan.md`,
      `PROPOSED_FIXES.md` to `docs/history/`; shorten the README.

### 1.0.0

- [x] Release candidate tested against real installs (Clawdbot-style,
      MCP, Claude Code). Claude Code and MCP on a real machine (which
      found and fixed the empty-user-config case); no real OpenClaw or
      Clawdbot install was available, so those rely on fixtures written
      from OpenClaw's documentation.
- [x] Migration guide from 0.6.x (`docs/MIGRATING-1.0.md`).

## After 1.0

- AST-based Python analysis (today: regex).
- More agent profiles (Codex CLI, Gemini CLI).
