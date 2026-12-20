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

### 0.6.1 — Security patch

- [x] zod 4.6.6 (CVE-2023-54404); `npm audit --omit=dev` is clean.
- [x] CI fails on any runtime-dependency advisory; a daily scheduled
      audit catches advisories published between pushes.
- [x] Dev tooling on patched releases (two critical `vite` advisories
      cleared).

### 0.7.0 — Fewer dependencies

- [ ] Replace `commander` with Node's built-in `util.parseArgs`, keeping
      every flag, env var, and help text.
- [ ] Replace `picocolors` with Node's built-in `util.styleText`.
- [ ] Parser spike: replace the `typescript` runtime dependency (24 MB)
      with a small, permissively licensed, dependency-free parser that
      handles `.ts` skills. Accept only if the AST test suite passes
      unchanged; otherwise keep TypeScript and record why.
- [ ] Stop publishing source maps; add a package-size budget to CI.
- [ ] Remove `legacy-peer-deps=true` from `.npmrc` if nothing needs it.
- [ ] Deprecation warnings for `check-update` and `--docker`.

Target runtime dependencies: `yaml`, `ignore`, `zod` (+ the parser, if
the spike succeeds).

### 0.8.0 — Stability contract

- [ ] Write down what semver covers: CLI flags and env vars, exit codes,
      the JSON report (published, versioned JSON Schema), SARIF shape,
      check IDs (never reused), the `.chaperonerc.json` schema, and the
      plugin `Check` interface (with an `apiVersion`).
- [ ] CLI-only package: stop exporting internals through `main`; export
      only the types plugin authors need.
- [ ] Remove `check-update` and `--docker`.

### 0.9.0 — Polish and coverage (→ 1.0.0-rc.1)

- [ ] Shorter reports: group repeated findings of one check, show paths
      relative to the target.
- [ ] `chaperone scan` with no path detects the current directory first
      (`.mcp.json`, `.claude/`) before the Clawdbot-style defaults.
- [ ] The hardened `clean-agent` fixture scores A (today 81/B, because
      git doesn't keep file modes).
- [ ] OpenClaw: model channel policies and `tools.exec`, or label
      clearly which default-profile keys are Chaperone's own convention.
- [ ] Windows CI job becomes blocking.
- [ ] Docs: move `instruction.md`, `improvement_plan.md`,
      `PROPOSED_FIXES.md` to `docs/history/`; shorten the README.

### 1.0.0

- [ ] Release candidate tested against real installs (Clawdbot-style,
      MCP, Claude Code).
- [ ] Migration guide from 0.6.x.

## After 1.0

- AST-based Python analysis (today: regex).
- More agent profiles (Codex CLI, Gemini CLI).
