# Contributing

Thanks for helping. Security issues go through [SECURITY.md](SECURITY.md),
not public issues.

## Setup

Node.js ≥ 22.12.

```bash
npm install
npm run lint             # ESLint
npm run format           # Prettier --check
npm run typecheck        # tsc over src/
npm run typecheck:tests  # tsc over src/ and test/
npm run build            # compile to dist/
npm test                 # vitest
```

CI also runs `npm audit` (any advisory in a runtime dependency fails),
a package-size budget, and the test suite on Linux, macOS and Windows.

## Adding a check

Add one module under `src/checks/<category>/` and register it in
`src/checks/index.ts`; the engine doesn't change. Every check needs a
case where it fires and one where it stays silent (see `test/checks/`).
Then run `npm run docs:checks` to regenerate [CHECKS.md](CHECKS.md);
CI fails when it's stale. A check that only makes sense for one profile
or config format declares `appliesToProfiles` / `appliesToConfig`.

A new check, a severity change, or a detection that finds more is a
**minor** release and goes under "May change CI results" in the
changelog ([docs/STABILITY.md](docs/STABILITY.md)).

## Tests worth knowing about

- **Golden reports** (`test/scan/reporterSnapshots.test.ts`) snapshot
  every format's full output for both sample installs. A deliberate
  output change means `npx vitest run test/scan/reporterSnapshots.test.ts -u`,
  then reviewing the snapshot diff like any other change.
- **The JSON report schema** (`schema/report.schema.json`) is generated
  from `src/reporters/schema.ts` by `npm run docs:schema`; CI checks it's
  current, and a test validates real reports against it.
- **Fuzz tests** (`*.fuzz.test.ts`, [fast-check](https://github.com/dubzzz/fast-check))
  cover the config parser and the `.gitignore` matcher.
- **A performance test** (`test/scan/performance.test.ts`) scans a
  generated 500-skill install within a generous time limit, to catch an
  accidental O(n²).
- **No network** (`test/scan/noNetworkCalls.test.ts`) fails if a scan
  opens a connection.
- **Mutation testing** (`npm run mutation`, [Stryker](https://stryker-mutator.io/))
  runs on a small, fast subset in a separate, non-blocking CI job.
- **Windows**: tests that need POSIX file modes skip there; everything
  else runs. Use `path.join` in expected paths.

## Sample installs

`test/fixtures/vulnerable-agent` trips nearly every check;
`test/fixtures/clean-agent` is its hardened twin. Git doesn't keep file
modes, so tests that care copy a fixture to a temp directory and
`chmod` it (see `test/scan/fullCatalog.test.ts`). Every credential in a
fixture is fake and says so.

## The offline vulnerability snapshot

`CHAP-SUP-003` matches dependencies against a bundled OSV snapshot
(`src/checks/shared/vulnDb.ts`). `npm run refresh:vulndb` regenerates
it. It's the one script in the repository that uses the network; `scan`,
`test` and `build` never run it. A scheduled workflow
(`.github/workflows/refresh-vulndb.yml`) runs it monthly and opens a
pull request with the result. Review its diff like any other change.

## Before a release

`npm test` doesn't exercise the installed binary; CI's "Verify the
packaged binary" step does (`npm pack`, install the tarball, run it).
Run the same by hand after changing `src/cli.ts` or `package.json`:

```bash
npm run build && npm pack
mkdir -p /tmp/chaperone-pack-check && cd /tmp/chaperone-pack-check
npm init -y && npm install /path/to/chaperone/*.tgz
npx chaperone --version
npx chaperone scan /path/to/chaperone/test/fixtures/vulnerable-agent
```

Design decisions and their reasoning go in [DECISIONS.md](DECISIONS.md).
The documents Chaperone was originally built from are in
[docs/history/](docs/history/README.md).
