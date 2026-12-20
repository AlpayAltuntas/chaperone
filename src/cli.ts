#!/usr/bin/env node
import { realpathSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { ALL_CHECKS } from './checks/index.js';
import {
  CliError,
  formatCommandHelp,
  formatProgramHelp,
  parseCommand,
  wantsHelp,
  type CommandSpec,
} from './cliArgs.js';
import { findNewFindings, loadBaseline } from './config/baseline.js';
import {
  applyChaperoneConfig,
  DEFAULT_CONFIG_FILENAME,
  loadChaperoneConfig,
  type ChaperoneConfig,
} from './config/chaperoneConfig.js';
import { errorMessage } from './discovery/errors.js';
import { DISCOVERY_PROFILES, discoverAgent, type DiscoveryProfile } from './discovery/index.js';
import { defaultTarget, detectProfile } from './discovery/profileDetection.js';
import { writeStarterConfig } from './config/initConfig.js';
import { advisoryDataInfo, loadVulnDbFile, resetVulnDb } from './checks/shared/advisoryDb.js';
import { expandAllPattern } from './discovery/multiRoot.js';
import { runChecks, type RunChecksResult } from './engine/index.js';
import { loadPlugins, mergeChecks } from './engine/pluginLoader.js';
import { SEVERITY_ORDER, severityMeetsThreshold } from './engine/severity.js';
import type { Check } from './engine/types.js';
import { applyFixPlan, FIXERS, renderFixPlan, type FixPlan } from './fix/index.js';
import {
  CheckCategorySchema,
  type AgentModel,
  type CheckCategory,
  type FilePermissionFact,
  type Finding,
  type Severity,
} from './model/types.js';
import {
  REPORT_FORMATS,
  renderMultiTargetReport,
  type ReportFormat,
  type ScanReport,
  type TargetReport,
} from './reporters/index.js';
import type { ScanMetadata } from './reporters/types.js';
import { VERSION } from './version.js';

interface ScanCommandOptions {
  format: ReportFormat;
  failOn: Severity;
  output?: string;
  color: boolean;
  only?: string[];
  skip?: string[];
  onlyCategory?: CheckCategory[];
  skipCategory?: CheckCategory[];
  minSeverity?: Severity;
  quiet?: boolean;
  summaryOnly?: boolean;
  config?: string;
  baseline?: string;
  vulnDb?: string;
  /** Set by the scan action when CHAP-SEC-007 was skipped because CI is set (PROPOSED_FIXES.md 7.4.5). */
  ciSkippedEnvCheck?: boolean;
  /** Unset means auto-detect per target (PROPOSED_FIXES.md 6.3). */
  profile?: DiscoveryProfile;
  all?: string;
  plugin?: string[];
}

const ENV_CHECK_ID = 'CHAP-SEC-007';

/** `CI` set to anything but an explicit false value, as GitHub Actions, GitLab, CircleCI, and others do. */
export function isCiEnvironment(env: NodeJS.ProcessEnv): boolean {
  const value = env['CI'];
  return value !== undefined && value !== '' && !['false', '0'].includes(value.toLowerCase());
}

function parseFormat(value: string): ReportFormat {
  if (!(REPORT_FORMATS as readonly string[]).includes(value)) {
    throw new Error(`must be one of: ${REPORT_FORMATS.join(', ')}`);
  }
  return value as ReportFormat;
}

function parseSeverity(value: string): Severity {
  if (!(SEVERITY_ORDER as readonly string[]).includes(value)) {
    throw new Error(`must be one of: ${SEVERITY_ORDER.join(', ')}`);
  }
  return value as Severity;
}

function parseProfile(value: string): DiscoveryProfile {
  if (!(DISCOVERY_PROFILES as readonly string[]).includes(value)) {
    throw new Error(`must be one of: ${DISCOVERY_PROFILES.join(', ')}`);
  }
  return value as DiscoveryProfile;
}

function parseCheckIdList(value: string): string[] {
  return value
    .split(',')
    .map((id) => id.trim())
    .filter((id) => id.length > 0);
}

const CHECK_CATEGORIES = CheckCategorySchema.options;

function parseCategoryList(value: string): CheckCategory[] {
  const raw = value
    .split(',')
    .map((category) => category.trim())
    .filter((category) => category.length > 0);
  for (const category of raw) {
    if (!(CHECK_CATEGORIES as readonly string[]).includes(category)) {
      throw new Error(`must be one of: ${CHECK_CATEGORIES.join(', ')}`);
    }
  }
  return raw as CheckCategory[];
}

/** A display filter over already-run findings — never affects --fail-on, which always evaluates the full, unfiltered result (improvement_plan.md 3.8). */
function applyDisplayFilters(findings: readonly Finding[], options: ScanCommandOptions): Finding[] {
  let result = [...findings];
  if (options.onlyCategory !== undefined) {
    const set = new Set(options.onlyCategory);
    result = result.filter((finding) => set.has(finding.category));
  }
  if (options.skipCategory !== undefined) {
    const set = new Set(options.skipCategory);
    result = result.filter((finding) => !set.has(finding.category));
  }
  if (options.minSeverity !== undefined) {
    const threshold = options.minSeverity;
    result = result.filter((finding) => severityMeetsThreshold(finding.severity, threshold));
  }
  return result;
}

/**
 * A skipped entry when file modes couldn't be read (Windows, where Node
 * synthesizes them): the permission checks then find nothing, and the
 * report must say they couldn't look rather than imply all is well.
 */
export function unknownPermissionsNote(
  permissions: readonly FilePermissionFact[],
): Array<{ path: string; reason: string }> {
  return permissions.some((fact) => fact.exists && fact.groupOrOtherReadable === null)
    ? [
        {
          path: '(file permissions)',
          reason:
            'file modes are unknown on this platform (Windows has no POSIX modes), so CHAP-SEC-003, CHAP-SEC-004, CHAP-SEC-006, CHAP-SEC-008 and CHAP-OBS-004 could not check who can read or write these files',
        },
      ]
    : [];
}

function dialectLabel(dialect: string): string {
  return dialect === 'openclaw' ? 'OpenClaw (openclaw.json)' : "Chaperone's convention";
}

/** Renders the `checks` subcommand's catalog listing (id, title, severity). */
export function formatChecksList(checks: readonly Check[]): string {
  const lines = [`Chaperone check catalog (${String(checks.length)} checks)`, ''];
  for (const check of checks) {
    lines.push(`${check.id.padEnd(14)} ${check.severity.toUpperCase().padEnd(9)} ${check.title}`);
  }
  return lines.join('\n');
}

/**
 * Renders the `explain <check-id>` subcommand's full detail for one
 * check — the same detects/heuristic/remediation fields CHECKS.md is
 * generated from (improvement_plan.md 3.7/4.2), so this and the doc
 * can't drift apart.
 */
export function formatCheckExplanation(check: Check): string {
  const severityLabel = check.severityNote ?? check.severity.toUpperCase();
  return [
    `${check.id} — ${check.title}`,
    '',
    `Severity: ${severityLabel}`,
    `Category: ${check.category}`,
    `OWASP:    ${check.owasp}`,
    ...(check.appliesToProfiles !== undefined
      ? [`Profiles: ${check.appliesToProfiles.join(', ')} only`]
      : []),
    ...(check.appliesToConfig !== undefined
      ? [`Configs:  ${check.appliesToConfig.map(dialectLabel).join(', ')} only`]
      : []),
    '',
    'Detects:',
    `  ${check.detects}`,
    '',
    'Heuristic:',
    `  ${check.heuristic}`,
    '',
    'Remediation:',
    `  ${check.remediation}`,
  ].join('\n');
}

/** Applies --only/--skip and runs the check suite; a usage error if the filters leave nothing to run. */
function runCheckSuite(
  model: AgentModel,
  checks: readonly Check[],
  options: ScanCommandOptions,
  profile: DiscoveryProfile,
): RunChecksResult {
  const runOptions = {
    ...(options.only ? { only: options.only } : {}),
    ...(options.skip ? { skip: options.skip } : {}),
    profile,
  };
  const result = runChecks(model, checks, runOptions);

  if (result.checksRun.length === 0) {
    throw new CliError(
      result.checksNotApplicable.length > 0
        ? `--only/--skip left no checks that apply to --profile ${profile}. Run \`chaperone checks\` to see available check IDs.`
        : result.checksNotApplicableToConfig.length > 0
          ? `--only/--skip left no checks that apply to this config format (${model.config.dialect ?? 'chaperone'}). Run \`chaperone checks\` to see available check IDs.`
          : '--only/--skip left no checks to run. Run `chaperone checks` to see available check IDs.',
    );
  }

  return result;
}

interface OneTargetSpec {
  /** Passed straight through to discoverAgent as targetPath. */
  targetPath: string | undefined;
}

interface OneTargetResult {
  metadata: ScanMetadata;
  /** Config-/baseline-adjusted, NOT display-filtered — --fail-on and score aggregation must see every finding that actually ran, same rule renderReport's callers already follow for a single target (improvement_plan.md 3.8). */
  findings: Finding[];
  displayFindings: Finding[];
  targetRootResolved: boolean;
}

/**
 * The full discover -> check -> config/baseline-adjust -> display-filter
 * pipeline for exactly one target — factored out of the scan action so
 * --all (improvement_plan.md 3.2) can run it once per
 * target and let reporters/index.ts's renderMultiTargetReport aggregate
 * the results, while a single target (still the overwhelming majority of
 * invocations) goes through the exact same function with no behavior
 * change.
 */
function scanOneTarget(
  spec: OneTargetSpec,
  checks: readonly Check[],
  options: ScanCommandOptions,
  rcConfig: ChaperoneConfig,
  baseline: ScanReport | undefined,
  knownIds: ReadonlySet<string>,
): OneTargetResult {
  // With no --profile, pick the profile from the files the target holds
  // (PROPOSED_FIXES.md 6.3); the report says it was detected.
  let profile: DiscoveryProfile;
  let profileDetected = false;
  if (options.profile !== undefined) {
    profile = options.profile;
  } else {
    const detection = detectProfile(spec.targetPath);
    if ('error' in detection) {
      throw new CliError(detection.error);
    }
    profile = detection.profile;
    profileDetected = detection.detected;
  }

  const { model, targetRootResolved } = discoverAgent({
    profile,
    ...(spec.targetPath === undefined ? {} : { targetPath: spec.targetPath }),
  });

  // No point evaluating checks against an empty/placeholder model when
  // no installation was even located — every "finding" would be about a
  // target that doesn't exist, which is confusing, not helpful.
  const suite = targetRootResolved ? runCheckSuite(model, checks, options, profile) : null;
  const rawFindings = suite?.findings ?? [];
  // Surfaced like any other skipped input so a profile-scoped check is
  // never silently missing from a report (PROPOSED_FIXES.md 2.8).
  const skipped = [
    ...model.skipped,
    ...(suite !== null && suite.checksNotApplicable.length > 0
      ? [
          {
            path: `(profile: ${profile})`,
            reason: `checks not applicable to this profile: ${suite.checksNotApplicable.join(', ')}`,
          },
        ]
      : []),
    ...(suite !== null && suite.checksNotApplicableToConfig.length > 0
      ? [
          {
            path: `(config: ${model.config.dialect ?? 'chaperone'})`,
            reason: `${
              (model.config.dialect ?? 'chaperone') === 'openclaw'
                ? "checks that read Chaperone's own config keys, which openclaw.json doesn't use"
                : "checks for OpenClaw's openclaw.json, not this config format"
            }: ${suite.checksNotApplicableToConfig.join(', ')}`,
          },
        ]
      : []),
    ...(suite !== null && options.ciSkippedEnvCheck === true
      ? [
          {
            path: '(CI)',
            reason: `${ENV_CHECK_ID} skipped: CI is set, so Chaperone's environment is the runner's, not the agent's. Pass --only ${ENV_CHECK_ID} to run it anyway.`,
          },
        ]
      : []),
    ...(suite !== null ? unknownPermissionsNote(model.permissions) : []),
  ];

  // severityOverrides/ignore are a real reclassification the user has
  // consciously made, so — unlike the purely cosmetic display filters
  // below — this result feeds --fail-on and the score too, not just
  // what's rendered (improvement_plan.md 3.4).
  const { findings: configAdjustedFindings, warnings: configWarnings } = applyChaperoneConfig(
    rawFindings,
    rcConfig,
    knownIds,
  );
  for (const warning of configWarnings) {
    console.error(`chaperone: warning: ${warning}`);
  }

  // --baseline (improvement_plan.md 3.5) is, like severityOverrides/
  // ignore just above, a real narrowing of what "counts" — the whole
  // point is to let --fail-on gate on new findings only, not just to
  // hide old ones from the printed report.
  const findings =
    baseline !== undefined
      ? findNewFindings(configAdjustedFindings, baseline, model.targetRoot)
      : configAdjustedFindings;

  // Category/severity filters are purely presentational — --fail-on
  // always evaluates the full (config-/baseline-adjusted) `findings`,
  // never this filtered view (improvement_plan.md 3.8).
  const displayFindings = applyDisplayFilters(findings, options);

  const checksRun = new Set(suite?.checksRun ?? []);
  const metadata: ScanMetadata = {
    target: model.targetRoot,
    targetRootResolved,
    timestamp: new Date().toISOString(),
    toolVersion: VERSION,
    inspected: model.inspected,
    skipped,
    checks: checks.filter((check) => checksRun.has(check.id)),
    profile,
    profileDetected,
    advisoryData: advisoryDataInfo(),
    sourceRoot: model.git.gitRootPath ?? model.targetRoot,
  };

  return { metadata, findings, displayFindings, targetRootResolved };
}

const PROGRAM = 'chaperone';
const DESCRIPTION =
  'Security scanner that audits self-hosted personal AI agents for OWASP-LLM-mapped security weaknesses.';

const SCAN_COMMAND: CommandSpec = {
  name: 'scan',
  summary: 'Scan an agent installation and report security findings',
  args: [
    {
      name: 'path',
      required: false,
      description:
        'agent root/config directory to scan (default: the current directory if it holds an agent install, otherwise the known default locations; MCP and Claude Code configs in the current directory are found either way)',
    },
  ],
  options: [
    {
      name: 'format',
      value: '<format>',
      description: `output format (${REPORT_FORMATS.join('|')})`,
      parse: parseFormat,
      default: 'console',
      env: 'CHAPERONE_FORMAT',
    },
    {
      name: 'fail-on',
      value: '<severity>',
      description: 'minimum severity for a non-zero exit code',
      parse: parseSeverity,
      default: 'high',
      env: 'CHAPERONE_FAIL_ON',
    },
    {
      name: 'output',
      value: '<file>',
      description: 'write the report to a file instead of stdout',
      env: 'CHAPERONE_OUTPUT',
    },
    { name: 'no-color', description: 'disable colored console output' },
    {
      name: 'only',
      value: '<ids>',
      description: 'run only the listed check IDs (comma-separated)',
      parse: parseCheckIdList,
    },
    {
      name: 'skip',
      value: '<ids>',
      description: 'skip the listed check IDs (comma-separated)',
      parse: parseCheckIdList,
    },
    {
      name: 'only-category',
      value: '<categories>',
      description: `only display findings in these categories, comma-separated (${CHECK_CATEGORIES.join('|')}) — a display filter, doesn't change which checks run or --fail-on`,
      parse: parseCategoryList,
      env: 'CHAPERONE_ONLY_CATEGORY',
    },
    {
      name: 'skip-category',
      value: '<categories>',
      description:
        'hide findings in these categories, comma-separated — a display filter, same caveat as --only-category',
      parse: parseCategoryList,
      env: 'CHAPERONE_SKIP_CATEGORY',
    },
    {
      name: 'min-severity',
      value: '<severity>',
      description:
        'only display findings at or above this severity — a display filter, distinct from --fail-on (which always evaluates every finding)',
      parse: parseSeverity,
      env: 'CHAPERONE_MIN_SEVERITY',
    },
    {
      name: 'quiet',
      description: 'print one compact line per finding (id + severity) instead of full detail',
    },
    {
      name: 'summary-only',
      description: 'print only the summary line and posture score, no findings',
    },
    {
      name: 'config',
      value: '<file>',
      description: `suppression/override config file (default: ./${DEFAULT_CONFIG_FILENAME} if present) — severityOverrides, ignore (with expires), disabledChecks, scoreWeights`,
      env: 'CHAPERONE_CONFIG',
    },
    {
      name: 'vuln-db',
      value: '<file>',
      description:
        'an OSV JSON export (array of records, or {"vulns": [...]}) to match dependencies against, in addition to the bundled offline snapshot — read locally, never fetched',
      env: 'CHAPERONE_VULN_DB',
    },
    {
      name: 'baseline',
      value: '<file>',
      description:
        'a prior JSON report (chaperone scan --format json --output <file>) — report only findings new since then',
      env: 'CHAPERONE_BASELINE',
    },
    {
      name: 'profile',
      value: '<profile>',
      description: `discovery profile (${DISCOVERY_PROFILES.join('|')}) — 'default' is the documented Clawdbot/Moltbot/OpenClaw-style format, 'mcp' reads an MCP server config (.mcp.json, .vscode/mcp.json, claude_desktop_config.json, ...), 'claude-code' reads Claude Code's .claude/settings*.json and .mcp.json`,
      parse: parseProfile,
      env: 'CHAPERONE_PROFILE',
    },
    {
      name: 'all',
      value: '<pattern>',
      description:
        "scan every immediate subdirectory of a parent (`~/agents/*` — quote it so your shell doesn't expand it first), producing one aggregate report; a pattern with no trailing /* is a single directory",
      env: 'CHAPERONE_ALL',
    },
    {
      name: 'plugin',
      value: '<path>',
      description:
        'load a third-party check module (repeatable) — arbitrary code, full AgentModel access, no sandboxing; only load ones you trust',
      repeatable: true,
    },
  ],
  conflicts: [['quiet', 'summary-only']],
};

const INIT_COMMAND: CommandSpec = {
  name: 'init',
  summary: 'Write a starter .chaperonerc.json with every option explained (never overwrites)',
  args: [
    {
      name: 'dir',
      required: false,
      description: 'directory to write .chaperonerc.json into (default: current directory)',
    },
  ],
  options: [],
};

const CHECKS_COMMAND: CommandSpec = {
  name: 'checks',
  summary: 'List all available checks (id, title, severity)',
  args: [],
  options: [],
};

const EXPLAIN_COMMAND: CommandSpec = {
  name: 'explain',
  summary: 'Print full detail (detects, heuristic, remediation) for one check',
  args: [
    {
      name: 'check-id',
      required: true,
      description: 'a check ID, e.g. CHAP-SEC-001 (see `chaperone checks`)',
    },
  ],
  options: [],
};

const FIX_COMMAND: CommandSpec = {
  name: 'fix',
  summary: "Guided remediation for one check's findings (or all of them with --all)",
  description:
    "Guided remediation for one check's findings (or all of them with --all). Always prints the proposed change; only writes with --write, which itself requires --dry-run.",
  args: [
    {
      name: 'check-id',
      required: false,
      description:
        'a check ID with a working fixer (omit with --all to preview every available fix)',
    },
    {
      name: 'path',
      required: false,
      description: 'agent root/config directory to fix (same resolution as `scan`)',
    },
  ],
  options: [
    {
      name: 'dry-run',
      description:
        'print the proposed change without writing anything (this already happens by default — explicit for clarity/scripting)',
    },
    {
      name: 'write',
      description:
        'apply the fix — requires --dry-run to also be passed, so the change is always shown immediately before anything is written',
    },
    { name: 'all', description: 'plan every available fixer against one scan' },
    {
      name: 'write-env',
      description:
        'CHAP-SEC-001: also move the literal secret values into a 0600 .env file in the install root (and .gitignore it), so nothing is lost',
    },
  ],
};

const VERSION_COMMAND: CommandSpec = {
  name: 'version',
  summary: 'Print version',
  args: [],
  options: [],
};

/** Every command, in the order `chaperone --help` lists them. */
export const COMMANDS: readonly CommandSpec[] = [
  SCAN_COMMAND,
  INIT_COMMAND,
  CHECKS_COMMAND,
  EXPLAIN_COMMAND,
  FIX_COMMAND,
  VERSION_COMMAND,
];

/**
 * Commands and options removed in 0.7.0 (ROADMAP.md), each with what to
 * use instead, so an old script fails with directions rather than a bare
 * "unknown" error.
 */
const REMOVED_COMMANDS: Readonly<Record<string, string>> = {
  'check-update':
    "'chaperone check-update' was removed in 0.7.0, so no Chaperone command makes a network call. Run: npm outdated -g @alpay_altuntas/chaperone",
};
const REMOVED_SCAN_OPTIONS: Readonly<Record<string, string>> = {
  docker:
    "'--docker' was removed in 0.7.0, so Chaperone never starts another process. Copy the files out and scan the copy: docker cp <container>:<path> ./agent-copy && chaperone scan ./agent-copy",
};

export function formatHelp(command?: string): string {
  const spec = COMMANDS.find((c) => c.name === command);
  return spec === undefined
    ? formatProgramHelp(PROGRAM, DESCRIPTION, COMMANDS)
    : formatCommandHelp(PROGRAM, spec);
}

function scanAction(targetPath: string | undefined, options: ScanCommandOptions): void {
  let rcConfig;
  try {
    rcConfig = loadChaperoneConfig(options.config).config;
  } catch (err) {
    throw new CliError(errorMessage(err));
  }

  // Plugin system (improvement_plan.md 3.13) — a plugin is arbitrary code
  // with full AgentModel access, no sandboxing (see
  // engine/pluginLoader.ts's own doc comment). Entirely opt-in: nothing is
  // ever loaded without the user naming it explicitly, via --plugin and/or
  // .chaperonerc.json's `plugins` array (merged, config-file entries
  // first).
  const pluginPaths = [...(rcConfig.plugins ?? []), ...(options.plugin ?? [])];
  let checks: Check[];
  try {
    const pluginChecks = loadPlugins(pluginPaths);
    if (pluginPaths.length > 0) {
      console.error(
        `chaperone: warning: loaded ${String(pluginPaths.length)} plugin${pluginPaths.length === 1 ? '' : 's'} (${pluginPaths.join(', ')}) — plugins run with full access and no sandboxing; only load ones you trust.`,
      );
    }
    checks = mergeChecks(ALL_CHECKS, pluginChecks);
  } catch (err) {
    throw new CliError(errorMessage(err));
  }

  const knownIds = new Set(checks.map((check) => check.id));

  // Extra advisory data for CHAP-SUP-003/007 (PROPOSED_FIXES.md 3.5).
  resetVulnDb();
  if (options.vulnDb !== undefined) {
    try {
      loadVulnDbFile(options.vulnDb);
    } catch (err) {
      throw new CliError(`Could not load --vuln-db '${options.vulnDb}': ${errorMessage(err)}`);
    }
  }

  let baseline: ScanReport | undefined;
  if (options.baseline !== undefined) {
    try {
      baseline = loadBaseline(options.baseline);
    } catch (err) {
      throw new CliError(errorMessage(err));
    }
  }

  // disabledChecks (improvement_plan.md 3.4) feeds the same --skip
  // mechanism a check-ID typo on the command line already goes through,
  // so an unknown ID here is validated identically.
  const disabledChecks = rcConfig.disabledChecks ?? [];
  if (disabledChecks.length > 0) {
    options.skip = [...(options.skip ?? []), ...disabledChecks];
  }

  // CHAP-SEC-007 compares config references with Chaperone's own
  // environment, which in CI is the runner's, not the agent's
  // (PROPOSED_FIXES.md 7.4.5). Skipped there unless asked for by name
  // with --only.
  if (isCiEnvironment(process.env) && !(options.only ?? []).includes(ENV_CHECK_ID)) {
    options.skip = [...(options.skip ?? []), ENV_CHECK_ID];
    options.ciSkippedEnvCheck = true;
  }

  for (const id of [...(options.only ?? []), ...(options.skip ?? [])]) {
    if (!knownIds.has(id)) {
      throw new CliError(
        `Unknown check ID: ${id}. Run \`chaperone checks\` to see available check IDs.`,
      );
    }
  }

  // Resolves the target(s) to scan: --all (every immediate subdirectory
  // of a parent — improvement_plan.md 3.2), or the ordinary single
  // positional path.
  let targetSpecs: OneTargetSpec[];
  if (options.all !== undefined) {
    let roots: string[];
    try {
      roots = expandAllPattern(options.all);
    } catch (err) {
      throw new CliError(errorMessage(err));
    }
    if (roots.length === 0) {
      throw new CliError(`--all '${options.all}' matched no directories to scan.`);
    }
    targetSpecs = roots.map((root) => ({ targetPath: root }));
  } else {
    targetSpecs = [{ targetPath: targetPath ?? defaultTarget() }];
  }

  const results = targetSpecs.map((spec) =>
    scanOneTarget(spec, checks, options, rcConfig, baseline, knownIds),
  );

  const { output } = options;
  // Colors are meant for an interactive terminal; force plain text before
  // writing a saved report file (or when --no-color is passed) so a saved
  // file isn't full of ANSI codes.
  const colorEnabled = output !== undefined ? false : options.color;
  const targetReports: TargetReport[] = results.map((r) => ({
    findings: r.displayFindings,
    metadata: r.metadata,
  }));
  const report = renderMultiTargetReport(options.format, targetReports, {
    console: {
      color: colorEnabled,
      ...(options.quiet !== undefined ? { quiet: options.quiet } : {}),
      ...(options.summaryOnly !== undefined ? { summaryOnly: options.summaryOnly } : {}),
    },
    ...(rcConfig.scoreWeights !== undefined ? { scoreWeights: rcConfig.scoreWeights } : {}),
  });

  if (output !== undefined) {
    try {
      writeFileSync(output, report.endsWith('\n') ? report : `${report}\n`);
    } catch (err) {
      throw new CliError(`Could not write report to '${output}': ${errorMessage(err)}`);
    }
  } else {
    console.log(report);
  }

  // A scan that never located an installation is treated the same as
  // hitting the fail-on threshold — automation should never read a
  // "nothing was scanned" run as a silent pass. A batch (--all) run fails
  // if ANY target does.
  const failed = results.some(
    (r) =>
      !r.targetRootResolved ||
      r.findings.some((finding) => severityMeetsThreshold(finding.severity, options.failOn)),
  );
  if (failed) {
    process.exitCode = 1;
  }
}

interface FixCommandOptions {
  dryRun?: boolean;
  write?: boolean;
  all?: boolean;
  writeEnv?: boolean;
}

// Guided remediation (improvement_plan.md 3.14/Phase 22) — a SEPARATE
// command, deliberately, from `scan` (never run during it), so "scan found
// this" and "fix changed this" can never be confused. `fix` is the one
// place in this codebase that writes to the target install at all, and
// only when --write is explicitly passed alongside --dry-run.
function fixAction(
  checkIdArg: string | undefined,
  pathArg: string | undefined,
  options: FixCommandOptions,
): void {
  // With --all, a single positional argument is the path.
  const checkId = options.all === true ? undefined : checkIdArg;
  const targetPath = (options.all === true ? (pathArg ?? checkIdArg) : pathArg) ?? defaultTarget();
  const available = FIXERS.map((f) => f.checkId).join(', ');
  if (checkId === undefined && options.all !== true) {
    throw new CliError(`Pass a check ID or --all. Fixers available for: ${available}.`);
  }
  const fixers = checkId === undefined ? FIXERS : FIXERS.filter((f) => f.checkId === checkId);
  if (fixers.length === 0) {
    throw new CliError(
      `No fixer available for '${checkId ?? ''}'. Currently available: ${available}.`,
    );
  }

  if (options.write === true && options.dryRun !== true) {
    throw new CliError(
      `--write requires --dry-run to also be passed, so the proposed change is always shown immediately before anything is written. Run: chaperone fix ${checkId ?? '--all'}${targetPath !== undefined ? ` ${targetPath}` : ''} --dry-run --write`,
    );
  }

  const { model, targetRootResolved } = discoverAgent(
    targetPath === undefined ? {} : { targetPath },
  );
  if (!targetRootResolved) {
    throw new CliError(
      `Could not locate an installation to fix. Pass an explicit path: chaperone fix ${checkId ?? '--all'} <path>`,
    );
  }

  const fixOptions = options.writeEnv === true ? { writeEnv: true } : {};
  const plans = fixers
    .map((fixer) => fixer.plan(model, fixOptions))
    .filter((plan): plan is FixPlan => plan !== null);
  if (plans.length === 0) {
    console.log(
      `Nothing to fix for ${checkId ?? 'any check with a fixer'} in ${model.targetRoot} — no matching findings (run \`chaperone scan\` first to confirm what's there).`,
    );
    return;
  }

  console.log(plans.map(renderFixPlan).join('\n\n'));

  if (options.write === true) {
    for (const plan of plans) {
      for (const line of applyFixPlan(plan)) {
        console.log(line);
      }
    }
  } else {
    console.log(
      '\n(dry run — nothing written. Re-run with --dry-run --write once you have reviewed this.)',
    );
  }
}

/** Parses a command's arguments and runs it. Throws CliError on a usage error. */
function dispatch(args: readonly string[]): void {
  const [first, ...rest] = args;
  if (first === undefined || first === '-h' || first === '--help') {
    console.log(formatHelp());
    return;
  }
  if (first === '-V' || first === '--version') {
    console.log(VERSION);
    return;
  }
  if (first === 'help') {
    const topic = rest[0];
    if (topic !== undefined && !COMMANDS.some((c) => c.name === topic)) {
      throw new CliError(`unknown command '${topic}'. Run \`chaperone --help\` to see commands.`);
    }
    console.log(formatHelp(topic));
    return;
  }

  const spec = COMMANDS.find((c) => c.name === first);
  if (spec === undefined) {
    const removed = REMOVED_COMMANDS[first];
    throw new CliError(
      removed ??
        (first.startsWith('-')
          ? `unknown option '${first}'. Run \`chaperone --help\` to see commands.`
          : `unknown command '${first}'. Run \`chaperone --help\` to see commands.`),
    );
  }
  if (wantsHelp(rest)) {
    console.log(formatHelp(spec.name));
    return;
  }
  if (spec === SCAN_COMMAND) {
    for (const token of rest) {
      if (token === '--') {
        break;
      }
      const removed = REMOVED_SCAN_OPTIONS[token.replace(/^--/, '').split('=')[0] ?? ''];
      if (token.startsWith('--') && removed !== undefined) {
        throw new CliError(removed);
      }
    }
  }

  const { positionals, options } = parseCommand(spec, rest, process.env);
  switch (spec.name) {
    case 'scan': {
      const { noColor, ...scanOptions } = options;
      scanAction(positionals[0], {
        ...(scanOptions as Omit<ScanCommandOptions, 'color'>),
        color: noColor !== true,
      });
      return;
    }
    case 'init':
      try {
        console.log(`Wrote ${writeStarterConfig(positionals[0] ?? process.cwd())}.`);
      } catch (err) {
        throw new CliError(errorMessage(err));
      }
      return;
    case 'checks':
      console.log(formatChecksList(ALL_CHECKS));
      return;
    case 'explain': {
      const checkId = positionals[0] ?? '';
      const check = ALL_CHECKS.find((c) => c.id === checkId);
      if (check === undefined) {
        throw new CliError(
          `Unknown check ID: ${checkId}. Run \`chaperone checks\` to see available check IDs.`,
        );
      }
      console.log(formatCheckExplanation(check));
      return;
    }
    case 'fix':
      fixAction(positionals[0], positionals[1], options);
      return;
    case 'version':
      console.log(VERSION);
      return;
  }
}

/**
 * Runs the CLI. Exit codes: 0 when nothing meets --fail-on; 1 when
 * something does, when no installation was found, or on a usage error
 * (printed as `error: ...`); 2 on an unexpected internal error, so a bug
 * is never mistaken for "findings met --fail-on".
 */
export function run(argv: readonly string[]): void {
  try {
    dispatch(argv.slice(2));
  } catch (err) {
    if (err instanceof CliError) {
      process.stderr.write(`error: ${err.message}\n`);
      process.exitCode = 1;
      return;
    }
    console.error(`chaperone: unexpected error: ${errorMessage(err)}`);
    process.exitCode = 2;
  }
}

/**
 * True when this module was invoked directly as the entry script (vs.
 * imported for its exports, as every test in this repo does).
 *
 * `entryPoint` (process.argv[1]) is the literal path Node was invoked
 * with — when installed via npm, that's the symlink in
 * `node_modules/.bin/`, not the real file. `moduleUrl` (import.meta.url)
 * resolves through the symlink, so a naive string comparison never
 * matches once this ships as a real package (caught by installing a
 * packed tarball before publishing — see DECISIONS.md). Resolve both
 * sides through the real path first. Takes both as parameters, rather
 * than reading `process.argv`/`import.meta.url` directly, so this exact
 * symlink-resolution logic is unit-testable without a subprocess.
 */
export function isMainModule(entryPoint: string | undefined, moduleUrl: string): boolean {
  if (entryPoint === undefined) {
    return false;
  }
  try {
    return moduleUrl === pathToFileURL(realpathSync(entryPoint)).href;
  } catch {
    return false;
  }
}

if (isMainModule(process.argv[1], import.meta.url)) {
  run(process.argv);
}
