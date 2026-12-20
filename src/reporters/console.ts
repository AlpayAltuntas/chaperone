import os from 'node:os';
import path from 'node:path';
import { compareSeverity, SEVERITY_ORDER } from '../engine/severity.js';
import type { Finding, FindingLocation, Severity } from '../model/types.js';
import { ansi, detectColorSupport } from './ansi.js';
import type { ScanMetadata } from './types.js';
import { formatAdvisoryLabel, formatProfileLabel, formatScoreLabel } from './scoreLabel.js';

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

const IDENTITY = (text: string): string => text;

export interface ConsoleReportOptions {
  /** Defaults to true, which still turns color off on a non-TTY stream or when NO_COLOR is set (see ansi.ts). Pass false to force plain text (e.g. when writing to a file via --output). */
  color?: boolean;
  /** One compact line per finding (id + severity) instead of the full detail block. Ignored when summaryOnly is set. */
  quiet?: boolean;
  /** No per-finding detail at all — just the header and the summary/score line. Takes precedence over quiet. */
  summaryOnly?: boolean;
  /** Per-severity posture-score weight overrides (improvement_plan.md 3.4, .chaperonerc.json's scoreWeights) — replaces individual weights for this report's score only. */
  scoreWeights?: Partial<Record<Severity, number>>;
}

/**
 * Renders findings + scan metadata as human-readable console text, grouped
 * by severity (critical first). By default color follows the terminal
 * (ansi.ts: off on a non-TTY stream or when NO_COLOR is set);
 * pass `{ color: false }` to force plain text regardless (e.g. before
 * writing to a file, where baked-in ANSI codes would be unwanted).
 */
export function formatConsoleReport(
  findings: readonly Finding[],
  metadata: ScanMetadata,
  options: ConsoleReportOptions = {},
): string {
  const colorEnabled = (options.color ?? true) && detectColorSupport();
  const quiet = options.quiet ?? false;
  const summaryOnly = options.summaryOnly ?? false;
  const bold = colorEnabled ? ansi.bold : IDENTITY;
  const green = colorEnabled ? ansi.green : IDENTITY;
  const severityColor: Record<Severity, (text: string) => string> = colorEnabled
    ? {
        critical: (text) => ansi.bold(ansi.red(text)),
        high: (text) => ansi.red(text),
        medium: (text) => ansi.yellow(text),
        low: (text) => ansi.cyan(text),
        info: (text) => ansi.gray(text),
      }
    : { critical: IDENTITY, high: IDENTITY, medium: IDENTITY, low: IDENTITY, info: IDENTITY };

  const yellow = colorEnabled ? ansi.yellow : IDENTITY;
  const lines: string[] = [];

  lines.push(bold('Chaperone scan report'));
  const show = (p: string): string => displayPath(p, metadata.target);
  lines.push(
    `Target: ${tildify(metadata.target)}${metadata.targetRootResolved ? '' : ' (not found)'}`,
  );
  const profileLabel = formatProfileLabel(metadata);
  if (profileLabel !== null) {
    lines.push(`Profile: ${profileLabel}`);
  }
  const advisoryLabel = formatAdvisoryLabel(metadata);
  if (advisoryLabel !== null) {
    lines.push(`Vulnerability data: ${advisoryLabel}`);
  }
  lines.push(`Scanned at ${metadata.timestamp} — chaperone v${metadata.toolVersion}`);
  lines.push('');

  if (!metadata.targetRootResolved) {
    // Distinct from "ran a clean scan and found nothing" — nothing was
    // scanned at all. The skipped-inventory section below (always shown
    // when non-empty) carries the specific reason/default locations tried.
    lines.push(yellow('Could not locate an installation to scan.'));
  } else if (summaryOnly) {
    // No per-finding detail at all in this mode — the summary/score line
    // below already conveys the finding count.
  } else if (findings.length === 0) {
    lines.push(green('No findings.'));
  } else {
    const grouped = groupBySeverity(findings);
    for (const severity of SEVERITY_ORDER) {
      const group = grouped.get(severity);
      if (group === undefined || group.length === 0) {
        continue;
      }
      const color = severityColor[severity];
      lines.push(color(`${SEVERITY_LABEL[severity]} (${group.length})`));
      lines.push('');
      if (quiet) {
        for (const finding of group) {
          lines.push(...formatFindingQuiet(finding));
        }
      } else {
        for (const checkGroup of groupByCheck(group)) {
          lines.push(...formatCheckGroup(checkGroup, show));
        }
      }
      // formatFinding already ends each block with a blank line; quiet's
      // one-liner doesn't, so add the same separator here to keep spacing
      // between severity groups consistent across both modes.
      if (quiet) {
        lines.push('');
      }
    }
  }

  if (metadata.skipped.length > 0) {
    lines.push('');
    lines.push(yellow(`Skipped (${String(metadata.skipped.length)}):`));
    for (const entry of metadata.skipped) {
      lines.push(`  - ${show(entry.path)}: ${entry.reason}`);
    }
  }

  lines.push('');
  lines.push(formatSummary(findings, metadata, options.scoreWeights));

  return lines.join('\n');
}

/**
 * One check's findings within a severity. A single finding prints as one
 * block; several share one header, OWASP line, and (when identical)
 * remediation, then list each finding with its location, so a check that
 * fires on five skills doesn't repeat the same advice five times.
 */
function formatCheckGroup(group: readonly Finding[], show: (p: string) => string): string[] {
  const first = group[0];
  if (first === undefined) {
    return [];
  }
  if (group.length === 1) {
    const lines = [`  [${first.checkId}] ${first.title}`, `    ${first.message}`];
    const location = formatLocation(first.location, show);
    if (location !== null) {
      lines.push(`    Location: ${location}`);
    }
    lines.push(`    OWASP: ${first.owasp}`, `    Remediation: ${first.remediation}`, '');
    return lines;
  }
  const sharedRemediation = group.every((f) => f.remediation === first.remediation);
  const lines = [
    `  [${first.checkId}] ${first.title} — ${String(group.length)} findings`,
    `    OWASP: ${first.owasp}`,
  ];
  if (sharedRemediation) {
    lines.push(`    Remediation: ${first.remediation}`);
  }
  for (const finding of group) {
    lines.push(`    - ${finding.message}`);
    const location = formatLocation(finding.location, show);
    if (location !== null) {
      lines.push(`      Location: ${location}`);
    }
    if (!sharedRemediation) {
      lines.push(`      Remediation: ${finding.remediation}`);
    }
  }
  lines.push('');
  return lines;
}

/** Findings grouped by check ID, keeping the order each check first appears in. */
function groupByCheck(findings: readonly Finding[]): Finding[][] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const group = groups.get(finding.checkId) ?? [];
    group.push(finding);
    groups.set(finding.checkId, group);
  }
  return [...groups.values()];
}

/** A path inside the scan target, relative to it; any other path with the home directory as `~`. */
export function displayPath(filePath: string, target: string): string {
  if (path.isAbsolute(filePath) && path.isAbsolute(target)) {
    const relative = path.relative(target, filePath);
    if (relative === '') {
      // The install root itself (e.g. "no kill-switch file here").
      return `.${path.sep}`;
    }
    const outside = relative === '..' || relative.startsWith(`..${path.sep}`);
    if (!outside && !path.isAbsolute(relative)) {
      return relative;
    }
  }
  return tildify(filePath);
}

function tildify(filePath: string): string {
  const home = os.homedir();
  if (home !== '' && (filePath === home || filePath.startsWith(home + path.sep))) {
    return `~${filePath.slice(home.length)}`;
  }
  return filePath;
}

function formatFindingQuiet(finding: Finding): string[] {
  return [`  [${finding.checkId}] ${SEVERITY_LABEL[finding.severity]}`];
}

function formatLocation(location: FindingLocation, show: (p: string) => string): string | null {
  const parts: string[] = [];
  if (location.filePath !== null) {
    const shown = show(location.filePath);
    parts.push(location.line !== null ? `${shown}:${String(location.line)}` : shown);
  }
  if (location.detail !== null) {
    parts.push(`(${location.detail})`);
  }
  return parts.length > 0 ? parts.join(' ') : null;
}

function groupBySeverity(findings: readonly Finding[]): Map<Severity, Finding[]> {
  const sorted = [...findings].sort((a, b) => compareSeverity(a.severity, b.severity));
  const map = new Map<Severity, Finding[]>();
  for (const finding of sorted) {
    const group = map.get(finding.severity) ?? [];
    group.push(finding);
    map.set(finding.severity, group);
  }
  return map;
}

function formatSummary(
  findings: readonly Finding[],
  metadata: ScanMetadata,
  scoreWeights?: Partial<Record<Severity, number>>,
): string {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    counts[finding.severity] += 1;
  }
  const countLine =
    `Summary: ${String(findings.length)} finding${findings.length === 1 ? '' : 's'} ` +
    `(${String(counts.critical)} critical, ${String(counts.high)} high, ${String(counts.medium)} medium, ` +
    `${String(counts.low)} low, ${String(counts.info)} info) — ${formatScoreLabel(findings, metadata, scoreWeights)}`;
  const inspectedCount = metadata.inspected.length;
  const skippedCount = metadata.skipped.length;
  const inspectedLine = `Inspected ${String(inspectedCount)} path${inspectedCount === 1 ? '' : 's'}, skipped ${String(skippedCount)}.`;
  return `${countLine}\n${inspectedLine}`;
}
