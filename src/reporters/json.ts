import { computeScore, SCORE_VERSION } from '../engine/severity.js';
import type { Finding, Severity } from '../model/types.js';
import { REPORT_SCHEMA_VERSION, ScanReportSchema, type ScanReport } from './schema.js';
import type { ScanMetadata } from './types.js';

export function buildScanReport(
  findings: readonly Finding[],
  metadata: ScanMetadata,
  scoreWeights?: Partial<Record<Severity, number>>,
): ScanReport {
  const { score, band } = computeScore(findings, scoreWeights);
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
  }

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: { name: 'chaperone', version: metadata.toolVersion },
    target: metadata.target,
    targetRootResolved: metadata.targetRootResolved,
    ...(metadata.advisoryData !== undefined ? { advisoryData: metadata.advisoryData } : {}),
    ...(metadata.profile !== undefined
      ? { profile: { name: metadata.profile, detected: metadata.profileDetected === true } }
      : {}),
    timestamp: metadata.timestamp,
    summary: {
      totalFindings: findings.length,
      bySeverity,
      score,
      band,
      scoreVersion: SCORE_VERSION,
    },
    findings: [...findings],
    inspected: [...metadata.inspected],
    skipped: [...metadata.skipped],
  };
}

/** Renders findings + scan metadata as the schema-validated JSON report (see reporters/schema.ts). */
export function formatJsonReport(
  findings: readonly Finding[],
  metadata: ScanMetadata,
  scoreWeights?: Partial<Record<Severity, number>>,
): string {
  const report = ScanReportSchema.parse(buildScanReport(findings, metadata, scoreWeights));
  return JSON.stringify(report, null, 2);
}
