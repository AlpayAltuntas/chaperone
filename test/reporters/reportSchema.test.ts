import { readFileSync } from 'node:fs';
import path from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { generateReportSchema, REPORT_SCHEMA_PATH } from '../../scripts/generateReportSchema.js';
import { run } from '../../src/cli.js';

// The published JSON Schema (schema/report.schema.json, docs/STABILITY.md)
// must describe what `chaperone scan --format json` really writes.
describe('schema/report.schema.json', () => {
  const schema = JSON.parse(readFileSync(REPORT_SCHEMA_PATH, 'utf8')) as object;
  // ajv is CommonJS; under NodeNext its class is the default export's `default`.
  const validate = new Ajv2020.default({ strict: false }).compile(schema);
  let logSpy: MockInstance<typeof console.log>;
  let originalExitCode: typeof process.exitCode;

  beforeEach(() => {
    logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    originalExitCode = process.exitCode;
  });

  afterEach(() => {
    logSpy.mockRestore();
    process.exitCode = originalExitCode;
  });

  const scanJson = (...args: string[]): unknown => {
    run(['node', 'chaperone', 'scan', ...args, '--format', 'json']);
    return JSON.parse(String(logSpy.mock.calls.at(-1)?.[0])) as unknown;
  };

  it('is up to date with src/reporters/schema.ts', async () => {
    expect(await generateReportSchema()).toBe(readFileSync(REPORT_SCHEMA_PATH, 'utf8'));
  });

  it.each([
    ['vulnerable-agent'],
    ['clean-agent'],
    ['mcp-vulnerable'],
    ['claude-code-project'],
    ['openclaw-agent'],
  ])('validates a real report of %s', (fixture) => {
    const report = scanJson(path.join('test', 'fixtures', fixture));

    expect(validate(report), JSON.stringify(validate.errors)).toBe(true);
    expect(report).toMatchObject({ schemaVersion: 1 });
  });

  it('validates each element of an --all report', () => {
    const reports = scanJson('--all', path.join('test', 'fixtures', '*'));

    expect(Array.isArray(reports)).toBe(true);
    for (const report of reports as unknown[]) {
      expect(validate(report), JSON.stringify(validate.errors)).toBe(true);
    }
  });

  it('accepts a report with a field added in a later minor release', () => {
    const report = scanJson(path.join('test', 'fixtures', 'clean-agent')) as Record<
      string,
      unknown
    >;

    expect(validate({ ...report, someFutureField: true })).toBe(true);
  });
});
