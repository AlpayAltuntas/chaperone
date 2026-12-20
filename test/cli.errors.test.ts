import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { run } from '../src/cli.js';

// Usage errors print `error: <message>` to stderr and set exit code 1,
// without calling process.exit(), so each one runs in-process here
// (under commander these could only be verified by hand).
describe('cli — usage errors', () => {
  const VULNERABLE = path.join('test', 'fixtures', 'vulnerable-agent');
  let errSpy: MockInstance<typeof process.stderr.write>;
  let logSpy: MockInstance<typeof console.log>;
  let originalExitCode: typeof process.exitCode;

  beforeEach(() => {
    errSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    originalExitCode = process.exitCode;
    process.exitCode = undefined;
  });

  afterEach(() => {
    errSpy.mockRestore();
    logSpy.mockRestore();
    process.exitCode = originalExitCode;
    vi.unstubAllEnvs();
  });

  const stderr = (): string => errSpy.mock.calls.map((c) => String(c[0])).join('');

  it.each([
    [
      ['scan', VULNERABLE, '--format', 'xml'],
      "option '--format <format>' argument 'xml' is invalid. must be one of: console, json, sarif, markdown, gha, html",
    ],
    [
      ['scan', VULNERABLE, '--fail-on', 'severe'],
      "option '--fail-on <severity>' argument 'severe' is invalid",
    ],
    [
      ['scan', VULNERABLE, '--profile', 'cursor'],
      "option '--profile <profile>' argument 'cursor' is invalid",
    ],
    [['scan', VULNERABLE, '--only', 'CHAP-NOPE-001'], 'Unknown check ID: CHAP-NOPE-001'],
    [['scan', VULNERABLE, '--skip', 'CHAP-NOPE-002'], 'Unknown check ID: CHAP-NOPE-002'],
    [
      ['scan', VULNERABLE, '--quiet', '--summary-only'],
      "option '--quiet' cannot be used with option '--summary-only'",
    ],
    [['scan', VULNERABLE, '--format'], "option '--format <format>' argument missing"],
    [['scan', VULNERABLE, '--quiet=yes'], "option '--quiet' doesn't take a value"],
    [['scan', VULNERABLE, '--bogus'], "unknown option '--bogus' for 'scan'"],
    [
      ['scan', VULNERABLE, 'extra'],
      "too many arguments for 'scan'. Expected 1 argument but got 2.",
    ],
    [['scan', '--all', path.join('test', 'no-such-parent', '*')], 'could not list'],
    [['explain'], "missing required argument 'check-id'"],
    [['explain', 'CHAP-NOPE-003'], 'Unknown check ID: CHAP-NOPE-003'],
    [['frobnicate'], "unknown command 'frobnicate'"],
    [['--bogus'], "unknown option '--bogus'"],
    [['help', 'frobnicate'], "unknown command 'frobnicate'"],
    // Paths that, under commander, could only be verified by hand:
    [
      ['scan', VULNERABLE, '--only', 'CHAP-SEC-001', '--skip', 'CHAP-SEC-001'],
      '--only/--skip left no checks to run',
    ],
    [
      [
        'scan',
        path.join('test', 'fixtures', 'mcp-vulnerable'),
        '--profile',
        'mcp',
        '--only',
        'CHAP-OBS-003',
      ],
      '--only/--skip left no checks that apply to --profile mcp',
    ],
    [
      ['scan', VULNERABLE, '--output', path.join('test', 'no-such-dir', 'report.txt')],
      'Could not write report to',
    ],
    [['scan', VULNERABLE, '--baseline', 'nope.json'], 'baseline file not found: nope.json'],
    [['scan', VULNERABLE, '--vuln-db', 'nope.json'], "Could not load --vuln-db 'nope.json'"],
    [
      ['scan', VULNERABLE, '--plugin', 'test/fixtures/plugins/invalidPlugin.cjs'],
      "plugin 'test/fixtures/plugins/invalidPlugin.cjs' does not export a valid Check",
    ],
    [
      ['scan', VULNERABLE, '--plugin', 'test/fixtures/plugins/duplicateIdPlugin.cjs'],
      "plugin check ID 'CHAP-SEC-001' collides with",
    ],
    [
      ['scan', VULNERABLE, '--plugin', 'test/fixtures/plugins/topLevelAwaitPlugin.mjs'],
      "could not load plugin 'test/fixtures/plugins/topLevelAwaitPlugin.mjs': it uses top-level await",
    ],
  ])('%j', (args, message) => {
    run(['node', 'chaperone', ...args]);

    expect(process.exitCode).toBe(1);
    expect(stderr()).toContain(`error: ${message}`);
  });

  it('validates an option given through its env var the same way', () => {
    vi.stubEnv('CHAPERONE_FORMAT', 'xml');

    run(['node', 'chaperone', 'scan', VULNERABLE]);

    expect(process.exitCode).toBe(1);
    expect(stderr()).toContain(
      "error: option '--format <format>' value 'xml' from env 'CHAPERONE_FORMAT' is invalid",
    );
  });

  it('prefers the command line over the env var', () => {
    vi.stubEnv('CHAPERONE_FORMAT', 'xml');

    run(['node', 'chaperone', 'scan', VULNERABLE, '--format', 'json', '--fail-on', 'critical']);

    expect(stderr()).toBe('');
    expect(() => JSON.parse(String(logSpy.mock.calls[0]?.[0])) as unknown).not.toThrow();
  });

  it('points removed check-update at npm outdated', () => {
    run(['node', 'chaperone', 'check-update']);

    expect(process.exitCode).toBe(1);
    expect(stderr()).toContain('npm outdated -g @alpay_altuntas/chaperone');
  });

  it.each([[['--docker', 'my-container']], [['--docker=my-container']]])(
    'points removed %j at docker cp',
    (flag) => {
      run(['node', 'chaperone', 'scan', ...flag]);

      expect(process.exitCode).toBe(1);
      expect(stderr()).toContain('docker cp <container>:<path> ./agent-copy');
    },
  );

  it('takes a repeated --plugin as a list', () => {
    run([
      'node',
      'chaperone',
      'scan',
      VULNERABLE,
      '--plugin',
      'test/fixtures/plugins/does-not-exist-a.cjs',
      '--plugin',
      'test/fixtures/plugins/does-not-exist-b.cjs',
    ]);

    expect(process.exitCode).toBe(1);
    expect(stderr()).toContain('does-not-exist-a.cjs');
  });
});
