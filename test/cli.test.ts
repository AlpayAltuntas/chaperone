import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { COMMANDS, formatHelp, run } from '../src/cli.js';
import { VERSION } from '../src/version.js';

describe('cli', () => {
  let logSpy: MockInstance<typeof console.log>;

  beforeEach(() => {
    logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  });

  afterEach(() => {
    logSpy.mockRestore();
  });

  const printed = (): string => logSpy.mock.calls.map((c) => String(c[0])).join('\n');

  it('describes the program and lists every command in its help', () => {
    const help = formatHelp();

    expect(help).toContain('Usage: chaperone <command> [options]');
    expect(help).toMatch(/security scanner/i);
    for (const command of COMMANDS) {
      expect(help).toContain(command.name);
    }
  });

  it('prints help when invoked with no arguments', () => {
    run(['node', 'chaperone']);

    expect(printed()).toContain('Usage: chaperone <command> [options]');
  });

  it.each([['-V'], ['--version'], ['version']])('%s prints the version', (flag) => {
    run(['node', 'chaperone', flag]);

    expect(printed()).toBe(VERSION);
  });

  it.each([[['scan', '--help']], [['scan', '-h']], [['help', 'scan']]])(
    '%j prints the scan help',
    (args) => {
      run(['node', 'chaperone', ...args]);

      expect(printed()).toContain('Usage: chaperone scan [options] [path]');
      expect(printed()).toContain('--fail-on <severity>');
      expect(printed()).toContain('env: CHAPERONE_FAIL_ON');
      expect(printed()).toContain('default: "high"');
    },
  );

  it('gives every command its own help', () => {
    for (const command of COMMANDS) {
      expect(formatHelp(command.name)).toContain(`Usage: chaperone ${command.name}`);
    }
  });

  it('wraps help to 80 columns', () => {
    for (const text of [formatHelp(), ...COMMANDS.map((c) => formatHelp(c.name))]) {
      for (const line of text.split('\n')) {
        expect(line.length).toBeLessThanOrEqual(80);
      }
    }
  });
});
