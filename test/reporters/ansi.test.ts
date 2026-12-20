import { describe, expect, it } from 'vitest';
import { ansi, detectColorSupport } from '../../src/reporters/ansi.js';

describe('detectColorSupport (picocolors-compatible)', () => {
  const tty = true;
  const pipe = false;

  it.each([
    ['a terminal', {}, [], tty, 'darwin', true],
    ['a pipe', {}, [], pipe, 'darwin', false],
    ['TERM=dumb on a terminal', { TERM: 'dumb' }, [], tty, 'darwin', false],
    ['NO_COLOR on a terminal', { NO_COLOR: '1' }, [], tty, 'darwin', false],
    ['--no-color on a terminal', {}, ['--no-color'], tty, 'darwin', false],
    ['FORCE_COLOR on a pipe', { FORCE_COLOR: '1' }, [], pipe, 'darwin', true],
    ['--color on a pipe', {}, ['--color'], pipe, 'darwin', true],
    ['CI on a pipe', { CI: 'true' }, [], pipe, 'linux', true],
    ['Windows on a pipe', {}, [], pipe, 'win32', true],
    ['NO_COLOR beats FORCE_COLOR', { NO_COLOR: '1', FORCE_COLOR: '1' }, [], tty, 'darwin', false],
    ['an empty NO_COLOR', { NO_COLOR: '' }, [], tty, 'darwin', true],
  ] as const)('%s', (_label, env, argv, isTTY, platform, expected) => {
    expect(detectColorSupport(env, argv, isTTY, platform)).toBe(expected);
  });
});

describe('ansi styles', () => {
  it('wraps text in open and close codes', () => {
    expect(ansi.red('x')).toBe('\u001b[31mx\u001b[39m');
    expect(ansi.bold(ansi.red('x'))).toBe('\u001b[1m\u001b[31mx\u001b[39m\u001b[22m');
  });
});
