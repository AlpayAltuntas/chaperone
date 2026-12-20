/**
 * The five terminal styles the console reporter uses, as plain ANSI
 * escape codes, replacing the picocolors dependency (ROADMAP.md, 0.7.0).
 *
 * Detection matches picocolors': color is off when NO_COLOR is set or
 * --no-color was passed, and on when FORCE_COLOR is set, --color was
 * passed, the platform is Windows, stdout is a terminal that isn't
 * TERM=dumb, or CI is set.
 */
export function detectColorSupport(
  env: NodeJS.ProcessEnv = process.env,
  argv: readonly string[] = process.argv,
  stdoutIsTTY: boolean = process.stdout.isTTY,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (truthy(env['NO_COLOR']) || argv.includes('--no-color')) {
    return false;
  }
  return (
    truthy(env['FORCE_COLOR']) ||
    argv.includes('--color') ||
    platform === 'win32' ||
    (stdoutIsTTY && env['TERM'] !== 'dumb') ||
    truthy(env['CI'])
  );
}

function truthy(value: string | undefined): boolean {
  return value !== undefined && value !== '';
}

export type Style = (text: string) => string;

function style(open: number, close: number): Style {
  return (text) => `\u001b[${String(open)}m${text}\u001b[${String(close)}m`;
}

export const ansi = {
  bold: style(1, 22),
  red: style(31, 39),
  green: style(32, 39),
  yellow: style(33, 39),
  cyan: style(36, 39),
  gray: style(90, 39),
} satisfies Record<string, Style>;
