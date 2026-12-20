import { parseArgs } from 'node:util';

/**
 * A small declarative layer over Node's built-in `util.parseArgs`: the
 * parts of commander the CLI used (per-command options, env-var
 * fallbacks, value parsers, defaults, repeatable and conflicting options,
 * help text), with none of its process spawning or env scanning
 * (ROADMAP.md, 0.7.0). Errors are thrown as CliError instead of calling
 * process.exit(), so every error path is testable in-process.
 */

/** A usage error: printed as `error: <message>`, exit code 1. */
export class CliError extends Error {
  override name = 'CliError';
}

export interface OptionSpec {
  /** Long name without dashes, e.g. 'fail-on'. */
  name: string;
  /** Placeholder for a value-taking option, e.g. '<severity>'. Omit for a boolean flag. */
  value?: string;
  description: string;
  /** Environment variable read when the option isn't given on the command line. */
  env?: string;
  /** Converts and validates a value; throw an Error whose message says what's allowed. */
  parse?: (value: string) => unknown;
  default?: unknown;
  /** May be given more than once; the result is an array. */
  repeatable?: boolean;
}

export interface ArgumentSpec {
  name: string;
  required: boolean;
  description: string;
}

export interface CommandSpec {
  name: string;
  /** One line, shown in the command list. */
  summary: string;
  /** Shown at the top of the command's own help; defaults to `summary`. */
  description?: string;
  args: ArgumentSpec[];
  options: OptionSpec[];
  /** Pairs of option names that can't be used together. */
  conflicts?: Array<[string, string]>;
}

export interface ParsedCommand {
  positionals: Array<string | undefined>;
  /** Keyed by camelCase option name (`fail-on` -> `failOn`). */
  options: Record<string, unknown>;
}

const HELP_OPTION: OptionSpec = { name: 'help', description: 'show help for this command' };

export function camelCase(name: string): string {
  return name.replace(/-([a-z])/g, (_match, letter: string) => letter.toUpperCase());
}

export function optionLabel(option: OptionSpec): string {
  return option.value === undefined ? `--${option.name}` : `--${option.name} ${option.value}`;
}

/** True when `-h`/`--help` appears before any `--` terminator. */
export function wantsHelp(argv: readonly string[]): boolean {
  for (const token of argv) {
    if (token === '--') {
      return false;
    }
    if (token === '-h' || token === '--help') {
      return true;
    }
  }
  return false;
}

/**
 * Parses one command's arguments. Precedence for each option: command
 * line, then its env var, then its default. A value from either source
 * goes through the option's parser, so `CHAPERONE_FORMAT=bogus` fails the
 * same way `--format bogus` does.
 */
export function parseCommand(
  spec: CommandSpec,
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
): ParsedCommand {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: Object.fromEntries(
        spec.options.map((option) => [
          option.name,
          {
            type: option.value === undefined ? ('boolean' as const) : ('string' as const),
            ...(option.repeatable === true ? { multiple: true } : {}),
          },
        ]),
      ),
    });
  } catch (err) {
    throw new CliError(describeParseArgsError(err, spec));
  }

  const options: Record<string, unknown> = {};
  for (const option of spec.options) {
    const key = camelCase(option.name);
    const raw = parsed.values[option.name];
    if (raw !== undefined) {
      options[key] = convert(option, raw, null);
      continue;
    }
    const fromEnv = option.env !== undefined ? env[option.env] : undefined;
    if (fromEnv !== undefined && fromEnv !== '') {
      options[key] = convert(option, fromEnv, option.env ?? null);
    } else if (option.default !== undefined) {
      options[key] = option.default;
    }
  }

  for (const [a, b] of spec.conflicts ?? []) {
    if (parsed.values[a] !== undefined && parsed.values[b] !== undefined) {
      throw new CliError(`option '--${a}' cannot be used with option '--${b}'`);
    }
  }

  const positionals = parsed.positionals;
  if (positionals.length > spec.args.length) {
    const expected = spec.args.length;
    throw new CliError(
      `too many arguments for '${spec.name}'. Expected ${String(expected)} argument${expected === 1 ? '' : 's'} but got ${String(positionals.length)}.`,
    );
  }
  spec.args.forEach((arg, index) => {
    if (arg.required && positionals[index] === undefined) {
      throw new CliError(`missing required argument '${arg.name}'`);
    }
  });

  return { positionals: spec.args.map((_arg, index) => positionals[index]), options };
}

function convert(
  option: OptionSpec,
  raw: string | boolean | Array<string | boolean>,
  envName: string | null,
): unknown {
  if (typeof raw === 'boolean') {
    return raw;
  }
  const one = (value: string | boolean): unknown => {
    if (typeof value === 'boolean' || option.parse === undefined) {
      return value;
    }
    try {
      return option.parse(value);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      throw new CliError(
        envName === null
          ? `option '${optionLabel(option)}' argument '${value}' is invalid. ${reason}`
          : `option '${optionLabel(option)}' value '${value}' from env '${envName}' is invalid. ${reason}`,
      );
    }
  };
  return Array.isArray(raw) ? raw.map(one) : one(raw);
}

/** Rewords util.parseArgs' errors into short, consistent messages. */
function describeParseArgsError(err: unknown, spec: CommandSpec): string {
  const code = (err as { code?: unknown }).code;
  const message = err instanceof Error ? err.message : String(err);
  const quoted = /'([^']+)'/.exec(message)?.[1] ?? '';
  if (code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
    return `unknown option '${quoted}' for '${spec.name}'. Run \`chaperone ${spec.name} --help\` to see its options.`;
  }
  if (code === 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE') {
    const name = quoted.replace(/^-+/, '').split(/[\s=]/)[0] ?? '';
    const option = spec.options.find((o) => o.name === name);
    if (option !== undefined && option.value !== undefined) {
      return `option '${optionLabel(option)}' argument missing`;
    }
    if (option !== undefined) {
      return `option '--${option.name}' doesn't take a value`;
    }
  }
  return message;
}

// ---------------------------------------------------------------------------
// Help text
// ---------------------------------------------------------------------------

const WIDTH = 80;

/** Two columns: a label, then a description wrapped with a hanging indent. */
function formatRows(rows: Array<[string, string]>): string[] {
  const labelWidth = Math.min(Math.max(...rows.map(([label]) => label.length)), 30);
  const lines: string[] = [];
  for (const [label, text] of rows) {
    const indent = 2 + labelWidth + 2;
    const wrapped = wrap(text, WIDTH - indent);
    if (label.length > labelWidth) {
      lines.push(`  ${label}`);
      lines.push(...wrapped.map((line) => ' '.repeat(indent) + line));
    } else {
      lines.push(`  ${label.padEnd(labelWidth)}  ${wrapped[0] ?? ''}`);
      lines.push(...wrapped.slice(1).map((line) => ' '.repeat(indent) + line));
    }
  }
  return lines;
}

export function wrap(text: string, width: number): string[] {
  const lines: string[] = [];
  let current = '';
  const words = text
    .split(/\s+/)
    .filter((w) => w.length > 0)
    .flatMap((word) => splitLongWord(word, width));
  for (const { word, joiner } of words) {
    if (current.length > 0 && current.length + joiner.length + word.length > width) {
      lines.push(current);
      current = word;
    } else {
      current = current.length > 0 ? `${current}${joiner}${word}` : word;
    }
  }
  if (current.length > 0) {
    lines.push(current);
  }
  return lines;
}

/**
 * A word wider than the column (a long `a|b|c` list) is split after its
 * `|` or `,` separators; the pieces rejoin with no space when they fit.
 */
function splitLongWord(word: string, width: number): Array<{ word: string; joiner: string }> {
  if (word.length <= width) {
    return [{ word, joiner: ' ' }];
  }
  return (word.match(/[^|,]+[|,]?|[|,]/g) ?? [word]).map((piece, index) => ({
    word: piece,
    joiner: index === 0 ? ' ' : '',
  }));
}

function argumentUsage(arg: ArgumentSpec): string {
  return arg.required ? `<${arg.name}>` : `[${arg.name}]`;
}

export function formatCommandHelp(program: string, spec: CommandSpec): string {
  const usage = [`${program} ${spec.name}`, ...(spec.options.length > 0 ? ['[options]'] : [])]
    .concat(spec.args.map(argumentUsage))
    .join(' ');
  const lines = [`Usage: ${usage}`, '', ...wrap(spec.description ?? spec.summary, WIDTH)];
  if (spec.args.length > 0) {
    lines.push('', 'Arguments:', ...formatRows(spec.args.map((a) => [a.name, a.description])));
  }
  const optionRows = [...spec.options, HELP_OPTION].map((option): [string, string] => {
    const extras = [
      ...(option.default !== undefined && typeof option.default !== 'boolean'
        ? [`default: ${JSON.stringify(option.default)}`]
        : []),
      ...(option.env !== undefined ? [`env: ${option.env}`] : []),
    ];
    const label = option === HELP_OPTION ? '-h, --help' : optionLabel(option);
    return [
      label,
      extras.length > 0 ? `${option.description} (${extras.join(', ')})` : option.description,
    ];
  });
  lines.push('', 'Options:', ...formatRows(optionRows));
  return lines.join('\n');
}

export function formatProgramHelp(
  program: string,
  description: string,
  commands: readonly CommandSpec[],
): string {
  const rows = commands.map((spec): [string, string] => [
    [spec.name, ...spec.args.map(argumentUsage)].join(' '),
    spec.summary,
  ]);
  rows.push(['help [command]', 'Show help for a command']);
  return [
    `Usage: ${program} <command> [options]`,
    '',
    ...wrap(description, WIDTH),
    '',
    'Commands:',
    ...formatRows(rows),
    '',
    'Options:',
    ...formatRows([
      ['-V, --version', 'print the version'],
      ['-h, --help', 'show this help'],
    ]),
    '',
    `Run \`${program} <command> --help\` for a command's options.`,
  ].join('\n');
}
