import { tsPlugin } from '@sveltejs/acorn-typescript';
import { Parser, type Options } from 'acorn';
import type { CapabilityEvidence } from '../model/types.js';
import { splitWordSegments } from './wordSegments.js';

// AST-based capability detection (improvement_plan.md 1.1), replacing
// the original regex-over-raw-text approach. Tracks real import/require
// bindings and matches call expressions against them instead of matching
// text patterns — fixes the two failure classes the regex approach had:
//
// - False positives: a pattern appearing in a comment or string literal
//   (e.g. `// this skill can delete files`) used to trip the check even
//   though no such code exists. Comments and string contents are never
//   visited here — the AST simply doesn't represent them as executable
//   nodes.
// - False negatives: dynamic property access (`child_process['exec']`,
//   handled below via string-literal element access), aliased imports
//   (`import { exec as run }`, resolved back to the original exported
//   name), and the word-boundary bug (`\bdelete\b` never matched
//   `deleteFile` — a real standalone-word split via splitWordSegments
//   fixes this for identifier names, the same fix configParser.ts
//   already applies to config keys).
//
// Also resolved (PROPOSED_FIXES.md 3.2): one level of aliasing
// (`const run = cp['exec']; run(c)`), nested namespaces
// (`fs.promises.writeFile`, `require('fs').promises.x`), template-literal
// keys (``cp[`exec`]``), and indirect eval (`(0, eval)(c)`,
// `globalThis.eval(c)`).
//
// Parsing (ROADMAP.md, 0.7.0): acorn, with @sveltejs/acorn-typescript for
// TypeScript and JSX, producing an ESTree AST. Both are small, MIT, and
// dependency-free; they replaced the 24 MB `typescript` runtime
// dependency. Unlike TypeScript's parser, acorn rejects a file with a
// syntax error instead of recovering, so a file that parses under no mode
// is reported to the caller (onParseError) and shows up as skipped.
//
// Known remaining gaps (documented, not solved — see DECISIONS.md):
// aliasing more than a few levels deep, a function reference passed
// across files/modules, and a *parameter* shadowing a bare-global name
// (`fetch`/`eval`) are still invisible. Locally declared names do shadow
// globals, but scope is flat: this is static, single-file analysis, not
// real data-flow/points-to analysis or scope resolution.

// ---------------------------------------------------------------------------
// Parsing and a loosely typed ESTree view
// ---------------------------------------------------------------------------

/** An ESTree node, as acorn and its TypeScript plugin produce it. */
interface AstNode {
  readonly type: string;
  readonly start: number;
  readonly loc?: { readonly start: { readonly line: number } } | null;
  readonly [key: string]: unknown;
}

const PARSE_OPTIONS = {
  ecmaVersion: 'latest',
  locations: true,
  allowHashBang: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  allowSuperOutsideMethod: true,
  allowReserved: true,
} as const satisfies Omit<Options, 'sourceType'>;

const JS_PARSER = Parser;
const TS_PARSER = Parser.extend(tsPlugin());
const TSX_PARSER = Parser.extend(tsPlugin({ jsx: true }));

/** Parsers to try for a file, in order: a .js file with JSX falls through to the JSX-aware one. */
function parsersFor(extension: string): ReadonlyArray<typeof Parser> {
  switch (extension) {
    case '.ts':
    case '.mts':
    case '.cts':
      return [TS_PARSER];
    case '.tsx':
    case '.jsx':
      return [TSX_PARSER];
    default:
      return [JS_PARSER, TSX_PARSER];
  }
}

/** The file's AST, or null when it parses under no parser and no source type. */
function parseSource(filename: string, source: string): AstNode | null {
  for (const parser of parsersFor(getExtension(filename))) {
    for (const sourceType of ['module', 'script'] as const) {
      try {
        return asNode(parser.parse(source, { ...PARSE_OPTIONS, sourceType }));
      } catch {
        // Try the next mode.
      }
    }
  }
  return null;
}

function asNode(value: unknown): AstNode | null {
  return typeof value === 'object' &&
    value !== null &&
    typeof (value as { type?: unknown }).type === 'string'
    ? (value as AstNode)
    : null;
}

function prop(node: AstNode, key: string): AstNode | null {
  return asNode(node[key]);
}

/** An array property; a hole (`[a, , b]`) is null. */
function list(node: AstNode, key: string): Array<AstNode | null> {
  const value = node[key];
  return Array.isArray(value) ? value.map(asNode) : [];
}

function nodes(node: AstNode, key: string): AstNode[] {
  return list(node, key).filter((n): n is AstNode => n !== null);
}

function identifierName(node: AstNode | null): string | null {
  return node?.type === 'Identifier' && typeof node['name'] === 'string' ? node['name'] : null;
}

/** A string literal or a template literal with no substitutions. */
function stringValue(node: AstNode | null): string | null {
  if (node === null) {
    return null;
  }
  if (node.type === 'Literal' && typeof node['value'] === 'string') {
    return node['value'];
  }
  if (node.type === 'TemplateLiteral' && nodes(node, 'expressions').length === 0) {
    return templateText(nodes(node, 'quasis')[0]);
  }
  return null;
}

function templateText(quasi: AstNode | undefined): string {
  const value = quasi?.['value'] as { cooked?: string | null; raw?: string } | undefined;
  return value?.cooked ?? value?.raw ?? '';
}

function lineOf(node: AstNode): number {
  return node.loc?.start.line ?? 1;
}

/** Child nodes in source order. */
function childNodes(node: AstNode): AstNode[] {
  const children: AstNode[] = [];
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'type' || key === 'start' || key === 'end' || key === 'range') {
      continue;
    }
    const value = node[key];
    if (Array.isArray(value)) {
      for (const item of value) {
        const child = asNode(item);
        if (child !== null) {
          children.push(child);
        }
      }
    } else {
      const child = asNode(value);
      if (child !== null) {
        children.push(child);
      }
    }
  }
  return children.sort((a, b) => a.start - b.start);
}

/** Visits every node depth-first, in source order, with its parent. */
function walk(root: AstNode, visit: (node: AstNode, parent: AstNode | null) => void): void {
  const stack: Array<[AstNode, AstNode | null]> = [[root, null]];
  while (stack.length > 0) {
    const [node, parent] = stack.pop() as [AstNode, AstNode | null];
    visit(node, parent);
    const children = childNodes(node);
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push([children[i] as AstNode, node]);
    }
  }
}

export interface DetectedCapabilities {
  shellExec: boolean;
  fileSystemAccess: boolean;
  fileSystemScoped: boolean;
  networkAccess: boolean;
  destructiveKeywords: string[];
  dynamicEval: boolean;
  dataFlowToShellExec: boolean;
  evidence: CapabilityEvidence[];
}

// Per capability, per skill. Enough to point at the first few call sites
// without one generated file flooding the model.
const MAX_EVIDENCE_PER_CAPABILITY = 10;

const EMPTY_CAPABILITIES: DetectedCapabilities = {
  shellExec: false,
  fileSystemAccess: false,
  fileSystemScoped: false,
  networkAccess: false,
  destructiveKeywords: [],
  dynamicEval: false,
  dataFlowToShellExec: false,
  evidence: [],
};

// eval()/Function() (bare or `new Function(...)`) — improvement_plan.md
// 2.6. Flagged unconditionally, regardless of what's passed to them: a
// decode-then-execute chain like `eval(atob(payload))` is just a call
// whose argument happens to itself be a call — already covered by
// flagging eval/Function at all, no separate atob-specific pattern
// needed.
const DYNAMIC_EVAL_GLOBAL_NAMES = new Set(['eval', 'Function']);

// Global objects `eval`/`Function` can be reached through
// (`globalThis.eval(c)`, `self['eval'](c)`).
const GLOBAL_OBJECT_NAMES = new Set(['globalThis', 'global', 'window', 'self']);

// Taint *sources* for the CHAP-INJ-002 data-flow improvement
// (improvement_plan.md 1.16) — read-oriented fs functions, distinct from
// FS_WRITE_FUNCTIONS below (a write result isn't attacker-controlled
// data flowing *in*).
const FS_READ_FUNCTIONS = new Set(['readFile', 'readFileSync', 'readdir', 'readdirSync']);

// Module names are compared without a `node:` prefix (see normalizeModule).
// `''` as a function name means the module's default export was called
// directly (`execa(cmd)`, `crossSpawn(cmd)`).
const SHELL_FUNCTIONS_BY_MODULE: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [
    'child_process',
    new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']),
  ],
  [
    'execa',
    new Set(['', 'execa', 'execaSync', 'execaCommand', 'execaCommandSync', 'execaNode', '$']),
  ],
  ['shelljs', new Set(['exec'])],
  ['zx', new Set(['$'])],
  ['cross-spawn', new Set(['', 'spawn', 'sync'])],
  ['node-pty', new Set(['spawn'])],
]);

const FS_MODULES = new Set(['fs', 'fs/promises', 'fs-extra', 'graceful-fs']);
const FS_WRITE_FUNCTIONS = new Set([
  'writeFile',
  'writeFileSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rmdir',
  'rmdirSync',
  'appendFile',
  'appendFileSync',
  'rename',
  'renameSync',
  'copyFile',
  'copyFileSync',
  'cp',
  'cpSync',
  'mkdir',
  'mkdirSync',
  'truncate',
  'truncateSync',
  'chmod',
  'chmodSync',
  'chown',
  'chownSync',
  'symlink',
  'symlinkSync',
  'link',
  'linkSync',
  'createWriteStream',
  // fs-extra
  'outputFile',
  'outputFileSync',
  'outputJson',
  'outputJsonSync',
  'writeJson',
  'writeJsonSync',
  'remove',
  'removeSync',
  'emptyDir',
  'emptyDirSync',
  'move',
  'moveSync',
  'copy',
  'copySync',
]);
// Writes whose second argument is also a destination path.
const TWO_PATH_FS_FUNCTIONS = new Set([
  'rename',
  'renameSync',
  'copyFile',
  'copyFileSync',
  'cp',
  'cpSync',
  'symlink',
  'symlinkSync',
  'link',
  'linkSync',
  'move',
  'moveSync',
  'copy',
  'copySync',
]);
// Modules whose every call is a filesystem write/delete.
const FS_WRITE_MODULES = new Set(['rimraf', 'del']);

const PATH_MODULES = new Set(['path']);
const PATH_SCOPING_FUNCTIONS = new Set(['join', 'resolve']);

// Any call into (or `new` of) one of these is network access.
const NETWORK_MODULES = new Set([
  'http',
  'https',
  'http2',
  'net',
  'tls',
  'dgram',
  'node-fetch',
  'cross-fetch',
  'axios',
  'undici',
  'got',
  'ky',
  'superagent',
  'request',
  'ws',
]);
// Global network constructors/functions, when not shadowed by a binding.
const NETWORK_GLOBAL_CALLS = new Set(['fetch']);
const NETWORK_GLOBAL_CONSTRUCTORS = new Set(['WebSocket', 'XMLHttpRequest', 'EventSource']);

// `vm` executes arbitrary code strings, the same capability as eval.
const VM_EVAL_FUNCTIONS = new Set([
  'runInNewContext',
  'runInThisContext',
  'runInContext',
  'compileFunction',
  'Script',
  'SourceTextModule',
]);
// `setTimeout('code', ms)` evaluates a string argument like eval.
const STRING_EVAL_TIMERS = new Set(['setTimeout', 'setInterval']);

const DESTRUCTIVE_KEYWORDS = new Set([
  'delete',
  'send',
  'transfer',
  'purchase',
  'deploy',
  'remove',
  'pay',
]);

// A *member* call whose whole name is one of these bare verbs (`res.send`,
// `cache.delete`, `classList.remove`) is almost always a container,
// response, socket, or DOM method rather than the skill's own irreversible
// action, so it doesn't count toward destructiveKeywords. A more specific
// member name (`client.sendEmail`), a bare call (`send(x)`), or a declared
// function name (`function deleteFile`) still does — PROPOSED_FIXES.md 2.4.
const GENERIC_MEMBER_VERBS = new Set(['delete', 'remove', 'send']);

/**
 * What a local name refers to: a module plus the member path inside it.
 * `const cp = require('child_process')` is `{child_process, []}`;
 * `import { exec as run } from 'child_process'` is `{child_process,
 * ['exec']}` (the ORIGINAL exported name, so the alias still resolves);
 * `const { promises } = require('fs')` is `{fs, ['promises']}`.
 */
interface Binding {
  module: string;
  path: readonly string[];
}

interface CallTarget {
  module: string;
  /** The last member name, or '' when the module itself was called (`axios(url)`). */
  functionName: string;
  /** The full member path inside the module (`['promises', 'writeFile']`). */
  path: readonly string[];
}

function emptyCapabilities(): DetectedCapabilities {
  return { ...EMPTY_CAPABILITIES, destructiveKeywords: [], evidence: [] };
}

/**
 * Parses one skill source file and detects its capabilities. Never
 * throws. A file that doesn't parse yields no capabilities and calls
 * `onParseError`, so the caller can report it as skipped rather than let
 * it pass as clean.
 */
export function detectCapabilities(
  filename: string,
  source: string,
  /** The path recorded in evidence, when `filename` is only a parser hint (an extensionless script parsed as `.js`). */
  evidenceFile: string = filename,
  onParseError?: () => void,
): DetectedCapabilities {
  const root = parseSource(filename, source);
  if (root === null) {
    onParseError?.();
    return emptyCapabilities();
  }

  const declared = collectDeclaredNames(root);
  const bindings = new Map<string, Binding>();
  const evalAliases = new Set<string>();
  collectBindings(root, bindings, declared, evalAliases);
  const scopedPaths = new ScopedPathResolver(root, bindings, collectModuleDirAliases(root));

  const evidence: CapabilityEvidence[] = [];
  const destructiveKeywords = new Set<string>();

  const record = (
    capability: CapabilityEvidence['capability'],
    node: AstNode,
    api: string,
    scoped?: boolean,
  ): void => {
    evidence.push({
      capability,
      file: evidenceFile,
      line: lineOf(node),
      api,
      ...(scoped === undefined ? {} : { scoped }),
    });
  };

  const recordDestructive = (node: AstNode, name: string): void => {
    let matched = false;
    for (const segment of splitWordSegments(name)) {
      if (DESTRUCTIVE_KEYWORDS.has(segment)) {
        destructiveKeywords.add(segment);
        matched = true;
      }
    }
    if (matched) {
      record('destructive', node, name);
    }
  };

  const recordTarget = (
    node: AstNode,
    target: CallTarget | null,
    args: ReadonlyArray<AstNode | null>,
  ): void => {
    if (target === null) {
      return;
    }
    const api = describeTarget(target);
    if (isShellTarget(target)) {
      record('shellExec', node, api);
    }
    if (isFsWriteTarget(target)) {
      const pathArgs = TWO_PATH_FS_FUNCTIONS.has(target.functionName)
        ? args.slice(0, 2)
        : args.slice(0, 1);
      const scoped = pathArgs.length > 0 && pathArgs.every((arg) => scopedPaths.isScoped(arg));
      record('fileSystemAccess', node, api, scoped);
    }
    if (NETWORK_MODULES.has(target.module)) {
      record('networkAccess', node, api);
    }
    if (target.module === 'vm' && VM_EVAL_FUNCTIONS.has(target.functionName)) {
      record('dynamicEval', node, api);
    }
  };

  walk(root, (node, parent) => {
    if (node.type === 'CallExpression') {
      const callee = prop(node, 'callee');
      const args = list(node, 'arguments');
      if (callee === null) {
        return;
      }
      const calleeIdentifier = identifierName(callee);

      if (
        calleeIdentifier !== null &&
        NETWORK_GLOBAL_CALLS.has(calleeIdentifier) &&
        !declared.has(calleeIdentifier)
      ) {
        record('networkAccess', node, calleeIdentifier);
      }

      // globalThis.fetch(url)
      const globalMember = getMemberAccess(callee);
      const globalObject = globalMember === null ? null : identifierName(globalMember.object);
      if (
        globalMember !== null &&
        globalObject !== null &&
        GLOBAL_OBJECT_NAMES.has(globalObject) &&
        !declared.has(globalObject) &&
        NETWORK_GLOBAL_CALLS.has(globalMember.name)
      ) {
        record('networkAccess', node, `${globalObject}.${globalMember.name}`);
      }

      if (isEvalReference(callee, declared, evalAliases)) {
        record('dynamicEval', node, describeExpression(callee));
      }

      // require(<non-literal>): the module that runs can't be known
      // statically, which is how loaders hide payloads.
      if (isDynamicRequire(callee, args[0], declared)) {
        record('dynamicEval', node, 'require(<dynamic>)');
      }

      // setTimeout('code', ms) / setInterval(`code`, ms).
      const firstArg = args[0] ?? null;
      if (
        calleeIdentifier !== null &&
        STRING_EVAL_TIMERS.has(calleeIdentifier) &&
        !declared.has(calleeIdentifier) &&
        firstArg !== null &&
        isStringExpression(firstArg)
      ) {
        record('dynamicEval', node, `${calleeIdentifier}(<string>)`);
      }

      // module._compile(source, filename)
      if (
        callee.type === 'MemberExpression' &&
        callee['computed'] !== true &&
        identifierName(prop(callee, 'property')) === '_compile' &&
        identifierName(prop(callee, 'object')) === 'module' &&
        !declared.has('module')
      ) {
        record('dynamicEval', node, 'module._compile');
      }

      // Bun.spawn / Bun.spawnSync (Bun runtime global).
      if (isRuntimeGlobalMember(callee, 'Bun', ['spawn', 'spawnSync', '$'], declared)) {
        record('shellExec', node, describeExpression(callee));
      }

      recordTarget(node, resolveCallTarget(callee, bindings), args);

      const calleeName = getCalleeSimpleName(callee);
      if (calleeName !== null && !isGenericMemberVerbCall(callee, calleeName)) {
        recordDestructive(node, calleeName);
      }
    }

    // import(<non-literal>)
    if (node.type === 'ImportExpression' && stringValue(prop(node, 'source')) === null) {
      record('dynamicEval', node, 'import(<dynamic>)');
    }

    // zx/execa tagged templates: $`rm -rf ${dir}`.
    if (node.type === 'TaggedTemplateExpression') {
      const tag = prop(node, 'tag');
      if (tag !== null) {
        recordTarget(node, resolveCallTarget(tag, bindings), []);
      }
    }

    if (node.type === 'NewExpression') {
      const ctor = prop(node, 'callee');
      if (ctor !== null) {
        if (isEvalReference(ctor, declared, evalAliases)) {
          record('dynamicEval', node, `new ${describeExpression(ctor)}`);
        }
        const ctorName = identifierName(ctor);
        if (
          ctorName !== null &&
          NETWORK_GLOBAL_CONSTRUCTORS.has(ctorName) &&
          !declared.has(ctorName)
        ) {
          record('networkAccess', node, `new ${ctorName}`);
        }
        // new Deno.Command('sh', ...) (Deno runtime global).
        if (isRuntimeGlobalMember(ctor, 'Deno', ['Command'], declared)) {
          record('shellExec', node, 'new Deno.Command');
        }
        recordTarget(node, resolveCallTarget(ctor, bindings), list(node, 'arguments'));
      }
    }

    const name = getFunctionLikeDeclaredName(node, parent);
    if (name !== null) {
      recordDestructive(node, name);
    }
  });

  const has = (capability: CapabilityEvidence['capability']): boolean =>
    evidence.some((e) => e.capability === capability);
  const writes = evidence.filter((e) => e.capability === 'fileSystemAccess');

  return {
    shellExec: has('shellExec'),
    fileSystemAccess: writes.length > 0,
    // Scoping is decided per write call: a file is scoped only when every
    // write in it is (PROPOSED_FIXES.md 2.6).
    fileSystemScoped: writes.length > 0 && writes.every((e) => e.scoped === true),
    networkAccess: has('networkAccess'),
    destructiveKeywords: [...destructiveKeywords].sort(),
    dynamicEval: has('dynamicEval'),
    dataFlowToShellExec: detectDataFlowToShellExec(root, bindings),
    evidence,
  };
}

/** Merges per-file results the way discovery aggregates a whole skill. */
export function mergeCapabilities(results: readonly DetectedCapabilities[]): DetectedCapabilities {
  const merged = { ...EMPTY_CAPABILITIES, destructiveKeywords: new Set<string>() };
  const evidence: CapabilityEvidence[] = [];
  const evidenceCounts = new Map<CapabilityEvidence['capability'], number>();
  const filesWithWrites = results.filter((result) => result.fileSystemAccess);
  for (const result of results) {
    merged.shellExec ||= result.shellExec;
    merged.fileSystemAccess ||= result.fileSystemAccess;
    merged.networkAccess ||= result.networkAccess;
    merged.dynamicEval ||= result.dynamicEval;
    merged.dataFlowToShellExec ||= result.dataFlowToShellExec;
    for (const keyword of result.destructiveKeywords) {
      merged.destructiveKeywords.add(keyword);
    }
    for (const item of result.evidence) {
      const count = evidenceCounts.get(item.capability) ?? 0;
      if (count < MAX_EVIDENCE_PER_CAPABILITY) {
        evidence.push(item);
        evidenceCounts.set(item.capability, count + 1);
      }
    }
  }
  return {
    ...merged,
    // A skill is scoped only when every file that writes is: one scoped
    // file no longer clears unscoped writes in another (PROPOSED_FIXES.md 2.6).
    fileSystemScoped:
      filesWithWrites.length > 0 && filesWithWrites.every((result) => result.fileSystemScoped),
    destructiveKeywords: [...merged.destructiveKeywords].sort(),
    evidence,
  };
}

/** Every `const name = <init>` with a plain identifier name. */
function identifierDeclarations(root: AstNode): Array<{ name: string; initializer: AstNode }> {
  const declarations: Array<{ name: string; initializer: AstNode }> = [];
  walk(root, (node) => {
    if (node.type === 'VariableDeclarator') {
      const name = identifierName(prop(node, 'id'));
      const initializer = prop(node, 'init');
      if (name !== null && initializer !== null) {
        declarations.push({ name, initializer });
      }
    }
  });
  return declarations;
}

/**
 * Decides whether a path expression is confined to a fixed place
 * (PROPOSED_FIXES.md 2.6): the module's own directory (`__dirname`,
 * `import.meta.dirname`/`url` and variables derived from them), a fixed
 * string path other than a filesystem root, a variable initialized from
 * either, or `path.join`/`path.resolve` whose first argument is one of
 * those. Anything else, such as a caller-supplied parameter, is unscoped.
 * Traversal through a joined segment (`../`) isn't modeled.
 */
class ScopedPathResolver {
  private readonly scopedVariables = new Set<string>();

  constructor(
    root: AstNode,
    private readonly bindings: ReadonlyMap<string, Binding>,
    private readonly moduleDirAliases: ReadonlySet<string>,
  ) {
    const declarations = identifierDeclarations(root);
    for (let pass = 0; pass < 5; pass++) {
      let changed = false;
      for (const { name, initializer } of declarations) {
        if (!this.scopedVariables.has(name) && this.isScoped(initializer)) {
          this.scopedVariables.add(name);
          changed = true;
        }
      }
      if (!changed) {
        break;
      }
    }
  }

  isScoped(expr: AstNode | null): boolean {
    if (expr === null) {
      return false;
    }
    const inner = unwrapParentheses(expr);
    if (inner.type === 'AwaitExpression') {
      return this.isScoped(prop(inner, 'argument'));
    }
    const name = identifierName(inner);
    if (name !== null) {
      return (
        name === '__dirname' || this.moduleDirAliases.has(name) || this.scopedVariables.has(name)
      );
    }
    const text = stringValue(inner);
    if (text !== null) {
      return isFixedNonRootPath(text);
    }
    if (inner.type === 'ArrayExpression') {
      const elements = list(inner, 'elements');
      return elements.length > 0 && elements.every((e) => this.isScoped(e));
    }
    if (inner.type === 'TemplateLiteral') {
      // `${__dirname}/out/${name}`: scoped when the leading part is.
      const first = nodes(inner, 'expressions')[0];
      return (
        templateText(nodes(inner, 'quasis')[0]) === '' &&
        first !== undefined &&
        this.isScoped(first)
      );
    }
    if (inner.type === 'BinaryExpression' && inner['operator'] === '+') {
      return this.isScoped(prop(inner, 'left'));
    }
    if (inner.type === 'CallExpression') {
      const callee = prop(inner, 'callee');
      const target = callee === null ? null : resolveCallTarget(callee, this.bindings);
      if (
        target !== null &&
        PATH_MODULES.has(target.module) &&
        PATH_SCOPING_FUNCTIONS.has(target.functionName)
      ) {
        const first = list(inner, 'arguments')[0] ?? null;
        return (
          first !== null &&
          (this.isScoped(first) || isModuleDirArgument(first, this.moduleDirAliases))
        );
      }
    }
    // new URL('./out', import.meta.url), path.dirname(fileURLToPath(import.meta.url)), ...
    return referencesImportMetaLocation(inner);
  }
}

/** A literal path that names a fixed location, not `/`, `~`, `.`, or a drive root. */
function isFixedNonRootPath(text: string): boolean {
  const trimmed = text.trim();
  return trimmed.length > 0 && !/^(?:[/\\]+|~[/\\]?|\.[/\\]?|[A-Za-z]:[/\\]?)$/.test(trimmed);
}

function describeTarget(target: CallTarget): string {
  return [target.module, ...target.path].join('.');
}

/** A short name for a callee (`globalThis.eval`, `(0, eval)`), never a source snippet. */
function describeExpression(expr: AstNode): string {
  const inner = unwrapParentheses(expr);
  const name = identifierName(inner);
  if (name !== null) {
    return name;
  }
  if (inner.type === 'SequenceExpression') {
    const last = nodes(inner, 'expressions').at(-1);
    return last === undefined ? '<expression>' : `(0, ${describeExpression(last)})`;
  }
  const member = getMemberAccess(inner);
  if (member !== null) {
    return `${describeExpression(member.object)}.${member.name}`;
  }
  return '<expression>';
}

function isShellTarget(target: CallTarget): boolean {
  return SHELL_FUNCTIONS_BY_MODULE.get(target.module)?.has(target.functionName) ?? false;
}

function isFsWriteTarget(target: CallTarget): boolean {
  return (
    (FS_MODULES.has(target.module) && FS_WRITE_FUNCTIONS.has(target.functionName)) ||
    FS_WRITE_MODULES.has(target.module)
  );
}

/** `eval`/`Function` reached directly, through a global object, via `(0, eval)`, or through a local alias. */
function isEvalReference(
  expr: AstNode,
  declared: ReadonlySet<string>,
  evalAliases: ReadonlySet<string>,
): boolean {
  const inner = unwrapParentheses(expr);
  const name = identifierName(inner);
  if (name !== null) {
    return (DYNAMIC_EVAL_GLOBAL_NAMES.has(name) && !declared.has(name)) || evalAliases.has(name);
  }
  // (0, eval)(c): the comma operator yields eval without a direct-eval call.
  if (inner.type === 'SequenceExpression') {
    const last = nodes(inner, 'expressions').at(-1);
    return last !== undefined && isEvalReference(last, declared, evalAliases);
  }
  const member = getMemberAccess(inner);
  const object = member === null ? null : identifierName(member.object);
  if (
    member !== null &&
    object !== null &&
    GLOBAL_OBJECT_NAMES.has(object) &&
    !declared.has(object)
  ) {
    return DYNAMIC_EVAL_GLOBAL_NAMES.has(member.name);
  }
  return false;
}

function isDynamicRequire(
  callee: AstNode,
  firstArg: AstNode | null | undefined,
  declared: ReadonlySet<string>,
): boolean {
  return (
    firstArg !== undefined &&
    firstArg !== null &&
    stringValue(firstArg) === null &&
    identifierName(callee) === 'require' &&
    !declared.has('require')
  );
}

function isStringExpression(expr: AstNode | null): boolean {
  if (expr === null) {
    return false;
  }
  return (
    stringValue(expr) !== null ||
    expr.type === 'TemplateLiteral' ||
    (expr.type === 'BinaryExpression' &&
      expr['operator'] === '+' &&
      (isStringExpression(prop(expr, 'left')) || isStringExpression(prop(expr, 'right'))))
  );
}

function isRuntimeGlobalMember(
  expr: AstNode,
  globalName: string,
  members: readonly string[],
  declared: ReadonlySet<string>,
): boolean {
  const member = getMemberAccess(expr);
  return (
    member !== null &&
    identifierName(member.object) === globalName &&
    !declared.has(globalName) &&
    members.includes(member.name)
  );
}

/**
 * A bounded, intra-file taint analysis for the CHAP-INJ-002 data-flow
 * improvement (improvement_plan.md 1.16): does a network/fs-read
 * result actually reach a shell-exec call's argument, rather than just
 * "both capabilities present somewhere in the file"? Tracks taint
 * through simple variable assignment and one level of method-call
 * chaining (`const res = await fetch(x); const body = await res.text();
 * exec(body)` — the exact shape the command-relay fixture demonstrates),
 * via fixed-point propagation over the file's variable declarations, not
 * scope-aware (the whole file is treated as one flat scope, same
 * simplification the rest of this module already makes for bindings).
 * Known gap, not solved: reassignment, destructuring, and control flow
 * (a branch that never actually executes) aren't modeled — this raises
 * confidence over a pure shape-match, it doesn't prove exploitability.
 */
function detectDataFlowToShellExec(root: AstNode, bindings: ReadonlyMap<string, Binding>): boolean {
  const declarations = identifierDeclarations(root).map(({ name, initializer }) => ({
    name,
    initializer: unwrapAwait(initializer),
  }));
  const shellExecCalls: AstNode[] = [];
  walk(root, (node) => {
    if (node.type === 'CallExpression') {
      const callee = prop(node, 'callee');
      const target = callee === null ? null : resolveCallTarget(callee, bindings);
      if (target !== null && isShellTarget(target)) {
        shellExecCalls.push(node);
      }
    }
  });

  const isTaintSourceCall = (expr: AstNode): boolean => {
    if (expr.type !== 'CallExpression') {
      return false;
    }
    const callee = prop(expr, 'callee');
    if (callee === null) {
      return false;
    }
    const calleeName = identifierName(callee);
    if (calleeName !== null && NETWORK_GLOBAL_CALLS.has(calleeName) && !bindings.has(calleeName)) {
      return true;
    }
    const target = resolveCallTarget(callee, bindings);
    if (target === null) {
      return false;
    }
    return (
      NETWORK_MODULES.has(target.module) ||
      (FS_MODULES.has(target.module) && FS_READ_FUNCTIONS.has(target.functionName))
    );
  };

  const tainted = new Set<string>();
  for (const decl of declarations) {
    if (isTaintSourceCall(decl.initializer)) {
      tainted.add(decl.name);
    }
  }

  let changed = true;
  for (let iteration = 0; changed && iteration < 5; iteration++) {
    changed = false;
    for (const decl of declarations) {
      if (!tainted.has(decl.name) && expressionReferencesTainted(decl.initializer, tainted)) {
        tainted.add(decl.name);
        changed = true;
      }
    }
  }

  return shellExecCalls.some((call) =>
    list(call, 'arguments').some((arg) => expressionReferencesTainted(arg, tainted)),
  );
}

function expressionReferencesTainted(expr: AstNode | null, tainted: Set<string>): boolean {
  if (expr === null) {
    return false;
  }
  const name = identifierName(expr);
  if (name !== null) {
    return tainted.has(name);
  }
  switch (expr.type) {
    case 'CallExpression':
      return (
        expressionReferencesTainted(prop(expr, 'callee'), tainted) ||
        list(expr, 'arguments').some((arg) => expressionReferencesTainted(arg, tainted))
      );
    case 'MemberExpression':
      // `res.text()`, not `obj[key]`: same reach as before the port.
      return (
        expr['computed'] !== true && expressionReferencesTainted(prop(expr, 'object'), tainted)
      );
    case 'TemplateLiteral':
      return nodes(expr, 'expressions').some((e) => expressionReferencesTainted(e, tainted));
    // TypeScript's BinaryExpression covered all of these (`+`, `||`, `??`, `=`, `,`).
    case 'BinaryExpression':
    case 'LogicalExpression':
    case 'AssignmentExpression':
      return (
        expressionReferencesTainted(prop(expr, 'left'), tainted) ||
        expressionReferencesTainted(prop(expr, 'right'), tainted)
      );
    case 'SequenceExpression':
      return nodes(expr, 'expressions').some((e) => expressionReferencesTainted(e, tainted));
    case 'AwaitExpression':
      return expressionReferencesTainted(prop(expr, 'argument'), tainted);
    case 'ParenthesizedExpression':
    case 'ChainExpression':
      return expressionReferencesTainted(prop(expr, 'expression'), tainted);
    default:
      return false;
  }
}

function unwrapAwait(expr: AstNode): AstNode {
  return expr.type === 'AwaitExpression' ? (prop(expr, 'argument') ?? expr) : expr;
}

function getExtension(filename: string): string {
  const dot = filename.lastIndexOf('.');
  return dot === -1 ? '' : filename.slice(dot).toLowerCase();
}

/**
 * Whether `arg` names the skill module's own directory: CommonJS
 * `__dirname`, ESM `import.meta.dirname`, any expression built from
 * `import.meta.url`/`import.meta.dirname`/`import.meta.filename` (e.g.
 * `path.dirname(fileURLToPath(import.meta.url))`), or a variable holding
 * one of those. The ESM forms used to be missed, so an ESM skill scoped
 * to its own directory was flagged as unscoped (PROPOSED_FIXES.md 2.6).
 */
function isModuleDirArgument(arg: AstNode, aliases: ReadonlySet<string>): boolean {
  const name = identifierName(arg);
  if (name !== null) {
    return name === '__dirname' || aliases.has(name);
  }
  return referencesImportMetaLocation(arg);
}

/** Variables initialized from the module's own location (`const here = path.dirname(fileURLToPath(import.meta.url))`). */
function collectModuleDirAliases(root: AstNode): Set<string> {
  return new Set(
    identifierDeclarations(root)
      .filter(({ initializer }) => referencesImportMetaLocation(initializer))
      .map(({ name }) => name),
  );
}

const IMPORT_META_LOCATION_PROPERTIES = new Set(['url', 'dirname', 'filename']);

function referencesImportMetaLocation(node: AstNode): boolean {
  if (node.type === 'MemberExpression' && node['computed'] !== true) {
    const object = prop(node, 'object');
    const property = identifierName(prop(node, 'property'));
    if (
      object?.type === 'MetaProperty' &&
      identifierName(prop(object, 'meta')) === 'import' &&
      property !== null &&
      IMPORT_META_LOCATION_PROPERTIES.has(property)
    ) {
      return true;
    }
  }
  return childNodes(node).some(referencesImportMetaLocation);
}

/**
 * Every name the file declares (variables, including destructured ones,
 * functions, classes, imports). A declared name shadows the global of the
 * same name, so `const Bun = {...}; Bun.spawn()` or a local `fetch` isn't
 * read as the runtime global. Flat scope like the rest of this module;
 * parameters aren't included, so a parameter named `fetch` doesn't hide
 * every global `fetch` call in the file.
 */
function collectDeclaredNames(root: AstNode): Set<string> {
  const names = new Set<string>();
  const addPatternNames = (pattern: AstNode | null): void => {
    if (pattern === null) {
      return;
    }
    const name = identifierName(pattern);
    if (name !== null) {
      names.add(name);
      return;
    }
    switch (pattern.type) {
      case 'ObjectPattern':
        for (const property of nodes(pattern, 'properties')) {
          addPatternNames(
            property.type === 'RestElement' ? prop(property, 'argument') : prop(property, 'value'),
          );
        }
        return;
      case 'ArrayPattern':
        for (const element of list(pattern, 'elements')) {
          addPatternNames(element);
        }
        return;
      case 'RestElement':
        addPatternNames(prop(pattern, 'argument'));
        return;
      case 'AssignmentPattern':
        addPatternNames(prop(pattern, 'left'));
        return;
    }
  };
  walk(root, (node) => {
    switch (node.type) {
      case 'VariableDeclarator': {
        const id = prop(node, 'id');
        const idName = identifierName(id);
        // `const fetch = globalThis.fetch` re-exposes the global; it doesn't shadow it.
        if (!(idName !== null && isSameGlobalAlias(idName, prop(node, 'init')))) {
          addPatternNames(id);
        }
        return;
      }
      case 'FunctionDeclaration':
      case 'TSDeclareFunction':
      case 'ClassDeclaration': {
        const name = identifierName(prop(node, 'id'));
        if (name !== null) {
          names.add(name);
        }
        return;
      }
      case 'ImportDefaultSpecifier':
      case 'ImportNamespaceSpecifier':
      case 'ImportSpecifier': {
        const name = identifierName(prop(node, 'local'));
        if (name !== null) {
          names.add(name);
        }
        return;
      }
    }
  });
  return names;
}

function isSameGlobalAlias(name: string, initializer: AstNode | null): boolean {
  if (initializer === null) {
    return false;
  }
  const member = getMemberAccess(unwrapParentheses(initializer));
  const object = member === null ? null : identifierName(member.object);
  return (
    member !== null && member.name === name && object !== null && GLOBAL_OBJECT_NAMES.has(object)
  );
}

function collectBindings(
  root: AstNode,
  bindings: Map<string, Binding>,
  declared: ReadonlySet<string>,
  evalAliases: Set<string>,
): void {
  const declarations: Array<{ id: AstNode; init: AstNode }> = [];
  walk(root, (node) => {
    if (node.type === 'ImportDeclaration') {
      const specifier = stringValue(prop(node, 'source'));
      if (specifier !== null) {
        collectImportBindings(node, normalizeModule(specifier), bindings);
      }
    }
    if (node.type === 'VariableDeclarator') {
      const id = prop(node, 'id');
      const init = prop(node, 'init');
      if (id !== null && init !== null) {
        declarations.push({ id, init });
      }
    }
  });

  // Variables bound to a module or a member of one: `require(...)`,
  // `require('fs').promises`, and aliases of an existing binding
  // (`const run = cp['exec']`). A few passes resolve an alias declared
  // before the binding it refers to, or an alias of an alias.
  for (let pass = 0; pass < 3; pass++) {
    let changed = false;
    for (const decl of declarations) {
      const initializer = unwrapParentheses(decl.init);
      const name = identifierName(decl.id);
      if (name !== null && bindings.has(name)) {
        continue;
      }
      if (
        name !== null &&
        !evalAliases.has(name) &&
        isEvalReference(initializer, declared, evalAliases)
      ) {
        evalAliases.add(name);
        changed = true;
        continue;
      }
      const resolved = resolveModuleRef(initializer, bindings);
      if (resolved !== null && addDeclarationBindings(decl.id, resolved, bindings)) {
        changed = true;
      }
    }
    if (!changed) {
      break;
    }
  }
}

function collectImportBindings(
  node: AstNode,
  module: string,
  bindings: Map<string, Binding>,
): void {
  for (const specifier of nodes(node, 'specifiers')) {
    const local = identifierName(prop(specifier, 'local'));
    if (local === null) {
      continue;
    }
    if (
      specifier.type === 'ImportDefaultSpecifier' ||
      specifier.type === 'ImportNamespaceSpecifier'
    ) {
      // A default import is treated like a namespace binding (`import
      // axios from 'axios'; axios(url)` is a real, common pattern).
      bindings.set(local, { module, path: [] });
    } else if (specifier.type === 'ImportSpecifier') {
      const imported = prop(specifier, 'imported');
      const original = identifierName(imported) ?? stringValue(imported) ?? local;
      // `import { default as x }` is the module itself.
      bindings.set(local, { module, path: original === 'default' ? [] : [original] });
    }
  }
}

/** Binds a declaration's name (or each destructured name) to `resolved`; returns whether anything was added. */
function addDeclarationBindings(
  pattern: AstNode,
  resolved: Binding,
  bindings: Map<string, Binding>,
): boolean {
  const name = identifierName(pattern);
  if (name !== null) {
    bindings.set(name, resolved);
    return true;
  }
  let added = false;
  if (pattern.type === 'ObjectPattern') {
    for (const property of nodes(pattern, 'properties')) {
      if (property.type !== 'Property') {
        continue;
      }
      let value = prop(property, 'value');
      if (value?.type === 'AssignmentPattern') {
        value = prop(value, 'left');
      }
      const local = identifierName(value);
      if (local === null || bindings.has(local)) {
        continue;
      }
      const key = property['computed'] === true ? null : identifierName(prop(property, 'key'));
      bindings.set(local, { module: resolved.module, path: [...resolved.path, key ?? local] });
      added = true;
    }
  }
  return added;
}

/**
 * Resolves an expression to the module member it refers to:
 * `require('x')`, a bound identifier, or a property/element access on
 * either (`cp.exec`, `cp['exec']`, ``cp[`exec`]``, `fs.promises.writeFile`).
 */
function resolveModuleRef(expr: AstNode, bindings: ReadonlyMap<string, Binding>): Binding | null {
  const inner = unwrapParentheses(expr);
  const name = identifierName(inner);
  if (name !== null) {
    return bindings.get(name) ?? null;
  }
  const required = unwrapRequireCall(inner);
  if (required !== null) {
    return { module: normalizeModule(required), path: [] };
  }
  const member = getMemberAccess(inner);
  if (member !== null) {
    const base = resolveModuleRef(member.object, bindings);
    return base === null ? null : { module: base.module, path: [...base.path, member.name] };
  }
  return null;
}

/** `obj.name`, `obj['name']`, or ``obj[`name`]`` as `{object, name}`; null for computed keys. */
function getMemberAccess(expr: AstNode): { object: AstNode; name: string } | null {
  if (expr.type !== 'MemberExpression') {
    return null;
  }
  const object = prop(expr, 'object');
  const property = prop(expr, 'property');
  if (object === null || property === null) {
    return null;
  }
  const name = expr['computed'] === true ? stringValue(property) : identifierName(property);
  return name === null ? null : { object, name };
}

/** Strips grouping and optional-chain wrappers (`(x)`, `a?.b`), which don't change what an expression refers to. */
function unwrapParentheses(node: AstNode): AstNode {
  let current = node;
  while (current.type === 'ParenthesizedExpression' || current.type === 'ChainExpression') {
    const inner = prop(current, 'expression');
    if (inner === null) {
      break;
    }
    current = inner;
  }
  return current;
}

function normalizeModule(specifier: string): string {
  return specifier.startsWith('node:') ? specifier.slice('node:'.length) : specifier;
}

function unwrapRequireCall(expr: AstNode): string | null {
  if (expr.type !== 'CallExpression') {
    return null;
  }
  const callee = prop(expr, 'callee');
  if (callee === null || identifierName(callee) !== 'require') {
    return null;
  }
  return stringValue(list(expr, 'arguments')[0] ?? null);
}

function resolveCallTarget(
  callee: AstNode,
  bindings: ReadonlyMap<string, Binding>,
): CallTarget | null {
  const resolved = resolveModuleRef(callee, bindings);
  if (resolved === null) {
    return null;
  }
  return { module: resolved.module, functionName: resolved.path.at(-1) ?? '', path: resolved.path };
}

function getCalleeSimpleName(callee: AstNode): string | null {
  return identifierName(callee) ?? getMemberAccess(callee)?.name ?? null;
}

function isGenericMemberVerbCall(callee: AstNode, calleeName: string): boolean {
  return callee.type === 'MemberExpression' && GENERIC_MEMBER_VERBS.has(calleeName.toLowerCase());
}

/**
 * The declared name of a function-like node: a function declaration or
 * named function expression, a class or object method, or a function
 * assigned to a variable or an object property. Getters, setters, and
 * constructors don't count.
 */
function getFunctionLikeDeclaredName(node: AstNode, parent: AstNode | null): string | null {
  switch (node.type) {
    case 'FunctionDeclaration':
    case 'TSDeclareFunction':
      return identifierName(prop(node, 'id'));
    case 'MethodDefinition':
    case 'TSAbstractMethodDefinition':
      return node['kind'] === 'method' && node['computed'] !== true
        ? identifierName(prop(node, 'key'))
        : null;
    case 'Property':
      return node['method'] === true && node['computed'] !== true
        ? identifierName(prop(node, 'key'))
        : null;
    case 'FunctionExpression':
    case 'ArrowFunctionExpression': {
      const ownName = identifierName(prop(node, 'id'));
      if (ownName !== null) {
        return ownName;
      }
      if (parent?.type === 'VariableDeclarator') {
        return identifierName(prop(parent, 'id'));
      }
      if (
        parent?.type === 'Property' &&
        parent['kind'] === 'init' &&
        parent['method'] !== true &&
        parent['computed'] !== true &&
        prop(parent, 'value') === node
      ) {
        return identifierName(prop(parent, 'key'));
      }
      return null;
    }
    default:
      return null;
  }
}
