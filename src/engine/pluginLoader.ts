import { createRequire } from 'node:module';
import path from 'node:path';
import { z } from 'zod';
import { CheckCategorySchema, ConfigDialectSchema, SeveritySchema } from '../model/types.js';
import type { Check } from './types.js';
import { VERSION } from '../version.js';

// Plugin system (improvement_plan.md 3.13). Explicit trust boundary,
// stated as plainly as the plan itself asks for: a plugin is arbitrary
// code with full access to AgentModel, loaded and EXECUTED — module-load
// side effects run at require() time, then each check's own run(model)
// executes with the same access every built-in check has — with NO
// sandboxing whatsoever. Loading a plugin means trusting it as
// completely as any other dependency you'd `npm install` and run. Only
// ever load a plugin you've read and trust; `--plugin`/`.chaperonerc.json`'s
// `plugins` array are both entirely opt-in — nothing is ever loaded
// without the user naming it explicitly.
//
// Loaded via Node's synchronous `require()` (via createRequire), so
// `chaperone scan` stays synchronous. Since the Node floor is 22.12
// (PROPOSED_FIXES.md 4.4), `require()` also loads ES modules, so a `.mjs`
// plugin, or a `.js` one in a `"type": "module"` package, works too. The
// one ESM shape it can't load is a module with top-level `await`
// (ERR_REQUIRE_ASYNC_MODULE), which gets its own error message.

const require = createRequire(import.meta.url);

const CheckShapeSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  severity: SeveritySchema,
  category: CheckCategorySchema,
  owasp: z.string().min(1),
  detects: z.string().min(1),
  heuristic: z.string().min(1),
  remediation: z.string().min(1),
  severityNote: z.string().optional(),
  apiVersion: z.number().int().positive().optional(),
  appliesToProfiles: z.array(z.enum(['default', 'mcp', 'claude-code'])).optional(),
  appliesToConfig: z.array(ConfigDialectSchema).optional(),
});

/** The plugin API version this Chaperone implements (docs/STABILITY.md). */
export const PLUGIN_API_VERSION = 1;

/** Why `value` isn't a valid check (e.g. "appliesToConfig.0: ..."), or null when it is. */
function checkProblem(value: unknown): string | null {
  if (typeof value !== 'object' || value === null) {
    return null === value ? 'it is null' : `it is a ${typeof value}, not an object`;
  }
  if (typeof (value as { run?: unknown }).run !== 'function') {
    return 'run is not a function';
  }
  const result = CheckShapeSchema.safeParse(value);
  if (result.success) {
    return null;
  }
  const issue = result.error.issues[0];
  const field = issue?.path.join('.') ?? '';
  return field === '' ? (issue?.message ?? 'invalid') : `${field}: ${issue?.message ?? 'invalid'}`;
}

function isValidCheck(value: unknown): value is Check {
  return checkProblem(value) === null;
}

export interface LoadedPlugin {
  path: string;
  checks: Check[];
}

/**
 * Loads one plugin module and validates its exported checks. A plugin's
 * default export must be either a single `Check`-shaped object or an
 * array of them (mirroring how `ALL_CHECKS` is itself just an array) —
 * any other shape, or any check missing a required field, is a load
 * error, not a silently-skipped entry, since a plugin the user asked for
 * failing to load is worth stopping the scan over.
 */
export function loadPlugin(pluginPath: string): LoadedPlugin {
  const resolved = path.resolve(pluginPath);
  let moduleExports: unknown;
  try {
    moduleExports = require(resolved) as unknown;
  } catch (err) {
    const code = (err as { code?: unknown } | null)?.code;
    if (code === 'ERR_REQUIRE_ASYNC_MODULE') {
      throw new Error(
        `could not load plugin '${pluginPath}': it uses top-level await, which a synchronously loaded plugin can't. Move the await into run() or a function it calls.`,
        { cause: err },
      );
    }
    throw new Error(
      `could not load plugin '${pluginPath}': ${err instanceof Error ? err.message : String(err)}`,
      {
        cause: err,
      },
    );
  }

  const defaultExport =
    typeof moduleExports === 'object' && moduleExports !== null && 'default' in moduleExports
      ? moduleExports.default
      : moduleExports;
  const candidates = Array.isArray(defaultExport) ? defaultExport : [defaultExport];

  const checks: Check[] = [];
  for (const candidate of candidates) {
    if (!isValidCheck(candidate)) {
      const rawId: unknown =
        typeof candidate === 'object' && candidate !== null
          ? (candidate as { id?: unknown }).id
          : undefined;
      const id = typeof rawId === 'string' ? ` (check '${rawId}')` : '';
      throw new Error(
        `plugin '${pluginPath}' does not export a valid Check (or Check[])${id}: ${String(checkProblem(candidate))}. Expected an object (or array of objects) with id/title/severity/category/owasp/detects/heuristic/remediation and a run(model) function`,
      );
    }
    const apiVersion = candidate.apiVersion ?? PLUGIN_API_VERSION;
    if (apiVersion !== PLUGIN_API_VERSION) {
      throw new Error(
        `plugin '${pluginPath}' check '${candidate.id}' targets plugin API version ${String(apiVersion)}, but this Chaperone (${VERSION}) supports version ${String(PLUGIN_API_VERSION)}`,
      );
    }
    checks.push(candidate);
  }
  if (checks.length === 0) {
    throw new Error(`plugin '${pluginPath}' exported no checks`);
  }
  return { path: pluginPath, checks };
}

/** Loads every plugin in order, returning their combined checks flattened into one array. */
export function loadPlugins(pluginPaths: readonly string[]): Check[] {
  return pluginPaths.flatMap((pluginPath) => loadPlugin(pluginPath).checks);
}

/**
 * Combines built-in and plugin checks into one list, refusing a check-ID
 * collision — a plugin silently shadowing a built-in check (or another
 * plugin's check) would be a confusing way to lose a real finding.
 */
export function mergeChecks(builtIn: readonly Check[], pluginChecks: readonly Check[]): Check[] {
  const owner = new Map<string, string>();
  for (const check of builtIn) {
    owner.set(check.id, 'a built-in check');
  }
  for (const check of pluginChecks) {
    const existing = owner.get(check.id);
    if (existing !== undefined) {
      throw new Error(
        `plugin check ID '${check.id}' collides with ${existing} — plugin check IDs must be unique`,
      );
    }
    owner.set(check.id, 'another plugin check');
  }
  return [...builtIn, ...pluginChecks];
}
