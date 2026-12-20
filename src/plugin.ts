/**
 * The public API for plugin authors: `@alpay_altuntas/chaperone/plugin`.
 * Everything exported here is covered by semver (docs/STABILITY.md);
 * nothing else in the package is.
 *
 * ```js
 * // my-checks.mjs
 * import { defineCheck } from '@alpay_altuntas/chaperone/plugin';
 * export default defineCheck({ id: 'CHAP-CUSTOM-001', ..., run(model) { return []; } });
 * ```
 */
import type { Check } from './engine/types.js';

export type { Check } from './engine/types.js';
export type {
  AgentModel,
  CapabilityEvidence,
  CheckCategory,
  ConfigDialect,
  ConfigModel,
  Finding,
  FindingLocation,
  Severity,
  Skill,
} from './model/types.js';
export type { DiscoveryProfile } from './discovery/index.js';
export { PLUGIN_API_VERSION } from './engine/pluginLoader.js';
export { REPORT_SCHEMA_VERSION } from './reporters/schema.js';

/** Returns its argument unchanged; exists so an editor type-checks a plugin's check against `Check`. */
export function defineCheck(check: Check): Check {
  return check;
}
