import type { Check } from '../../engine/types.js';
import { configLine } from '../shared/configAccess.js';
import { elevatedWildcards } from '../shared/openclaw.js';

const ID = 'CHAP-AGY-010';
const TITLE = 'Elevated mode open to any sender';
const OWASP = 'LLM08: Excessive Agency';
const REMEDIATION =
  'Replace "*" in tools.elevated.allowFrom with the specific sender IDs that may use elevated mode, or set tools.elevated.enabled to false.';

/**
 * OpenClaw's elevated mode lets an allowed sender switch a sandboxed
 * agent to running on the host. A `"*"` sender list hands that to
 * anyone who can message the agent; OpenClaw's own audit rates it
 * critical (tools.elevated.allowFrom.<provider>.wildcard).
 */
export const chapAgy010ElevatedForAnyone: Check = {
  id: ID,
  title: TITLE,
  severity: 'critical',
  category: 'agency',
  appliesToProfiles: ['default'],
  appliesToConfig: ['openclaw'],
  owasp: OWASP,
  detects:
    'OpenClaw elevated mode (host execution from a sandboxed agent) available to any sender.',
  heuristic:
    'In `openclaw.json`, `tools.elevated.enabled: true` and `"*"` in `tools.elevated.allowFrom.<provider>` or in an agent\'s `agents.entries.<id>.tools.elevated.allowFrom.<provider>` (unless that agent sets `enabled: false`).',
  remediation: REMEDIATION,
  run(model) {
    return elevatedWildcards(model.config.data).map((wildcard) => ({
      checkId: ID,
      title: TITLE,
      severity: 'critical' as const,
      category: 'agency' as const,
      owasp: OWASP,
      message: `Any sender on '${wildcard.provider}' can turn on elevated mode and have the agent run commands on the host ("*" in ${wildcard.keyPath.join('.')}).`,
      location: {
        filePath: model.config.path,
        line: configLine(model, wildcard.keyPath),
        detail: wildcard.keyPath.join('.'),
      },
      remediation: REMEDIATION,
    }));
  },
};
