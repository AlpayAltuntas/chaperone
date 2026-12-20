import type { Check } from '../../engine/types.js';
import { configLine } from '../shared/configAccess.js';
import { openChannelAccess, unapprovedExec } from '../shared/openclaw.js';

const ID = 'CHAP-AGY-009';
const TITLE = 'Host commands run without approval';
const OWASP = 'LLM08: Excessive Agency';
const REMEDIATION =
  'Set tools.exec.mode to "ask" (allowlisted commands run, anything else needs a person) or "allowlist", enable a sandbox (agents.defaults.sandbox.mode), or deny the tool with tools.deny: ["exec"].';

/**
 * OpenClaw's exec tool with no approval step: `tools.exec.mode: "full"`,
 * the legacy `security: "full"` without `ask: "always"`, or nothing set
 * on a gateway/node host, where OpenClaw's documented default is exactly
 * that ("No-approval host exec ... is the default"). Critical when a
 * channel also accepts messages from anyone, the combination OpenClaw's
 * own audit rates critical (security.exposure.open_channels_with_exec).
 */
export const chapAgy009UnapprovedExec: Check = {
  id: ID,
  title: TITLE,
  severity: 'high',
  severityNote:
    'High when set explicitly, Medium when left to the default, Critical when a channel is also open to anyone',
  category: 'agency',
  appliesToProfiles: ['default'],
  appliesToConfig: ['openclaw'],
  owasp: OWASP,
  detects: "OpenClaw's exec tool running host commands with no allowlist and no approval prompt.",
  heuristic:
    'In `openclaw.json`: `tools.exec.mode: "full"`, or `tools.exec.security: "full"` with `ask` other than "always" (High); or no mode/security set while exec runs on the gateway or a node (no `tools.exec.host: "sandbox"` and no `agents.defaults.sandbox.mode`), where the default is full with no prompts (Medium). Critical when CHAP-INJ-006 also finds a channel open to anyone. `tools.deny: ["exec"]` clears it. Per-agent overrides (`agents.entries.<id>.tools.exec`) and the approval allowlist in OpenClaw\'s state database aren\'t read.',
  remediation: REMEDIATION,
  run(model) {
    const exec = unapprovedExec(model.config.data);
    if (exec === null) {
      return [];
    }
    const open = openChannelAccess(model.config.data);
    const severity = open.length > 0 ? 'critical' : exec.explicit ? 'high' : 'medium';
    const exposure =
      open.length > 0
        ? ` Channel(s) open to anyone (${[...new Set(open.map((o) => o.label))].join(', ')}) can therefore have the agent run any command.`
        : '';
    return [
      {
        checkId: ID,
        title: TITLE,
        severity,
        category: 'agency',
        owasp: OWASP,
        message: `The agent can run any host command without approval: ${exec.description}.${exposure}`,
        location: {
          filePath: model.config.path,
          line: configLine(model, exec.keyPath),
          detail: exec.explicit ? exec.keyPath.join('.') : 'tools.exec (not set)',
        },
        remediation: REMEDIATION,
      },
    ];
  },
};
