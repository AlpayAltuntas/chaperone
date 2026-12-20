import type { Check } from '../../engine/types.js';
import { configLine } from '../shared/configAccess.js';
import { openChannelAccess } from '../shared/openclaw.js';

const ID = 'CHAP-INJ-006';
const TITLE = 'Channel accepts messages from anyone';
const OWASP = 'LLM01: Prompt Injection';
const REMEDIATION =
  'Use dmPolicy "pairing" (the default) or "allowlist" with an explicit allowFrom, and groupPolicy "allowlist"; reserve "open" for channels whose every possible sender you trust.';

/**
 * OpenClaw's channel access policy (shared-policies in its docs): an
 * `open` DM policy lets anyone message the agent, and every message is a
 * prompt-injection vector into whatever tools it holds. OpenClaw's own
 * `security audit` rates an open DM policy critical; here it is high, and
 * CHAP-AGY-009 escalates to critical when such a channel can also reach
 * unapproved host commands.
 */
export const chapInj006OpenChannelAccess: Check = {
  id: ID,
  title: TITLE,
  severity: 'high',
  severityNote: 'High for an open DM policy, Medium for an open group policy',
  category: 'injection',
  appliesToProfiles: ['default'],
  appliesToConfig: ['openclaw'],
  owasp: OWASP,
  detects:
    'An OpenClaw channel whose DMs or groups accept messages from any sender, so anyone can put text in front of the agent.',
  heuristic:
    'In `openclaw.json`, an enabled `channels.<provider>` (or one of its `accounts`) with `dmPolicy: "open"` (High), or an effective `groupPolicy: "open"`, including one inherited from `channels.defaults.groupPolicy` (Medium). Values per docs.openclaw.ai, checked 2026-12-20.',
  remediation: REMEDIATION,
  run(model) {
    return openChannelAccess(model.config.data).map((access) => ({
      checkId: ID,
      title: TITLE,
      severity: access.kind === 'dm' ? ('high' as const) : ('medium' as const),
      category: 'injection' as const,
      owasp: OWASP,
      message:
        access.kind === 'dm'
          ? `Channel '${access.label}' accepts direct messages from anyone (dmPolicy "open"): any sender can prompt the agent.`
          : `Channel '${access.label}' accepts group messages from any sender (groupPolicy "open"); only mention-gating stands between a group member and the agent.`,
      location: {
        filePath: model.config.path,
        line: configLine(model, access.keyPath),
        detail: access.keyPath.join('.'),
      },
      remediation: REMEDIATION,
    }));
  },
};
