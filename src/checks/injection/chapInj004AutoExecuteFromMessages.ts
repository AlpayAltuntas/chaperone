import type { Check } from '../../engine/types.js';
import { configLine, getTrustBoolean } from '../shared/configAccess.js';

const ID = 'CHAP-INJ-004';
const TITLE = 'Auto-execution of links/commands from messages';
const OWASP = 'LLM01: Prompt Injection';

/** Flags config that auto-opens links or auto-runs commands found in inbound messages. */
export const chapInj004AutoExecuteFromMessages: Check = {
  id: ID,
  title: TITLE,
  severity: 'high',
  category: 'injection',
  appliesToProfiles: ['default'],
  appliesToConfig: ['chaperone'],
  owasp: OWASP,
  detects: 'Config that auto-opens links or auto-runs commands found in inbound messages.',
  heuristic: '`trust.auto_execute_links` is `true`.',
  remediation:
    'Disable auto-execution of links/commands found in messages; require explicit confirmation instead.',
  run(model) {
    if (
      model.config.path === null ||
      getTrustBoolean(model.config.data, 'auto_execute_links') !== true
    ) {
      return [];
    }

    return [
      {
        checkId: ID,
        title: TITLE,
        severity: 'high',
        category: 'injection',
        owasp: OWASP,
        message:
          'Config auto-executes links/commands found in inbound messages with no confirmation step.',
        location: {
          filePath: model.config.path,
          line: configLine(model, ['trust', 'auto_execute_links']),
          detail: 'trust.auto_execute_links',
        },
        remediation:
          'Disable auto-execution of links/commands found in messages; require explicit confirmation instead.',
      },
    ];
  },
};
