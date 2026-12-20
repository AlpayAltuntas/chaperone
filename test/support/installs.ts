import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

/**
 * A small install whose findings don't depend on the platform, file
 * modes or environment: CHAP-OBS-001 (medium) and CHAP-OBS-003 (low),
 * posture score 90. The shipped fixtures can't give that: their file
 * modes come from the git checkout, which Windows doesn't have and
 * umask changes elsewhere.
 */
export const PORTABLE_CONFIG = [
  'gateway:',
  '  host: 127.0.0.1',
  '  port: 18789',
  '  auth:',
  '    token: ${GATEWAY_TOKEN:-unset}',
  '  tls: true',
  'logging:',
  '  level: info',
  '  redact_secrets: true',
  'trust:',
  '  mark_untrusted_input: true',
  '  auto_execute_links: false',
  '  tool_allowlist: [notes.write]',
  '',
].join('\n');

/** Writes the portable install to `<parent>/agent` and returns that path. */
export function writePortableInstall(parent: string): string {
  const install = path.join(parent, 'agent');
  mkdirSync(install);
  writeFileSync(path.join(install, 'config.yaml'), PORTABLE_CONFIG, { mode: 0o600 });
  return install;
}
