import type { JsonValue } from '../../model/types.js';

// Readers for OpenClaw's real `openclaw.json` keys (ROADMAP.md, 0.9.0),
// checked against docs.openclaw.ai on 2026-12-20:
// - gateway/config-channels/shared-policies: `channels.<provider>.dmPolicy`
//   is pairing (default) | allowlist | open | disabled; `groupPolicy` is
//   allowlist (default) | open | disabled, falling back to
//   `channels.defaults.groupPolicy`; an account under
//   `channels.<provider>.accounts.<id>` inherits what it doesn't set.
// - tools/exec: `tools.exec.mode` is deny | allowlist | ask | auto | full
//   (preferred), or the legacy `tools.exec.security` (deny | allowlist |
//   full) plus `tools.exec.ask` (off | on-miss | always). Unset, exec on
//   the gateway or a node host runs with security=full and ask=off: no
//   approval. `tools.exec.host` is auto (default) | sandbox | gateway |
//   node; auto means the sandbox when `agents.defaults.sandbox.mode` is on
//   (default off), where the default is deny. `tools.deny: ["exec"]`
//   removes the tool.
// - tools/elevated: `tools.elevated.enabled` gates it; senders come from
//   `tools.elevated.allowFrom.<provider>` (and per agent,
//   `agents.entries.<id>.tools.elevated.allowFrom`).

function isRecord(value: JsonValue | undefined): value is { [key: string]: JsonValue } {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function at(data: JsonValue | null, keyPath: readonly string[]): JsonValue | undefined {
  let node: JsonValue | undefined = data ?? undefined;
  for (const key of keyPath) {
    if (!isRecord(node)) {
      return undefined;
    }
    node = node[key];
  }
  return node;
}

function stringAt(data: JsonValue | null, keyPath: readonly string[]): string | null {
  const value = at(data, keyPath);
  return typeof value === 'string' ? value : null;
}

export interface OpenChannelAccess {
  /** `telegram`, or `telegram (account work)`. */
  label: string;
  kind: 'dm' | 'group';
  /** Where the effective `open` value is set. */
  keyPath: string[];
}

/** Every enabled channel (and account) whose DMs or groups accept anyone. */
export function openChannelAccess(data: JsonValue | null): OpenChannelAccess[] {
  const channels = at(data, ['channels']);
  if (!isRecord(channels)) {
    return [];
  }
  const defaultGroupPolicy = stringAt(data, ['channels', 'defaults', 'groupPolicy']);
  const results: OpenChannelAccess[] = [];
  for (const [provider, config] of Object.entries(channels)) {
    if (provider === 'defaults' || !isRecord(config) || config['enabled'] === false) {
      continue;
    }
    const base = ['channels', provider];
    const dmPolicy = typeof config['dmPolicy'] === 'string' ? config['dmPolicy'] : null;
    const groupPolicy = typeof config['groupPolicy'] === 'string' ? config['groupPolicy'] : null;
    const groupPath =
      groupPolicy !== null ? [...base, 'groupPolicy'] : ['channels', 'defaults', 'groupPolicy'];
    const effectiveGroup = groupPolicy ?? defaultGroupPolicy;

    const accounts = config['accounts'];
    const accountEntries = isRecord(accounts)
      ? Object.entries(accounts).filter(
          (entry): entry is [string, { [key: string]: JsonValue }] =>
            isRecord(entry[1]) && entry[1]['enabled'] !== false,
        )
      : [];

    if (accountEntries.length === 0) {
      if (dmPolicy === 'open') {
        results.push({ label: provider, kind: 'dm', keyPath: [...base, 'dmPolicy'] });
      }
      if (effectiveGroup === 'open') {
        results.push({ label: provider, kind: 'group', keyPath: groupPath });
      }
      continue;
    }
    for (const [account, accountConfig] of accountEntries) {
      const accountPath = [...base, 'accounts', account];
      const label = `${provider} (account ${account})`;
      const ownDm =
        typeof accountConfig['dmPolicy'] === 'string' ? accountConfig['dmPolicy'] : null;
      const ownGroup =
        typeof accountConfig['groupPolicy'] === 'string' ? accountConfig['groupPolicy'] : null;
      if ((ownDm ?? dmPolicy) === 'open') {
        results.push({
          label,
          kind: 'dm',
          keyPath: ownDm !== null ? [...accountPath, 'dmPolicy'] : [...base, 'dmPolicy'],
        });
      }
      if ((ownGroup ?? effectiveGroup) === 'open') {
        results.push({
          label,
          kind: 'group',
          keyPath: ownGroup !== null ? [...accountPath, 'groupPolicy'] : groupPath,
        });
      }
    }
  }
  return results;
}

export interface UnapprovedExec {
  /** Set explicitly (`mode: "full"`), or left to OpenClaw's default. */
  explicit: boolean;
  keyPath: string[];
  description: string;
}

/** Whether host commands run with no approval step, and why; null when they don't (or exec is denied). */
export function unapprovedExec(data: JsonValue | null): UnapprovedExec | null {
  const denied = at(data, ['tools', 'deny']);
  if (Array.isArray(denied) && denied.includes('exec')) {
    return null;
  }
  const mode = stringAt(data, ['tools', 'exec', 'mode']);
  if (mode !== null) {
    return mode === 'full'
      ? {
          explicit: true,
          keyPath: ['tools', 'exec', 'mode'],
          description: 'tools.exec.mode is "full"',
        }
      : null;
  }
  const security = stringAt(data, ['tools', 'exec', 'security']);
  const ask = stringAt(data, ['tools', 'exec', 'ask']);
  if (security !== null) {
    return security === 'full' && ask !== 'always'
      ? {
          explicit: true,
          keyPath: ['tools', 'exec', 'security'],
          description: `tools.exec.security is "full" with ask "${ask ?? 'off'}"`,
        }
      : null;
  }
  // Nothing set: OpenClaw's default depends on where exec runs.
  const host = stringAt(data, ['tools', 'exec', 'host']) ?? 'auto';
  const sandboxMode = stringAt(data, ['agents', 'defaults', 'sandbox', 'mode']) ?? 'off';
  const sandboxed = host === 'sandbox' || (host === 'auto' && sandboxMode !== 'off');
  if (sandboxed || ask === 'always') {
    return null;
  }
  return {
    explicit: false,
    keyPath: ['tools', 'exec'],
    description: `tools.exec sets no mode, and on the ${host === 'auto' ? 'gateway (no sandbox is enabled)' : host} host OpenClaw's default is security "full" with ask "off"`,
  };
}

export interface ElevatedWildcard {
  provider: string;
  keyPath: string[];
}

/** `"*"` in an elevated-mode sender list while elevated mode is enabled. */
export function elevatedWildcards(data: JsonValue | null): ElevatedWildcard[] {
  if (at(data, ['tools', 'elevated', 'enabled']) !== true) {
    return [];
  }
  const lists: Array<{ base: string[]; value: JsonValue | undefined }> = [
    {
      base: ['tools', 'elevated', 'allowFrom'],
      value: at(data, ['tools', 'elevated', 'allowFrom']),
    },
  ];
  const entries = at(data, ['agents', 'entries']);
  if (isRecord(entries)) {
    for (const [agent, config] of Object.entries(entries)) {
      const base = ['agents', 'entries', agent, 'tools', 'elevated', 'allowFrom'];
      if (isRecord(config) && at(config, ['tools', 'elevated', 'enabled']) !== false) {
        lists.push({ base, value: at(config, ['tools', 'elevated', 'allowFrom']) });
      }
    }
  }
  const results: ElevatedWildcard[] = [];
  for (const { base, value } of lists) {
    if (!isRecord(value)) {
      continue;
    }
    for (const [provider, senders] of Object.entries(value)) {
      if (Array.isArray(senders) && senders.includes('*')) {
        results.push({ provider, keyPath: [...base, provider] });
      }
    }
  }
  return results;
}
