import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ALL_CHECKS } from '../../src/checks/index.js';
import { discoverAgent } from '../../src/discovery/index.js';
import { runChecks } from '../../src/engine/index.js';
import type { Finding } from '../../src/model/types.js';

// CHAP-INJ-006 / AGY-009 / AGY-010: OpenClaw's real channel and tool
// policy keys (docs.openclaw.ai, checked 2026-12-20).
describe('OpenClaw channel and tool policies', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(path.join(os.tmpdir(), 'chaperone-openclaw-policy-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const scan = (config: string): { findings: Finding[]; notApplicable: string[] } => {
    writeFileSync(path.join(dir, 'openclaw.json'), config);
    const { model } = discoverAgent({ targetPath: dir });
    const result = runChecks(model, ALL_CHECKS, { profile: 'default' });
    return { findings: result.findings, notApplicable: result.checksNotApplicableToConfig };
  };
  const of = (findings: Finding[], id: string): Finding[] =>
    findings.filter((f) => f.checkId === id);
  // Exec denied, so CHAP-AGY-009 stays out of channel-only cases.
  const NO_EXEC = 'tools: { deny: ["exec"] }';

  describe('CHAP-INJ-006 — channel open to anyone', () => {
    it.each([
      [
        'dmPolicy open',
        `{ channels: { telegram: { dmPolicy: "open", allowFrom: ["*"] } }, ${NO_EXEC} }`,
        'high',
        'channels.telegram.dmPolicy',
      ],
      [
        'groupPolicy open',
        `{ channels: { slack: { groupPolicy: "open" } }, ${NO_EXEC} }`,
        'medium',
        'channels.slack.groupPolicy',
      ],
      [
        'groupPolicy inherited from channels.defaults',
        `{ channels: { defaults: { groupPolicy: "open" }, discord: {} }, ${NO_EXEC} }`,
        'medium',
        'channels.defaults.groupPolicy',
      ],
      [
        'an account inheriting an open dmPolicy',
        `{ channels: { whatsapp: { dmPolicy: "open", accounts: { work: {} } } }, ${NO_EXEC} }`,
        'high',
        'channels.whatsapp.dmPolicy',
      ],
      [
        'an account opening its own dmPolicy',
        `{ channels: { telegram: { accounts: { bot: { dmPolicy: "open" } } } }, ${NO_EXEC} }`,
        'high',
        'channels.telegram.accounts.bot.dmPolicy',
      ],
    ])('flags %s', (_label, config, severity, detail) => {
      const [finding] = of(scan(config).findings, 'CHAP-INJ-006');
      expect(finding?.severity).toBe(severity);
      expect(finding?.location.detail).toBe(detail);
    });

    it.each([
      ['the defaults', `{ channels: { telegram: {} }, ${NO_EXEC} }`],
      [
        'pairing and allowlist',
        `{ channels: { telegram: { dmPolicy: "pairing" }, slack: { dmPolicy: "allowlist", groupPolicy: "allowlist" } }, ${NO_EXEC} }`,
      ],
      [
        'a disabled channel',
        `{ channels: { signal: { enabled: false, dmPolicy: "open" } }, ${NO_EXEC} }`,
      ],
      [
        'a provider overriding an open default',
        `{ channels: { defaults: { groupPolicy: "open" }, slack: { groupPolicy: "disabled" } }, ${NO_EXEC} }`,
      ],
    ])('stays quiet for %s', (_label, config) => {
      expect(of(scan(config).findings, 'CHAP-INJ-006')).toEqual([]);
    });
  });

  describe('CHAP-AGY-009 — host commands without approval', () => {
    it.each([
      ['mode full', '{ tools: { exec: { mode: "full" } } }', 'high'],
      [
        'legacy security full, ask off',
        '{ tools: { exec: { security: "full", ask: "off" } } }',
        'high',
      ],
      [
        'legacy security full, ask on-miss',
        '{ tools: { exec: { security: "full", ask: "on-miss" } } }',
        'high',
      ],
      ['nothing set on the gateway (the default is full)', '{}', 'medium'],
      [
        'host gateway even with a sandbox on',
        '{ tools: { exec: { host: "gateway" } }, agents: { defaults: { sandbox: { mode: "non-main" } } } }',
        'medium',
      ],
      [
        'mode full with an open DM channel',
        '{ channels: { telegram: { dmPolicy: "open" } }, tools: { exec: { mode: "full" } } }',
        'critical',
      ],
      [
        'the default with an open group channel',
        '{ channels: { slack: { groupPolicy: "open" } } }',
        'critical',
      ],
    ])('flags %s', (_label, config, severity) => {
      expect(of(scan(config).findings, 'CHAP-AGY-009')[0]?.severity).toBe(severity);
    });

    it.each([
      ['mode ask', '{ tools: { exec: { mode: "ask" } } }'],
      ['mode allowlist', '{ tools: { exec: { mode: "allowlist" } } }'],
      ['mode deny', '{ tools: { exec: { mode: "deny" } } }'],
      ['security full with ask always', '{ tools: { exec: { security: "full", ask: "always" } } }'],
      ['exec in tools.deny', '{ tools: { deny: ["exec"], exec: { mode: "full" } } }'],
      ['a sandbox with host auto', '{ agents: { defaults: { sandbox: { mode: "non-main" } } } }'],
      ['host sandbox', '{ tools: { exec: { host: "sandbox" } } }'],
    ])('stays quiet for %s', (_label, config) => {
      expect(of(scan(config).findings, 'CHAP-AGY-009')).toEqual([]);
    });
  });

  describe('CHAP-AGY-010 — elevated mode open to anyone', () => {
    it('flags "*" in the global sender list when elevated mode is on', () => {
      const [finding] = of(
        scan(
          `{ tools: { deny: ["exec"], elevated: { enabled: true, allowFrom: { discord: ["*"] } } } }`,
        ).findings,
        'CHAP-AGY-010',
      );
      expect(finding?.severity).toBe('critical');
      expect(finding?.location.detail).toBe('tools.elevated.allowFrom.discord');
    });

    it('flags "*" in a per-agent sender list', () => {
      const findings = of(
        scan(
          `{ tools: { deny: ["exec"], elevated: { enabled: true } }, agents: { entries: { helper: { tools: { elevated: { allowFrom: { slack: ["*"] } } } } } } }`,
        ).findings,
        'CHAP-AGY-010',
      );
      expect(findings.map((f) => f.location.detail)).toEqual([
        'agents.entries.helper.tools.elevated.allowFrom.slack',
      ]);
    });

    it.each([
      [
        'elevated mode off',
        '{ tools: { deny: ["exec"], elevated: { enabled: false, allowFrom: { discord: ["*"] } } } }',
      ],
      [
        'elevated mode not enabled',
        '{ tools: { deny: ["exec"], elevated: { allowFrom: { discord: ["*"] } } } }',
      ],
      [
        'specific senders',
        '{ tools: { deny: ["exec"], elevated: { enabled: true, allowFrom: { discord: ["1234"] } } } }',
      ],
    ])('stays quiet for %s', (_label, config) => {
      expect(of(scan(config).findings, 'CHAP-AGY-010')).toEqual([]);
    });
  });

  it('reports the Chaperone-convention checks as not applicable to an OpenClaw config', () => {
    expect(scan('{}').notApplicable).toEqual([
      'CHAP-INJ-001',
      'CHAP-INJ-003',
      'CHAP-INJ-004',
      'CHAP-INJ-005',
      'CHAP-OBS-001',
      'CHAP-OBS-002',
      'CHAP-OBS-003',
    ]);
  });

  it('runs none of the OpenClaw checks against a Chaperone-convention config', () => {
    writeFileSync(path.join(dir, 'config.yaml'), 'channels:\n  telegram:\n    dmPolicy: open\n');
    const { model } = discoverAgent({ targetPath: dir });
    const result = runChecks(model, ALL_CHECKS, { profile: 'default' });
    expect(result.checksNotApplicableToConfig).toEqual([
      'CHAP-AGY-009',
      'CHAP-AGY-010',
      'CHAP-INJ-006',
    ]);
  });
});

describe('openclaw-exposed fixture', () => {
  it('trips all three OpenClaw policy checks', () => {
    const { model } = discoverAgent({
      targetPath: path.join('test', 'fixtures', 'openclaw-exposed'),
    });
    const ids = runChecks(model, ALL_CHECKS, { profile: 'default' }).findings.map((f) => f.checkId);
    expect(ids).toEqual(expect.arrayContaining(['CHAP-INJ-006', 'CHAP-AGY-009', 'CHAP-AGY-010']));
  });
});
