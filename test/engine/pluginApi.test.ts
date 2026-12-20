import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadPlugin, PLUGIN_API_VERSION } from '../../src/engine/pluginLoader.js';
import { defineCheck, PLUGIN_API_VERSION as PUBLIC_VERSION } from '../../src/plugin.js';

const PLUGINS = path.join('test', 'fixtures', 'plugins');

describe('plugin API versioning', () => {
  it('is version 1, and the public entry point exports the same value', () => {
    expect(PLUGIN_API_VERSION).toBe(1);
    expect(PUBLIC_VERSION).toBe(PLUGIN_API_VERSION);
  });

  it('loads a plugin that declares no apiVersion (treated as 1)', () => {
    expect(loadPlugin(path.join(PLUGINS, 'samplePlugin.cjs')).checks).toHaveLength(1);
  });

  it('refuses a plugin written for an unsupported API version, saying which', () => {
    expect(() => loadPlugin(path.join(PLUGINS, 'futureApiPlugin.cjs'))).toThrow(
      /check 'CHAP-FUTURE-001' targets plugin API version 2, but this Chaperone \(.+\) supports version 1/,
    );
  });

  it('defineCheck returns its argument unchanged', () => {
    const check = defineCheck({
      apiVersion: 1,
      id: 'CHAP-X-001',
      title: 't',
      severity: 'low',
      category: 'agency',
      owasp: 'o',
      detects: 'd',
      heuristic: 'h',
      remediation: 'r',
      run: () => [],
    });
    expect(check.id).toBe('CHAP-X-001');
  });

  describe('scoping fields', () => {
    const write = (fields: string): string => {
      const dir = mkdtempSync(path.join(os.tmpdir(), 'chaperone-plugin-scope-'));
      const file = path.join(dir, 'plugin.cjs');
      writeFileSync(
        file,
        `module.exports = { id: 'CHAP-SCOPE-001', title: 't', severity: 'low', category: 'agency', owasp: 'o', detects: 'd', heuristic: 'h', remediation: 'r', run: () => [], ${fields} };`,
      );
      return file;
    };

    it('accepts appliesToProfiles and appliesToConfig', () => {
      const file = write("appliesToProfiles: ['default'], appliesToConfig: ['openclaw']");
      try {
        expect(loadPlugin(file).checks[0]?.appliesToConfig).toEqual(['openclaw']);
      } finally {
        rmSync(path.dirname(file), { recursive: true, force: true });
      }
    });

    it.each([
      ['a string instead of a list', "appliesToConfig: 'openclaw'"],
      ['an unknown config format', "appliesToConfig: ['yaml']"],
      ['an unknown profile', "appliesToProfiles: ['cursor']"],
    ])('refuses %s', (_label, fields) => {
      const file = write(fields);
      try {
        expect(() => loadPlugin(file)).toThrow(/CHAP-SCOPE-001|not a valid|invalid/i);
      } finally {
        rmSync(path.dirname(file), { recursive: true, force: true });
      }
    });
  });
});
