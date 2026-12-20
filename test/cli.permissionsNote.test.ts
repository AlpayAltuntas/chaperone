import { describe, expect, it } from 'vitest';
import { unknownPermissionsNote } from '../src/cli.js';
import type { FilePermissionFact } from '../src/model/types.js';

const fact = (overrides: Partial<FilePermissionFact>): FilePermissionFact => ({
  path: '/agent/config.yaml',
  role: 'config',
  exists: true,
  mode: 0o666,
  isDirectory: false,
  groupOrOtherReadable: false,
  groupOrOtherWritable: false,
  ...overrides,
});

// On Windows the permission checks can't see anything; the report says so
// instead of looking clean.
describe('unknownPermissionsNote', () => {
  it('adds a skipped entry when an existing file has unknown modes', () => {
    const [note] = unknownPermissionsNote([
      fact({ groupOrOtherReadable: null, groupOrOtherWritable: null }),
    ]);
    expect(note?.path).toBe('(file permissions)');
    expect(note?.reason).toContain('CHAP-SEC-003');
  });

  it('adds nothing when modes are known', () => {
    expect(unknownPermissionsNote([fact({ groupOrOtherReadable: true })])).toEqual([]);
  });

  it('ignores missing files, whose modes are unknown everywhere', () => {
    expect(
      unknownPermissionsNote([fact({ exists: false, mode: null, groupOrOtherReadable: null })]),
    ).toEqual([]);
  });
});
