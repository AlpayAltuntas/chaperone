import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import prettier from 'prettier';
import { z } from 'zod';
import { isMainModule } from '../src/cli.js';
import { REPORT_SCHEMA_VERSION, ScanReportSchema } from '../src/reporters/schema.js';

// schema/report.schema.json: the JSON report's contract as a JSON Schema
// (docs/STABILITY.md), generated from the zod schema every report is
// validated against, so the two can't drift. Shipped in the package and
// checked in CI like CHECKS.md (`npm run docs:schema:check`). Objects are
// left open (zod's `input` mode, no `additionalProperties: false`): a minor
// release may add optional fields, and a consumer validating against this
// file must not break when one does.

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const REPORT_SCHEMA_PATH = path.join(REPO_ROOT, 'schema', 'report.schema.json');

export async function generateReportSchema(): Promise<string> {
  const schema = {
    $id: `https://github.com/AlpayAltuntas/chaperone/blob/main/schema/report.schema.json`,
    title: `Chaperone JSON report, schema version ${String(REPORT_SCHEMA_VERSION)}`,
    description:
      'Output of `chaperone scan --format json`. With --all, the output is a JSON array of these.',
    ...z.toJSONSchema(ScanReportSchema, { target: 'draft-2020-12', io: 'input' }),
  };
  const config = await prettier.resolveConfig(REPORT_SCHEMA_PATH);
  return prettier.format(JSON.stringify(schema), { ...config, filepath: REPORT_SCHEMA_PATH });
}

async function main(): Promise<void> {
  const generated = await generateReportSchema();
  if (process.argv.includes('--check')) {
    if (readFileSync(REPORT_SCHEMA_PATH, 'utf8') !== generated) {
      console.error(
        'schema/report.schema.json is stale relative to src/reporters/schema.ts. Run `npm run docs:schema` and commit the result.',
      );
      process.exitCode = 1;
      return;
    }
    console.log('schema/report.schema.json is up to date.');
    return;
  }
  writeFileSync(REPORT_SCHEMA_PATH, generated);
  console.log(`Wrote ${path.relative(REPO_ROOT, REPORT_SCHEMA_PATH)}.`);
}

if (isMainModule(process.argv[1], import.meta.url)) {
  await main();
}
