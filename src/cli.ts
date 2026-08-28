#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { createJiti } from 'jiti';
import { validateConfig } from './config.js';
import { runSuite } from './runner.js';
import { toSarif } from './sarif.js';

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    config: { type: 'string', short: 'c', default: 'bordercase.config.ts' },
    output: { type: 'string', short: 'o', default: 'artifacts/bordercase-report.json' },
    sarif: { type: 'string', default: 'artifacts/bordercase.sarif.json' },
  },
});

if ((positionals[0] ?? 'scan') !== 'scan') {
  console.error('Usage: bordercase scan [--config path] [--output path] [--sarif path]');
  process.exit(2);
}

const configPath = resolve(values.config);
const jiti = createJiti(import.meta.url);
const module = (await jiti.import(configPath)) as { default?: unknown };
const config = validateConfig(module.default ?? module);
const report = await runSuite(config);
const outputPath = resolve(values.output);
const sarifPath = resolve(values.sarif);

await Promise.all([
  mkdir(dirname(outputPath), { recursive: true }),
  mkdir(dirname(sarifPath), { recursive: true }),
]);
await Promise.all([
  writeFile(outputPath, `${JSON.stringify(report, null, 2)}\n`),
  writeFile(sarifPath, `${JSON.stringify(toSarif(report), null, 2)}\n`),
]);

console.log(
  `${report.verdict} · ${report.summary.passed}/${report.summary.total} passed · risk ${report.riskScore}/100`,
);

if (report.verdict === 'EXPOSED') process.exitCode = 1;
