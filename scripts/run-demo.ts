import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createSecuritySuite } from '../fixtures/security-suite.js';
import { runSuite } from '../src/runner.js';
import { toSarif } from '../src/sarif.js';
import type { DemoReport } from '../src/types.js';
import { buildFixture } from './fixture-server.js';

function addressOf(server: ReturnType<typeof buildFixture>): string {
  const address = server.server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Fixture did not expose a TCP address.');
  }
  return `http://127.0.0.1:${address.port}`;
}

const vulnerableServer = buildFixture('vulnerable');
const hardenedServer = buildFixture('hardened');

try {
  await Promise.all([
    vulnerableServer.listen({ host: '127.0.0.1', port: 0 }),
    hardenedServer.listen({ host: '127.0.0.1', port: 0 }),
  ]);

  const vulnerable = await runSuite(
    createSecuritySuite(addressOf(vulnerableServer), 'intentionally vulnerable fixture'),
  );
  const hardened = await runSuite(
    createSecuritySuite(addressOf(hardenedServer), 'hardened fixture'),
  );

  if (vulnerable.summary.failed !== 8 || hardened.verdict !== 'PROTECTED') {
    throw new Error(
      `Demo contract drifted: vulnerable=${vulnerable.summary.failed}, hardened=${hardened.verdict}`,
    );
  }

  const report: DemoReport = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    project: 'Bordercase authorization lab',
    vulnerable,
    hardened,
  };

  if (!process.argv.includes('--no-sync')) {
    const publicDirectory = resolve('dashboard/public');
    const artifactDirectory = resolve('artifacts');
    await Promise.all([
      mkdir(publicDirectory, { recursive: true }),
      mkdir(artifactDirectory, { recursive: true }),
    ]);
    await Promise.all([
      writeFile(
        resolve(publicDirectory, 'bordercase-report.json'),
        `${JSON.stringify(report, null, 2)}\n`,
      ),
      writeFile(
        resolve(artifactDirectory, 'vulnerable.sarif.json'),
        `${JSON.stringify(toSarif(vulnerable), null, 2)}\n`,
      ),
      writeFile(
        resolve(artifactDirectory, 'hardened.sarif.json'),
        `${JSON.stringify(toSarif(hardened), null, 2)}\n`,
      ),
    ]);
  }

  console.log(
    `Vulnerable fixture: ${vulnerable.summary.failed}/${vulnerable.summary.total} findings, risk ${vulnerable.riskScore}`,
  );
  console.log(
    `Hardened fixture: ${hardened.summary.passed}/${hardened.summary.total} controls held, risk ${hardened.riskScore}`,
  );
} finally {
  await Promise.all([vulnerableServer.close(), hardenedServer.close()]);
}
