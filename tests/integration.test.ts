import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createSecuritySuite } from '../fixtures/security-suite.js';
import { runSuite } from '../src/runner.js';
import { buildFixture } from '../scripts/fixture-server.js';

const vulnerable = buildFixture('vulnerable');
const hardened = buildFixture('hardened');

function urlOf(server: typeof vulnerable): string {
  const address = server.server.address() as AddressInfo;
  return `http://127.0.0.1:${address.port}`;
}

beforeAll(async () => {
  await Promise.all([
    vulnerable.listen({ host: '127.0.0.1', port: 0 }),
    hardened.listen({ host: '127.0.0.1', port: 0 }),
  ]);
});

afterAll(async () => {
  await Promise.all([vulnerable.close(), hardened.close()]);
});

describe('security contract', () => {
  it('keeps both lab fixtures local and out of browser caches', async () => {
    for (const server of [vulnerable, hardened]) {
      const health = await server.inject({ url: '/health' });
      expect(health.statusCode).toBe(200);
      expect(health.headers['cache-control']).toBe('no-store');
      for (const headers of [{ host: 'other.example' }, { 'sec-fetch-site': 'cross-site' }]) {
        const response = await server.inject({ url: '/health', headers });
        expect(response.statusCode).toBe(403);
      }
    }
  });

  it('proves every seeded weakness in the vulnerable fixture', async () => {
    const report = await runSuite(
      createSecuritySuite(urlOf(vulnerable), 'vulnerable integration fixture'),
    );

    expect(report.verdict).toBe('EXPOSED');
    expect(report.summary.failed).toBe(8);
    expect(report.riskScore).toBe(100);
    expect(report.results.every((result) => result.status === 'fail')).toBe(true);
  });

  it('passes the same contract against the hardened fixture', async () => {
    const report = await runSuite(
      createSecuritySuite(urlOf(hardened), 'hardened integration fixture'),
    );

    expect(report.verdict).toBe('PROTECTED');
    expect(report.summary).toEqual({ total: 8, passed: 8, failed: 0, errors: 0 });
    expect(report.riskScore).toBe(0);
  });
});
