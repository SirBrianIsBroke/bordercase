import { describe, expect, it } from 'vitest';
import { toSarif } from '../src/sarif.js';
import type { RunReport } from '../src/types.js';

describe('SARIF output', () => {
  it('only exports failed or errored controls', () => {
    const report: RunReport = {
      schemaVersion: 1,
      project: 'Test',
      target: 'Fixture',
      baseUrl: 'http://127.0.0.1:4321',
      startedAt: '2026-08-27T12:00:00.000Z',
      durationMs: 12,
      verdict: 'EXPOSED',
      riskScore: 25,
      summary: { total: 2, passed: 1, failed: 1, errors: 0 },
      results: [
        {
          id: 'PASS',
          title: 'Passing control',
          description: 'Held',
          kind: 'headers',
          severity: 'medium',
          standard: 'ASVS',
          status: 'pass',
          durationMs: 2,
          evidence: { expected: 'Present', observed: 'Present', request: 'GET /' },
          remediation: 'None',
        },
        {
          id: 'FAIL',
          title: 'Failed control',
          description: 'Drifted',
          kind: 'access-control',
          severity: 'critical',
          standard: 'API1',
          status: 'fail',
          durationMs: 4,
          evidence: { expected: 'Denied', observed: 'Allowed', request: 'GET /private' },
          remediation: 'Deny by default',
        },
      ],
    };

    const sarif = toSarif(report);
    expect(sarif.runs[0]?.results).toHaveLength(1);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe('FAIL');
  });
});
