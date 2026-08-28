import { validateConfig } from './config.js';
import type { FetchImplementation } from './http.js';
import { runProbe } from './probes.js';
import type { BordercaseConfig, RunReport, Severity } from './types.js';

const severityWeight: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
};

export async function runSuite(
  rawConfig: BordercaseConfig,
  fetchImplementation: FetchImplementation = fetch,
): Promise<RunReport> {
  const config = validateConfig(rawConfig);
  const startedAt = new Date();
  const clock = performance.now();
  const results = [];

  for (const check of config.checks) {
    results.push(await runProbe(config, check, fetchImplementation));
  }

  const failed = results.filter((result) => result.status === 'fail').length;
  const errors = results.filter((result) => result.status === 'error').length;
  const riskScore = Math.min(
    100,
    results.reduce(
      (total, result) =>
        result.status === 'pass' ? total : total + severityWeight[result.severity],
      0,
    ),
  );

  return {
    schemaVersion: 1,
    project: config.project,
    target: config.target.label,
    baseUrl: config.target.baseUrl,
    startedAt: startedAt.toISOString(),
    durationMs: Math.round(performance.now() - clock),
    verdict: failed + errors === 0 ? 'PROTECTED' : 'EXPOSED',
    riskScore,
    summary: {
      total: results.length,
      passed: results.length - failed - errors,
      failed,
      errors,
    },
    results,
  };
}
