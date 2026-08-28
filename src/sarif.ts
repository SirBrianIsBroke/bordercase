import type { RunReport } from './types.js';

export function toSarif(report: RunReport) {
  const findings = report.results.filter((result) => result.status !== 'pass');

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Bordercase',
            informationUri: 'https://github.com/SirBrianIsBroke/bordercase',
            rules: findings.map((finding) => ({
              id: finding.id,
              name: finding.title,
              shortDescription: { text: finding.description },
              help: { text: finding.remediation },
              properties: {
                severity: finding.severity,
                standard: finding.standard,
              },
            })),
          },
        },
        results: findings.map((finding) => ({
          ruleId: finding.id,
          level:
            finding.severity === 'critical' || finding.severity === 'high'
              ? 'error'
              : 'warning',
          message: {
            text: `${finding.evidence.observed}. ${finding.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: report.baseUrl },
              },
              logicalLocations: [
                {
                  name: finding.evidence.request,
                  kind: 'route',
                },
              ],
            },
          ],
        })),
      },
    ],
  };
}
