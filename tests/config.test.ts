import { describe, expect, it } from 'vitest';
import { createSecuritySuite } from '../fixtures/security-suite.js';
import { validateConfig } from '../src/config.js';

describe('configuration boundary', () => {
  it('accepts an explicitly authorized and allowlisted target', () => {
    const config = createSecuritySuite('http://127.0.0.1:4321', 'test fixture');
    expect(validateConfig(config).checks).toHaveLength(8);
  });

  it('rejects a target outside its declared host allowlist', () => {
    const config = createSecuritySuite('https://api.example.test', 'test fixture');
    config.target.allowedHosts = ['localhost'];

    expect(() => validateConfig(config)).toThrow('not present in target.allowedHosts');
  });

  it('rejects an unknown identity in a policy contract', () => {
    const config = createSecuritySuite('http://127.0.0.1:4321', 'test fixture');
    const first = config.checks[0];
    if (!first || first.kind !== 'access-control') throw new Error('Fixture contract changed');
    first.attempt.as = 'ghostUser';

    expect(() => validateConfig(config)).toThrow('Unknown identity');
  });
});
