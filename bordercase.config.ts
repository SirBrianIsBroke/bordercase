import { createSecuritySuite } from './fixtures/security-suite.js';

export default createSecuritySuite(
  process.env.BORDERCASE_TARGET ?? 'http://127.0.0.1:4312',
  'local hardened fixture',
);
