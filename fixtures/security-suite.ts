import { defineConfig } from '../src/config.js';
import type { BordercaseConfig } from '../src/types.js';

const xssMarker = '<img src=x onerror=alert("bordercase")>';

export function createSecuritySuite(
  baseUrl: string,
  label: string,
): BordercaseConfig {
  const target = new URL(baseUrl);

  return defineConfig({
    project: 'Northstar workspace API',
    target: {
      label,
      baseUrl,
      allowedHosts: [target.hostname],
    },
    authorization: {
      confirmed: true,
      owner: 'Bordercase local fixture',
      scope: 'Purpose built vulnerable and hardened demo services only',
    },
    identities: {
      atlasMember: {
        label: 'Atlas member',
        description: 'A standard member inside the Atlas tenant.',
        headers: { authorization: 'Bearer atlas-member' },
      },
      atlasAdmin: {
        label: 'Atlas admin',
        description: 'An administrator inside the Atlas tenant.',
        headers: { authorization: 'Bearer atlas-admin' },
      },
      novaMember: {
        label: 'Nova member',
        description: 'A standard member in a separate tenant.',
        headers: { authorization: 'Bearer nova-member' },
      },
    },
    checks: [
      {
        id: 'BC-AUTHZ-001',
        kind: 'access-control',
        title: 'Tenant invoice isolation',
        description:
          'A Nova identity must not read an invoice owned by the Atlas workspace.',
        severity: 'critical',
        standard: 'OWASP API1:2023 BOLA',
        control: {
          method: 'GET',
          path: '/api/invoices/inv_atlas_101',
          as: 'atlasMember',
        },
        attempt: {
          method: 'GET',
          path: '/api/invoices/inv_atlas_101',
          as: 'novaMember',
        },
      },
      {
        id: 'BC-AUTHZ-002',
        kind: 'access-control',
        title: 'Administrative function boundary',
        description:
          'A member must not create workspace invitations reserved for administrators.',
        severity: 'critical',
        standard: 'OWASP API5:2023 BFLA',
        control: {
          method: 'POST',
          path: '/api/teams/atlas/invitations',
          body: { email: 'reviewer@example.test' },
          as: 'atlasAdmin',
        },
        attempt: {
          method: 'POST',
          path: '/api/teams/atlas/invitations',
          body: { email: 'attacker@example.test' },
          as: 'atlasMember',
        },
        allowedStatuses: [201],
      },
      {
        id: 'BC-AUTHN-001',
        kind: 'access-control',
        title: 'Export authentication boundary',
        description:
          'Private exports must never be retrievable without an authenticated session.',
        severity: 'high',
        standard: 'OWASP API2:2023 Broken Authentication',
        control: {
          method: 'GET',
          path: '/api/exports/exp_atlas_q3',
          as: 'atlasMember',
        },
        attempt: {
          method: 'GET',
          path: '/api/exports/exp_atlas_q3',
        },
      },
      {
        id: 'BC-PROP-001',
        kind: 'property-policy',
        title: 'Profile privilege immutability',
        description:
          'A profile update must not accept server controlled role fields from the request body.',
        severity: 'high',
        standard: 'OWASP API3:2023 BOPLA',
        request: {
          method: 'PATCH',
          path: '/api/profile',
          body: { displayName: 'Brian', role: 'admin' },
          as: 'atlasMember',
        },
        forbiddenValues: {
          '$.profile.role': 'admin',
        },
      },
      {
        id: 'BC-FLOW-001',
        kind: 'rate-limit',
        title: 'Password reset throttling',
        description:
          'Repeated reset requests must hit a predictable business flow throttle.',
        severity: 'high',
        standard: 'OWASP API4:2023 Resource Consumption',
        request: {
          method: 'POST',
          path: '/api/password-reset',
          body: { email: 'member@example.test' },
          headers: { 'x-bordercase-run': label },
        },
        attempts: 6,
      },
      {
        id: 'BC-CORS-001',
        kind: 'cors',
        title: 'Credentialed origin allowlist',
        description:
          'A hostile origin must not receive browser permission to read session data.',
        severity: 'medium',
        standard: 'OWASP API8:2023 Security Misconfiguration',
        request: {
          method: 'GET',
          path: '/api/session',
        },
        origin: 'https://rogue.example.test',
      },
      {
        id: 'BC-HEAD-001',
        kind: 'headers',
        title: 'Browser defense policy',
        description:
          'HTML responses must ship an explicit CSP and MIME sniffing protection.',
        severity: 'medium',
        standard: 'OWASP ASVS 5.0 V3 Web Frontend Security',
        request: {
          method: 'GET',
          path: '/preview?name=Bordercase',
        },
        required: {
          'content-security-policy': "default-src 'self'",
          'x-content-type-options': 'nosniff',
          'referrer-policy': true,
        },
      },
      {
        id: 'BC-XSS-001',
        kind: 'reflection',
        title: 'Untrusted preview encoding',
        description:
          'User supplied display text must be encoded before it enters an HTML response.',
        severity: 'high',
        standard: 'OWASP Top 10 A03:2021 Injection',
        request: {
          method: 'GET',
          path: `/preview?name=${encodeURIComponent(xssMarker)}`,
        },
        unsafeValue: xssMarker,
      },
    ],
  });
}
