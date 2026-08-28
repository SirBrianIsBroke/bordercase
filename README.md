# Bordercase

[![Verify](https://github.com/SirBrianIsBroke/bordercase/actions/workflows/ci.yml/badge.svg)](https://github.com/SirBrianIsBroke/bordercase/actions/workflows/ci.yml)

Bordercase is an authorization regression lab for multi tenant APIs.

I built it to answer a question most happy path test suites skip: what happens when the request is valid, but the person making it is not allowed to touch that tenant, object, field, or business action?

Bordercase runs a known good control request first, repeats the action across the wrong security context, and records the exact evidence behind the result. The included lab proves eight seeded weaknesses against a vulnerable API and then runs the same contract against its hardened implementation.

![Bordercase authorization dashboard](docs/bordercase-dashboard.png)

**Project started:** August 2026  
**Current status:** Working MVP

## What it proves

- Cross tenant object access and BOLA/IDOR failures.
- Broken function level authorization across member and administrator roles.
- Missing authentication on private exports.
- Mass assignment of server controlled profile fields.
- Missing throttling on a sensitive password reset flow.
- Credentialed CORS reflection from an untrusted origin.
- Missing Content Security Policy, MIME sniffing, and referrer defenses.
- Unsafe HTML reflection and contextual output encoding failures.

Every result includes the request identity, expected boundary, observed status, severity, OWASP mapping, and a direct remediation path. Reports are available as JSON for the React dashboard and SARIF for security tooling.

## Run the lab

Requirements:

- Node.js 22.12 or newer
- npm 10 or newer

```bash
npm install
npm run demo
npm run dev
```

Open `http://127.0.0.1:5173` and switch between the hardened and vulnerable fixtures. The generated report should show:

```text
Vulnerable fixture: 8/8 findings, risk 100
Hardened fixture: 8/8 controls held, risk 0
```

Run the complete repository gate with:

```bash
npm run verify
```

## Scan the running fixture

Start both local APIs in one terminal:

```bash
npm run fixture
```

Then run the typed contract against the hardened service:

```bash
npm run scan
```

The CLI exits nonzero when a target is exposed, which makes the result usable as a pull request or deployment gate. It writes both JSON and SARIF evidence into `artifacts/`.

## Declare a boundary

Bordercase does not guess the application's business rules. The operator declares the actor who should succeed and the actor who must be denied.

```ts
import { defineConfig } from './src/config.js';

export default defineConfig({
  project: 'Workspace API',
  target: {
    label: 'staging',
    baseUrl: 'https://api.staging.example.com',
    allowedHosts: ['api.staging.example.com'],
  },
  authorization: {
    confirmed: true,
    owner: 'Platform engineering',
    scope: 'Staging workspace API only',
  },
  identities: {
    atlasMember: {
      label: 'Atlas member',
      description: 'Member of the Atlas tenant',
      headers: { authorization: `Bearer ${process.env.ATLAS_MEMBER_TOKEN}` },
    },
    novaMember: {
      label: 'Nova member',
      description: 'Member of a separate tenant',
      headers: { authorization: `Bearer ${process.env.NOVA_MEMBER_TOKEN}` },
    },
  },
  checks: [
    {
      id: 'BC-AUTHZ-001',
      kind: 'access-control',
      title: 'Tenant invoice isolation',
      description: 'A Nova identity cannot read an Atlas invoice.',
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
  ],
});
```

The control request matters. If the expected identity cannot reach the route, Bordercase returns an error instead of celebrating a false security pass.

## Architecture

```mermaid
flowchart LR
  C[Typed security contract] --> V[Config and target validation]
  V --> O[Probe orchestrator]
  O --> G[Known good control request]
  G --> A[Adversarial context or input]
  A --> E[Evidence classifier]
  E --> R[Risk score and verdict]
  R --> J[JSON dashboard]
  R --> S[SARIF artifact]
  S --> CI[CI release gate]
```

| Area | Responsibility |
| --- | --- |
| `src/config.ts` | Runtime validation, identity references, exact target allowlisting, and authorization acknowledgement. |
| `src/probes.ts` | Access control, property policy, rate limit, CORS, header, and reflection evidence. |
| `src/runner.ts` | Deterministic orchestration, result summary, severity weights, and release verdict. |
| `src/sarif.ts` | Security finding export for GitHub compatible tooling. |
| `scripts/fixture-server.ts` | Vulnerable and hardened Fastify implementations of the same API. |
| `dashboard/` | Responsive React evidence console with a side by side fixture comparison. |

## Threat model

The demo models a small multi tenant workspace API with three identities across two organizations. The important trust boundaries are:

1. An authenticated user must remain inside their tenant.
2. A member must not inherit administrator functions.
3. A client controlled request body must not mutate server controlled privileges.
4. Anonymous users and hostile browser origins must not inherit session access.
5. Sensitive flows must remain bounded even when every individual request is syntactically valid.

The vulnerable fixture breaks one rule in each probe on purpose. The hardened fixture centralizes the missing check, applies explicit field allowlists, encodes untrusted HTML, limits the reset flow, and serves defense in depth response headers.

This scope follows the core access control risks described by the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) and uses the [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) as a verification reference.

## Engineering decisions

- **Declared contracts instead of blind discovery:** authorization depends on business context a crawler cannot reliably infer.
- **Control request before adversarial request:** a denied request is only meaningful if the intended identity can complete the same action.
- **Two real implementations:** the lab proves both that each detector fires and that the remediation clears it without changing the contract.
- **Sequential probes:** predictable request order matters for business flow throttling and makes evidence easier to reproduce.
- **Bounded scoring:** critical access failures carry more weight, but the final risk score remains readable from 0 to 100.
- **Static report contract:** the dashboard consumes versioned JSON and can be hosted independently from the target API.
- **Safe by configuration:** the target host must appear in an exact allowlist and every run carries a named authorization scope.

## Commands

| Command | Purpose |
| --- | --- |
| `npm run demo` | Runs both fixtures, asserts the expected contrast, and refreshes dashboard evidence. |
| `npm run fixture` | Keeps the vulnerable and hardened local APIs running for manual inspection. |
| `npm run scan` | Executes `bordercase.config.ts` and writes JSON plus SARIF output. |
| `npm run dev` | Opens the React evidence dashboard. |
| `npm test` | Runs configuration, SARIF, and live API integration coverage. |
| `npm run typecheck` | Verifies the Node engine and React dashboard. |
| `npm run lint` | Runs the repository lint rules. |
| `npm run build` | Produces the dashboard and typed CLI distribution. |
| `npm run verify` | Runs the same complete quality gate used in CI. |

## Current limits

- Contracts are authored in TypeScript rather than imported from OpenAPI.
- Identity credentials are static headers for the duration of a run.
- Probes execute sequentially without per origin worker pools.
- The current dashboard presents one generated run instead of historical trends.
- Browser session, GraphQL, and gRPC adapters are outside the MVP.

Those are deliberate edges, not hidden promises. The next useful step is a credential provider interface that can refresh test identities without putting secrets in the contract.

## Responsible use

Only run Bordercase against systems you own or have explicit permission to test. Keep real credentials in environment variables, use dedicated test identities, and never publish captured customer data. See [SECURITY.md](SECURITY.md) for the repository policy.

## License

[MIT](LICENSE)
