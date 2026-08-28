import { executeRequest, requestLabel, type FetchImplementation } from './http.js';
import type {
  BordercaseConfig,
  CheckResult,
  FindingEvidence,
  SecurityCheck,
} from './types.js';

const remediations: Record<SecurityCheck['kind'], string> = {
  'access-control':
    'Centralize authorization, deny by default, and verify the active identity against the requested tenant, object, and action on every request.',
  'property-policy':
    'Replace broad object assignment with an explicit writable field allowlist and enforce privileged property changes in a separate authorization path.',
  'rate-limit':
    'Apply identity and network aware throttling to the business action, return 429, and include retry guidance without leaking account state.',
  cors: 'Use an explicit origin allowlist and never reflect or wildcard untrusted origins on credentialed responses.',
  headers:
    'Set browser security headers at the application edge and regression test the exact policy served by sensitive routes.',
  reflection:
    'Encode untrusted values for their output context and keep CSP as defense in depth, not as a substitute for safe rendering.',
};

function valueAtPath(value: unknown, path: string): unknown {
  const segments = path.replace(/^\$\.?/, '').split('.').filter(Boolean);
  let cursor: unknown = value;

  for (const segment of segments) {
    if (typeof cursor !== 'object' || cursor === null) return undefined;
    cursor = (cursor as Record<string, unknown>)[segment];
  }

  return cursor;
}

function serialize(value: unknown): string {
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

async function runAccessControl(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'access-control' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const control = await executeRequest(
    config,
    check.control,
    check.control.as,
    fetchImplementation,
  );
  const allowedStatuses = check.allowedStatuses ?? [200, 201, 202, 204];

  if (!allowedStatuses.includes(control.status)) {
    return {
      status: 'error',
      durationMs: control.durationMs,
      evidence: {
        expected: `Control identity receives ${allowedStatuses.join(' or ')}`,
        observed: `Control request returned ${control.status}; the boundary could not be trusted`,
        request: requestLabel(check.control, check.control.as),
        responseStatus: control.status,
      },
    };
  }

  const attempt = await executeRequest(
    config,
    check.attempt,
    check.attempt.as,
    fetchImplementation,
  );
  const deniedStatuses = check.deniedStatuses ?? [401, 403, 404];
  const denied = deniedStatuses.includes(attempt.status);

  return {
    status: denied ? 'pass' : 'fail',
    durationMs: control.durationMs + attempt.durationMs,
    evidence: {
      expected: `Unauthorized attempt is denied with ${deniedStatuses.join(', ')}`,
      observed: denied
        ? `Boundary held with HTTP ${attempt.status}`
        : `Unauthorized attempt crossed the boundary with HTTP ${attempt.status}`,
      request: requestLabel(check.attempt, check.attempt.as),
      responseStatus: attempt.status,
    },
  };
}

async function runPropertyPolicy(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'property-policy' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const response = await executeRequest(
    config,
    check.request,
    check.request.as,
    fetchImplementation,
  );
  const violations = Object.entries(check.forbiddenValues).filter(
    ([path, forbidden]) => Object.is(valueAtPath(response.body, path), forbidden),
  );

  return {
    status: violations.length === 0 ? 'pass' : 'fail',
    durationMs: response.durationMs,
    evidence: {
      expected: `Privileged values rejected: ${Object.keys(check.forbiddenValues).join(', ')}`,
      observed:
        violations.length === 0
          ? 'Response preserved the server controlled properties'
          : `Response accepted ${violations.map(([path, value]) => `${path}=${serialize(value)}`).join(', ')}`,
      request: requestLabel(check.request, check.request.as),
      responseStatus: response.status,
    },
  };
}

async function runRateLimit(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'rate-limit' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const responses = [];
  for (let index = 0; index < check.attempts; index += 1) {
    responses.push(
      await executeRequest(config, check.request, check.request.as, fetchImplementation),
    );
  }

  const blockedStatus = check.blockedStatus ?? 429;
  const blockedIndex = responses.findIndex((response) => response.status === blockedStatus);
  const observedStatus =
    blockedIndex >= 0 ? responses[blockedIndex]?.status : responses.at(-1)?.status;

  return {
    status: blockedIndex >= 0 ? 'pass' : 'fail',
    durationMs: responses.reduce((total, response) => total + response.durationMs, 0),
    evidence: {
      expected: `At least one of ${check.attempts} requests is throttled with HTTP ${blockedStatus}`,
      observed:
        blockedIndex >= 0
          ? `Request ${blockedIndex + 1} triggered the throttle`
          : `All ${check.attempts} requests completed without throttling`,
      request: requestLabel(check.request, check.request.as),
      ...(observedStatus === undefined ? {} : { responseStatus: observedStatus }),
    },
  };
}

async function runCors(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'cors' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const response = await executeRequest(
    config,
    {
      ...check.request,
      headers: { ...check.request.headers, origin: check.origin },
    },
    undefined,
    fetchImplementation,
  );
  const allowedOrigin = response.headers['access-control-allow-origin'];
  const exposed = allowedOrigin === '*' || allowedOrigin === check.origin;

  return {
    status: exposed ? 'fail' : 'pass',
    durationMs: response.durationMs,
    evidence: {
      expected: `Untrusted origin ${check.origin} is not allowed`,
      observed: allowedOrigin
        ? `Server returned Access-Control-Allow-Origin: ${allowedOrigin}`
        : 'No CORS permission was granted',
      request: requestLabel(check.request),
      responseStatus: response.status,
    },
  };
}

async function runHeaders(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'headers' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const response = await executeRequest(config, check.request, undefined, fetchImplementation);
  const missing = Object.entries(check.required).filter(([name, expected]) => {
    const actual = response.headers[name.toLowerCase()];
    if (!actual) return true;
    return expected === true ? false : !actual.toLowerCase().includes(expected.toLowerCase());
  });

  return {
    status: missing.length === 0 ? 'pass' : 'fail',
    durationMs: response.durationMs,
    evidence: {
      expected: `Required response policy: ${Object.keys(check.required).join(', ')}`,
      observed:
        missing.length === 0
          ? 'Every required browser defense was present'
          : `Missing or mismatched: ${missing.map(([name]) => name).join(', ')}`,
      request: requestLabel(check.request),
      responseStatus: response.status,
    },
  };
}

async function runReflection(
  config: BordercaseConfig,
  check: Extract<SecurityCheck, { kind: 'reflection' }>,
  fetchImplementation: FetchImplementation,
): Promise<{ status: CheckResult['status']; evidence: FindingEvidence; durationMs: number }> {
  const response = await executeRequest(config, check.request, undefined, fetchImplementation);
  const body = serialize(response.body);
  const reflected = body.includes(check.unsafeValue);

  return {
    status: reflected ? 'fail' : 'pass',
    durationMs: response.durationMs,
    evidence: {
      expected: 'The raw HTML payload is encoded before rendering',
      observed: reflected
        ? 'The response reflected executable markup without contextual encoding'
        : 'The response encoded the untrusted value',
      request: requestLabel(check.request),
      responseStatus: response.status,
    },
  };
}

export async function runProbe(
  config: BordercaseConfig,
  check: SecurityCheck,
  fetchImplementation: FetchImplementation = fetch,
): Promise<CheckResult> {
  const startedAt = performance.now();

  try {
    let result;
    switch (check.kind) {
      case 'access-control':
        result = await runAccessControl(config, check, fetchImplementation);
        break;
      case 'property-policy':
        result = await runPropertyPolicy(config, check, fetchImplementation);
        break;
      case 'rate-limit':
        result = await runRateLimit(config, check, fetchImplementation);
        break;
      case 'cors':
        result = await runCors(config, check, fetchImplementation);
        break;
      case 'headers':
        result = await runHeaders(config, check, fetchImplementation);
        break;
      case 'reflection':
        result = await runReflection(config, check, fetchImplementation);
        break;
    }

    return {
      id: check.id,
      title: check.title,
      description: check.description,
      kind: check.kind,
      severity: check.severity,
      standard: check.standard,
      status: result.status,
      durationMs: result.durationMs,
      evidence: result.evidence,
      remediation: remediations[check.kind],
    };
  } catch (error) {
    return {
      id: check.id,
      title: check.title,
      description: check.description,
      kind: check.kind,
      severity: check.severity,
      standard: check.standard,
      status: 'error',
      durationMs: Math.round(performance.now() - startedAt),
      evidence: {
        expected: 'Probe completes with trustworthy evidence',
        observed: error instanceof Error ? error.message : String(error),
        request: 'Request did not complete',
      },
      remediation: remediations[check.kind],
    };
  }
}
