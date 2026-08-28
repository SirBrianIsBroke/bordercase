export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Identity {
  label: string;
  description: string;
  headers: Record<string, string>;
}

export interface RequestSpec {
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  path: string;
  body?: unknown;
  headers?: Record<string, string>;
}

interface CheckBase {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  standard: string;
}

export interface AccessControlCheck extends CheckBase {
  kind: 'access-control';
  control: RequestSpec & { as: string };
  attempt: RequestSpec & { as?: string };
  allowedStatuses?: number[];
  deniedStatuses?: number[];
}

export interface PropertyPolicyCheck extends CheckBase {
  kind: 'property-policy';
  request: RequestSpec & { as: string };
  forbiddenValues: Record<string, unknown>;
}

export interface RateLimitCheck extends CheckBase {
  kind: 'rate-limit';
  request: RequestSpec & { as?: string };
  attempts: number;
  blockedStatus?: number;
}

export interface CorsCheck extends CheckBase {
  kind: 'cors';
  request: RequestSpec;
  origin: string;
}

export interface HeadersCheck extends CheckBase {
  kind: 'headers';
  request: RequestSpec;
  required: Record<string, string | true>;
}

export interface ReflectionCheck extends CheckBase {
  kind: 'reflection';
  request: RequestSpec;
  unsafeValue: string;
}

export type SecurityCheck =
  | AccessControlCheck
  | PropertyPolicyCheck
  | RateLimitCheck
  | CorsCheck
  | HeadersCheck
  | ReflectionCheck;

export interface BordercaseConfig {
  project: string;
  target: {
    label: string;
    baseUrl: string;
    allowedHosts: string[];
  };
  authorization: {
    confirmed: true;
    owner: string;
    scope: string;
  };
  identities: Record<string, Identity>;
  checks: SecurityCheck[];
}

export interface ResponseEvidence {
  status: number;
  headers: Record<string, string>;
  body: unknown;
  durationMs: number;
}

export interface FindingEvidence {
  expected: string;
  observed: string;
  request: string;
  responseStatus?: number;
}

export interface CheckResult {
  id: string;
  title: string;
  description: string;
  kind: SecurityCheck['kind'];
  severity: Severity;
  standard: string;
  status: 'pass' | 'fail' | 'error';
  durationMs: number;
  evidence: FindingEvidence;
  remediation: string;
}

export interface RunReport {
  schemaVersion: 1;
  project: string;
  target: string;
  baseUrl: string;
  startedAt: string;
  durationMs: number;
  verdict: 'PROTECTED' | 'EXPOSED';
  riskScore: number;
  summary: {
    total: number;
    passed: number;
    failed: number;
    errors: number;
  };
  results: CheckResult[];
}

export interface DemoReport {
  schemaVersion: 1;
  generatedAt: string;
  project: string;
  vulnerable: RunReport;
  hardened: RunReport;
}
