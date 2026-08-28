import { z } from 'zod';
import type { BordercaseConfig } from './types.js';

const requestSchema = z.object({
  method: z.enum(['GET', 'POST', 'PATCH', 'PUT', 'DELETE']),
  path: z.string().startsWith('/'),
  body: z.unknown().optional(),
  headers: z.record(z.string(), z.string()).optional(),
});

const baseCheckSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  description: z.string().min(1),
  severity: z.enum(['critical', 'high', 'medium', 'low']),
  standard: z.string().min(1),
});

const checkSchema = z.discriminatedUnion('kind', [
  baseCheckSchema.extend({
    kind: z.literal('access-control'),
    control: requestSchema.extend({ as: z.string().min(1) }),
    attempt: requestSchema.extend({ as: z.string().min(1).optional() }),
    allowedStatuses: z.array(z.number().int()).optional(),
    deniedStatuses: z.array(z.number().int()).optional(),
  }),
  baseCheckSchema.extend({
    kind: z.literal('property-policy'),
    request: requestSchema.extend({ as: z.string().min(1) }),
    forbiddenValues: z.record(z.string(), z.unknown()),
  }),
  baseCheckSchema.extend({
    kind: z.literal('rate-limit'),
    request: requestSchema.extend({ as: z.string().min(1).optional() }),
    attempts: z.number().int().min(2).max(50),
    blockedStatus: z.number().int().optional(),
  }),
  baseCheckSchema.extend({
    kind: z.literal('cors'),
    request: requestSchema,
    origin: z.url(),
  }),
  baseCheckSchema.extend({
    kind: z.literal('headers'),
    request: requestSchema,
    required: z.record(z.string(), z.union([z.string(), z.literal(true)])),
  }),
  baseCheckSchema.extend({
    kind: z.literal('reflection'),
    request: requestSchema,
    unsafeValue: z.string().min(1),
  }),
]);

const configSchema = z.object({
  project: z.string().min(1),
  target: z.object({
    label: z.string().min(1),
    baseUrl: z.url(),
    allowedHosts: z.array(z.string().min(1)).min(1),
  }),
  authorization: z.object({
    confirmed: z.literal(true),
    owner: z.string().min(1),
    scope: z.string().min(1),
  }),
  identities: z.record(
    z.string(),
    z.object({
      label: z.string().min(1),
      description: z.string().min(1),
      headers: z.record(z.string(), z.string()),
    }),
  ),
  checks: z.array(checkSchema).min(1),
});

export function defineConfig(config: BordercaseConfig): BordercaseConfig {
  return validateConfig(config);
}

export function validateConfig(config: unknown): BordercaseConfig {
  const parsed = configSchema.parse(config) as BordercaseConfig;
  const target = new URL(parsed.target.baseUrl);

  if (!['http:', 'https:'].includes(target.protocol)) {
    throw new Error('Bordercase only supports HTTP and HTTPS targets.');
  }

  if (!parsed.target.allowedHosts.includes(target.hostname)) {
    throw new Error(
      `Target host ${target.hostname} is not present in target.allowedHosts.`,
    );
  }

  const ids = new Set<string>();
  for (const check of parsed.checks) {
    if (ids.has(check.id)) {
      throw new Error(`Duplicate check id: ${check.id}`);
    }
    ids.add(check.id);

    const identityKeys: string[] = [];
    if (check.kind === 'access-control') {
      identityKeys.push(check.control.as);
      if (check.attempt.as) identityKeys.push(check.attempt.as);
    } else if (check.kind === 'property-policy') {
      identityKeys.push(check.request.as);
    } else if (check.kind === 'rate-limit' && check.request.as) {
      identityKeys.push(check.request.as);
    }

    for (const identity of identityKeys) {
      if (!parsed.identities[identity]) {
        throw new Error(`Unknown identity "${identity}" in check "${check.id}".`);
      }
    }
  }

  return parsed;
}
