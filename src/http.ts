import type {
  BordercaseConfig,
  RequestSpec,
  ResponseEvidence,
} from './types.js';

export type FetchImplementation = typeof fetch;

export async function executeRequest(
  config: BordercaseConfig,
  request: RequestSpec,
  identityKey: string | undefined,
  fetchImplementation: FetchImplementation,
): Promise<ResponseEvidence> {
  const identity = identityKey ? config.identities[identityKey] : undefined;
  const headers = new Headers({
    accept: 'application/json, text/html;q=0.9',
    ...identity?.headers,
    ...request.headers,
  });

  let body: string | undefined;
  if (request.body !== undefined) {
    headers.set('content-type', 'application/json');
    body = JSON.stringify(request.body);
  }

  const startedAt = performance.now();
  const response = await fetchImplementation(
    new URL(request.path, config.target.baseUrl),
    {
      method: request.method,
      headers,
      ...(body === undefined ? {} : { body }),
    },
  );
  const durationMs = Math.round(performance.now() - startedAt);
  const contentType = response.headers.get('content-type') ?? '';
  const responseBody = contentType.includes('application/json')
    ? await response.json()
    : await response.text();

  return {
    status: response.status,
    headers: Object.fromEntries(response.headers.entries()),
    body: responseBody,
    durationMs,
  };
}

export function requestLabel(request: RequestSpec, identity?: string): string {
  const actor = identity ? ` as ${identity}` : ' anonymously';
  return `${request.method} ${request.path}${actor}`;
}
